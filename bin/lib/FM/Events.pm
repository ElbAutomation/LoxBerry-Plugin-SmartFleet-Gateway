package FM::Events;

# Die Ablage fuer Meldungen des Agenten an den Partner.
#
# Ein Agent laeuft unbeaufsichtigt auf einer fremden Anlage. Was dort
# schiefgeht, muss beim Partner ankommen - ein stillschweigend uebergangener
# Fehler ist die teuerste Sorte Fehler in diesem System.
#
# Aufbau wie FM::Spool: eine Datei, eine JSON-Zeile je Meldung, Sperre ueber
# den ganzen Vorgang, Versatz entsteht beim Lesen statt nachgerechnet zu
# werden, gekuerzt wird erst nach bestaetigter Uebertragung. Diese drei
# Lehren sind dort teuer erkauft und werden hier UEBERNOMMEN, nicht neu
# gelernt:
#
# 1. Die Sperre gilt ueber den ganzen Vorgang - Anhaengen UND das eventuelle
#    Kuerzen danach. Endet sie vorher, geraet ein Leser an eine halb
#    geschriebene Datei.
# 2. Der Versatz entsteht beim Lesen, er wird nicht aus den dekodierten
#    Datensaetzen zurueckgerechnet - eine kaputte Zeile zaehlt zum Versatz
#    mit, sonst bliebe sie fuer immer liegen.
# 3. Gekuerzt wird erst nach bestaetigter Uebertragung, nie vorher.
#
# Der Unterschied zu FM::Spool ist die DROSSELUNG: Ein Agent, der im
# Minutentakt dieselbe Meldung schickt, erzeugt 1440 Zeilen am Tag - der
# Partner sieht eine unbrauchbare Liste und schaltet die Meldungen ab, und
# dann ist der ganze Kanal wertlos. Gleiche sev/src/msg/msno innerhalb der
# letzten Stunde erhoehen deshalb nur den Zaehler n; ts bleibt auf dem
# ERSTEN Auftreten stehen.
#
# Und die Regel, die ueber allem steht: add() darf niemals sterben. Der
# Aufrufer meldet gerade einen Fehler; stirbt das Melden, verliert er den
# urspruenglichen Fehler dazu. Alles in eval, Rueckgabe 0 bei Misserfolg.

use strict;
use warnings;
use JSON::PP;
use FM::Meldung;
use File::Spec;
use File::Path qw(make_path);
use Fcntl qw(:flock);

use constant MAX_BYTES     => 256 * 1024;
use constant MAX_PER_POLL  => 50;
use constant THROTTLE_SECS => 3600;
use constant MAX_MSG_LEN   => 500;

my %VALID_SEV = map { $_ => 1 } qw(error warn info debug);

sub _file { my ($dir) = @_; return File::Spec->catfile($dir, 'events.jsonl'); }

# Eigene Sperrdatei neben der Ablage, wie bei FM::Spool - eine Sperre auf dem
# Handle der eigentlichen Datei wuerde beim atomaren Ersetzen per rename ins
# Leere zeigen.
sub _lockfile { my ($dir) = @_; return File::Spec->catfile($dir, 'events.lock'); }

sub _lock {
    my ($dir, $mode) = @_;
    make_path($dir) if !-d $dir;
    my $lf = _lockfile($dir);
    open my $fh, '>>', $lf or die "FM::Events: $lf nicht sperrbar: $!\n";
    flock($fh, $mode) or die "FM::Events: $lf nicht sperrbar: $!\n";
    return $fh;
}

# Schreibt ueber eine temporaere Datei und benennt sie um - wie
# FM::Spool::_write_atomic. Raeumt im Fehlerfall auf, bevor sie stirbt.
sub _write_atomic {
    my ($f, $content) = @_;
    my $tmp = "$f.new.$$";
    open my $out, '>:raw', $tmp or die "FM::Events: $tmp nicht schreibbar: $!\n";
    if (!print {$out} $content) {
        my $e = $!;
        close $out;
        unlink $tmp;
        die "FM::Events: $tmp nicht beschreibbar: $e\n";
    }
    if (!close $out) {
        my $e = $!;
        unlink $tmp;
        die "FM::Events: $tmp nicht geschlossen: $e\n";
    }
    if (!rename $tmp, $f) {
        my $e = $!;
        unlink $tmp;
        die "FM::Events: $tmp nicht nach $f verschiebbar: $e\n";
    }
    return;
}

# Liest alle vollstaendigen Zeilen roh ein (ohne Sperre - der Aufrufer haelt
# sie bereits). Gibt die Rohzeilen zurueck, damit add() beim Drosseln die
# unveraenderten anderen Zeilen wieder ausschreiben kann.
sub _read_raw_locked {
    my ($f) = @_;
    return [] if !-e $f;
    open my $fh, '<:raw', $f or return [];
    local $/;
    my $all = <$fh>;
    close $fh;
    return [] if !defined $all || $all eq '';
    my $last_nl = rindex($all, "\n");
    return [] if $last_nl < 0;
    my $usable = substr($all, 0, $last_nl + 1);
    my @lines = split /\n/, $usable;
    return \@lines;
}

# add($dir, $sev, $src, $msg, %opt) -> 1 bei Erfolg, 0 sonst.
#
# %opt kennt msno (Miniservernummer, optional), sowie room und detail
# (beide optional, bislang nur von Miniserver-Systemmeldungen gefuellt -
# Raumname und der volle Beschreibungstext des Miniservers).
#
# $msg ist ein Text oder ein FM::Meldung - dann gehen Code und Werte mit,
# und der Server zeigt die Meldung in der Sprache des Betrachters.
#
# Darf NIEMALS sterben - der Aufrufer meldet gerade einen Fehler, und wenn
# das Melden selbst stirbt, verliert er den urspruenglichen Fehler mit.
# Deshalb liegt der gesamte Koerper in einem eval; jeder Fehlerpfad liefert 0.
sub add {
    my ($dir, $sev, $src, $msg, %opt) = @_;

    my $ok = eval {
        return 0 if !defined $dir  || $dir  eq '';
        return 0 if !defined $sev  || !$VALID_SEV{$sev};
        return 0 if !defined $src  || $src eq '';
        return 0 if !defined $msg  || $msg eq '';

        my ($code, $args);
        if (FM::Meldung::ist($msg)) {
            $code = $msg->code;
            $args = $msg->args_json;
            $msg  = $msg->text;
        }
        $msg = substr($msg, 0, MAX_MSG_LEN) if length($msg) > MAX_MSG_LEN;
        my $msno   = $opt{msno};
        my $room   = $opt{room};
        my $detail = $opt{detail};

        make_path($dir) if !-d $dir;
        my $f = _file($dir);

        # Die Sperre gilt fuer den ganzen Vorgang - Lesen (zum Drosseln),
        # Schreiben UND das eventuelle Kuerzen danach -, damit kein Leser
        # oder anderer Schreiber dazwischen an eine halb fertige Datei
        # geraet.
        my $lock = _lock($dir, LOCK_EX);

        my $lines = _read_raw_locked($f);
        # ->utf8 ist Pflicht: _write_atomic schreibt/_read_raw_locked liest
        # ueber :raw-Handles (echte Bytes) - ohne ->utf8 zerlegt JSON::PP eine
        # UTF-8-Mehrbyte-Sequenz (z.B. "ß" in einem Meldungstext des
        # Miniservers) in mehrere falsche Zeichen. Derselbe Fund wie bei
        # FM::Spool (2026-09-10).
        my $j = JSON::PP->new->utf8;
        my $now = time();
        my $cutoff = $now - THROTTLE_SECS;

        my @out;
        my $throttled = 0;
        for my $line (@$lines) {
            if (!$throttled && $line =~ /\S/) {
                my $r = eval { $j->decode($line) };
                if ( $r && ref($r) eq 'HASH'
                    && defined($r->{sev}) && $r->{sev} eq $sev
                    && defined($r->{src}) && $r->{src} eq $src
                    && defined($r->{msg}) && $r->{msg} eq $msg
                    && ( (!defined $r->{msno} && !defined $msno)
                         || (defined $r->{msno} && defined $msno && $r->{msno} == $msno) )
                    && defined($r->{ts}) && $r->{ts} >= $cutoff )
                {
                    # Treffer: Zaehler erhoehen, Zeitstempel des ersten
                    # Auftretens bleibt stehen.
                    $r->{n} = ($r->{n} || 1) + 1;
                    push @out, JSON::PP->new->canonical->utf8->encode($r);
                    $throttled = 1;
                    next;
                }
            }
            push @out, $line;
        }

        if (!$throttled) {
            my $rec = {
                ts  => $now,
                sev => $sev,
                src => $src,
                msg => $msg,
                n   => 1,
            };
            $rec->{msno}   = $msno   if defined $msno;
            $rec->{room}   = $room   if defined $room;
            $rec->{detail} = $detail if defined $detail;
            $rec->{code}   = $code   if defined $code;
            $rec->{args}   = $args   if $args && @$args;
            push @out, JSON::PP->new->canonical->utf8->encode($rec);
        }

        my $content = join('', map { "$_\n" } @out);
        _write_atomic($f, $content);

        # _enforce_limit haelt die Sperre schon - wird hier bewusst nicht
        # erneut genommen.
        _enforce_limit($dir);

        close $lock;
        return 1;
    };

    return $ok ? 1 : 0;
}

# Faellt die Datei ueber die Obergrenze, werden vorne Zeilen abgeschnitten,
# bis sie wieder passt - wie FM::Spool::_enforce_limit. Immer an einer
# Zeilengrenze.
#
# Setzt voraus, dass der Aufrufer bereits die exklusive Sperre haelt.
sub _enforce_limit {
    my ($dir) = @_;
    my $f = _file($dir);
    my $s = -s $f;
    return if !$s || $s <= MAX_BYTES;

    open my $fh, '<:raw', $f or return;
    local $/;
    my $all = <$fh>;
    close $fh;
    return if !defined $all;

    my $ziel = int(MAX_BYTES * 0.75);
    my $weg  = length($all) - $ziel;
    $weg = 0 if $weg < 0;
    my $nl = index($all, "\n", $weg);
    my $rest = ($nl >= 0) ? substr($all, $nl + 1) : '';

    _write_atomic($f, $rest);
    return;
}

# take($dir, $max) -> (\@events, $offset)
#
# Liest bis zu $max vollstaendige Datensaetze von vorn. $offset ist der
# waehrend des Lesens mitgezaehlte Versatz und gehoert genau zu den
# zurueckgegebenen Datensaetzen - er wird nicht aus ihnen zurueckgerechnet
# (siehe FM::Spool::read). Eine kaputte Zeile zaehlt zum Versatz mit, damit
# sie nicht ewig liegen bleibt.
sub take {
    my ($dir, $max) = @_;
    my $f = _file($dir);
    return ([], 0) if !-e $f;

    my $lock = _lock($dir, LOCK_SH);

    open my $fh, '<:raw', $f or do { close $lock; return ([], 0); };
    local $/;
    my $all = <$fh>;
    close $fh;
    close $lock;
    return ([], 0) if !defined $all || $all eq '';

    my $last_nl = rindex($all, "\n");
    return ([], 0) if $last_nl < 0;
    my $usable = substr($all, 0, $last_nl + 1);

    my @events;
    my $offset = 0;
    # ->utf8: siehe Kommentar in add() oben - dieselbe Datei, derselbe Grund.
    my $j = JSON::PP->new->utf8;
    for my $line (split /\n/, $usable) {
        $offset += length($line) + 1;

        if ($line =~ /\S/) {
            my $r = eval { $j->decode($line) };
            if ($r && ref($r) eq 'HASH') {
                push @events, $r;
            }
        }

        if ($max && $max > 0 && scalar(@events) >= $max) {
            last;
        }
    }
    return (\@events, $offset);
}

# truncate_to($dir, $offset) -> 1 bei Erfolg, 0 wenn der Versatz veraltet ist.
#
# Wie FM::Spool::truncate_to: gekuerzt wird erst nach bestaetigter
# Uebertragung, und ein veralteter Versatz (weil _enforce_limit
# zwischenzeitlich vorne gekuerzt hat) fuehrt NICHT zum Kuerzen an falscher
# Stelle, sondern zu 0 - der Aufrufer liest dann beim naechsten Mal von vorn.
# Lieber doppelt gemeldet als eine Meldung still verloren.
sub truncate_to {
    my ($dir, $offset) = @_;
    my $f = _file($dir);
    return 1 if !-e $f || !$offset || $offset <= 0;

    my $lock = _lock($dir, LOCK_EX);

    open my $fh, '<:raw', $f or do { close $lock; return 1; };
    local $/;
    my $all = <$fh>;
    close $fh;

    if (!defined $all) {
        close $lock;
        return 1;
    }

    my $len = length($all);

    if ($offset > $len || ($offset < $len && substr($all, $offset - 1, 1) ne "\n")) {
        close $lock;
        return 0;
    }

    my $rest = ($offset == $len) ? '' : substr($all, $offset);
    _write_atomic($f, $rest);
    close $lock;
    return 1;
}

1;
