package FM::Chart;

# Charts: Wertabruf und Einzelanforderungen. Reine Funktionen ohne eigenen
# Netzwerkzugriff - der Abruf kommt als Coderef von aussen (fm_chart.pl), so
# bleibt das Modul ohne LoxBerry und ohne Miniserver testbar.
#
# Ein Wert wird ueber Baustein-UUID plus Ausgangs-Kurzname adressiert und
# ueber /jdev/sps/io/<uuid>/all gelesen. Die UUIDs aus "states" von
# LoxAPP3.json taugen dafuer nicht: gemessen liefern sie bei Zaehlern und
# Raumreglern 404.

use strict;
use warnings;
use JSON::PP;
use File::Spec;
use File::Temp qw(tempfile);
use File::Copy qw(move);

use constant INTERVALL   => 300;
use constant AUSFALL_MAX => 3;

# "52.9%" -> (52.9, '%'). Kein Treffer bei Text oder Uhrzeit.
sub zahl_mit_einheit {
    my ($s) = @_;
    return () if !defined $s || ref($s) ne '';
    return () if $s !~ /\A\s*(-?\d+(?:\.\d+)?(?:[eE][-+]?\d+)?)\s*([^\s\d]\D{0,11})?\s*\z/;
    my ($z, $e) = ($1, defined $2 ? $2 : '');
    $e =~ s/\s+\z//;
    return ($z + 0, $e);
}

# Strenge Zahl ohne Einheit: das Kriterium fuer benannte Ausgaenge, gemeinsam
# genutzt von parse_all und der Elementpruefung.
sub ist_zahl {
    my ($v) = @_;
    return 0 if !defined $v || ref($v) ne '';
    return $v =~ /\A-?\d+(?:\.\d+)?(?:[eE][-+]?\d+)?\z/ ? 1 : 0;
}

sub _nr { my ($k) = @_; return $k =~ /(\d+)\z/ ? $1 + 0 : 0; }

# Antwort von /all auswerten. undef bei unlesbarer Antwort, sonst die
# numerischen Ausgaenge. Ein einfacher Baustein (nur "value") liefert genau
# einen Eintrag mit dem Namen "value".
sub parse_all {
    my ($body) = @_;
    return undef if !defined $body;
    my $d = eval { JSON::PP->new->utf8->decode($body) };
    return undef if ref($d) ne 'HASH' || ref($d->{LL}) ne 'HASH';
    my $ll = $d->{LL};
    return undef if !defined $ll->{Code} || $ll->{Code} ne '200';
    my @aus;
    for my $k (sort { _nr($a) <=> _nr($b) } grep { /\Aoutput\d+\z/ } keys %$ll) {
        my $o = $ll->{$k};
        next if ref($o) ne 'HASH' || !defined $o->{name} || $o->{name} !~ /\A[\p{L}\p{M}\p{N}\p{S}_]{1,32}\z/;
        my $v = $o->{value};
        next if !defined $v || ref($v) ne '';
        next if !ist_zahl($v);
        push @aus, [ $o->{name}, $v + 0, '' ];
    }
    return \@aus if @aus;
    my ($z, $e) = zahl_mit_einheit($ll->{value});
    return defined $z ? [ [ 'value', $z, $e ] ] : [];
}

# Werte der gewaehlten Ausgaenge lesen: EIN Abruf je Baustein, nicht je Wert.
# Kein Schlaf zwischen den Abrufen (Stats4Lox hat gemessen, dass eine Pause
# den Lauf ueber sein Budget hebt); stattdessen ein Zeitbudget, ein Abbruch
# nach AUSFALL_MAX Fehlern in Folge und ein Startindex, mit dem der naechste
# Lauf dort weitermacht, wo dieser aufgehoert hat.
# Rueckgabe: (\@werte, $nicht_lesbar, $vollstaendig, $naechster_start)
sub werte_lesen {
    my ($auswahl, $abruf, %opt) = @_;
    my $deadline = $opt{deadline};
    my %je;
    push @{ $je{ $_->{b} } }, $_->{o} for @$auswahl;
    my @bloecke = sort keys %je;
    my $anzahl  = scalar @bloecke;
    my $start   = ($anzahl && defined $opt{start}) ? ($opt{start} % $anzahl) : 0;
    my (@werte, $fehlt, $consec);
    my $vollstaendig = 1;
    $fehlt  = 0;
    $consec = 0;
    my $gelaufen = 0;
    for my $i (0 .. $anzahl - 1) {
        my $b = $bloecke[ ($start + $i) % $anzahl ];
        if (defined $deadline && time() > $deadline) { $vollstaendig = 0; last; }
        $gelaufen++;
        my ($ok, $body) = $abruf->($b);
        my $aus = $ok ? parse_all($body) : undef;
        if (!$aus) {
            $fehlt += scalar @{ $je{$b} };
            if (++$consec >= AUSFALL_MAX) { $vollstaendig = 0; last; }
            next;
        }
        $consec = 0;
        # parse_all liefert Tripel [Name, Wert, Einheit]. Die Einheit gibt es
        # bauartbedingt nur beim Einzelwert-Baustein; bei benannten Ausgaengen
        # ist sie immer leer (gemessen: 0 von 92). Deshalb wird e nur gesetzt,
        # wenn wirklich eine da ist - ein leeres Feld an 4000 Werten je Sync
        # waere reine Last.
        my %wert = map { $_->[0] => [ $_->[1], $_->[2] ] } @$aus;
        for my $o (@{ $je{$b} }) {
            if (exists $wert{$o}) {
                my $w = { b => $b, o => $o, v => $wert{$o}[0] };
                $w->{e} = $wert{$o}[1] if defined $wert{$o}[1] && $wert{$o}[1] ne '';
                push @werte, $w;
            }
            else { $fehlt++; }
        }
    }
    my $naechster = $anzahl ? (($start + $gelaufen) % $anzahl) : 0;
    return (\@werte, $fehlt, $vollstaendig, $naechster);
}

# Faelligkeit wie FM::Collect::due: liegt der gespeicherte Zeitpunkt
# unplausibel weit in der Zukunft, wurde die Uhr zurueckgestellt.
sub due {
    my ($state, $now) = @_;
    my $next = $state->{chart_next};
    return 1 if !defined $next;
    return 1 if $next > $now + INTERVALL * 5;
    return $next <= $now ? 1 : 0;
}

# Naechster Lauf: nach einem Erfolg in fuenf Minuten, nach einem Fehlschlag
# schon in einer.
sub naechster {
    my ($now, $ok) = @_;
    return $now + ($ok ? INTERVALL : 60);
}

sub _auswahldatei { my ($dir) = @_; return File::Spec->catfile($dir, 'chart_auswahl.json'); }

sub auswahl_laden {
    my ($dir) = @_;
    my $f = _auswahldatei($dir);
    return [] if !-f $f;
    open my $fh, '<:raw', $f or return [];
    local $/;
    my $j = <$fh>;
    close $fh;
    my $d = eval { JSON::PP->new->utf8->decode($j) };
    return ref($d) eq 'ARRAY' ? $d : [];
}

# Schreibt nur bei Aenderung: das Konfigurationsverzeichnis liegt auf der
# Speicherkarte, und die Antwort des Servers trifft jede Minute ein.
sub auswahl_speichern {
    my ($dir, $liste) = @_;
    return 0 if ref($liste) ne 'ARRAY';
    my @sauber;
    for my $e (@$liste) {
        next if ref($e) ne 'HASH' || !defined $e->{msno} || $e->{msno} !~ /\A[0-9]+\z/
             || !defined $e->{b} || $e->{b} !~ /\A[0-9A-Za-z-]{1,64}\z/
             || !defined $e->{o} || $e->{o} !~ /\A[\p{L}\p{M}\p{N}\p{S}_]{1,32}\z/;
        push @sauber, { msno => $e->{msno} + 0, b => $e->{b}, o => $e->{o} };
    }
    my $json = JSON::PP->new->canonical->utf8->encode(\@sauber);
    my $f = _auswahldatei($dir);
    if (-f $f && open(my $in, '<:raw', $f)) {
        local $/;
        my $alt = <$in>;
        close $in;
        return 1 if defined $alt && $alt eq $json;
    }
    my ($fh, $tmp) = tempfile('chart_auswahl.XXXXXX', DIR => $dir, UNLINK => 0);
    binmode $fh, ':raw';
    print {$fh} $json;
    close $fh or return 0;
    chmod 0600, $tmp;
    return move($tmp, $f) ? 1 : 0;
}

sub _anforderungsdatei { my ($rt) = @_; return File::Spec->catfile($rt, 'chart_anforderungen.json'); }

sub anforderungen_laden {
    my ($rt) = @_;
    my $f = _anforderungsdatei($rt);
    return [] if !-f $f;
    open my $fh, '<:raw', $f or return [];
    local $/;
    my $j = <$fh>;
    close $fh;
    my $d = eval { JSON::PP->new->utf8->decode($j) };
    return ref($d) eq 'ARRAY' ? $d : [];
}

# Die Liste kommt vom Server und aendert sich jede Minute, liegt deshalb im
# Laufzeitverzeichnis (RAM-Disk), nicht auf der Speicherkarte. Ungueltige
# Eintraege werden verworfen; geschrieben wird nur bei Aenderung.
sub anforderungen_speichern {
    my ($rt, $liste) = @_;
    return 0 if ref($liste) ne 'ARRAY';
    my @sauber;
    for my $e (@$liste) {
        next if ref($e) ne 'HASH' || !defined $e->{msno} || $e->{msno} !~ /\A[0-9]+\z/
             || !defined $e->{b} || $e->{b} !~ /\A[0-9A-Za-z-]{1,64}\z/
             || !defined $e->{o} || $e->{o} !~ /\A[\p{L}\p{M}\p{N}\p{S}_]{1,32}\z/;
        push @sauber, { msno => $e->{msno} + 0, b => $e->{b}, o => $e->{o} };
    }
    my $json = JSON::PP->new->canonical->utf8->encode(\@sauber);
    my $f = _anforderungsdatei($rt);
    if (-f $f && open(my $in, '<:raw', $f)) {
        local $/;
        my $alt = <$in>;
        close $in;
        return 1 if defined $alt && $alt eq $json;
    }
    my ($fh, $tmp) = tempfile('chart_anf.XXXXXX', DIR => $rt, UNLINK => 0);
    binmode $fh, ':raw';
    print {$fh} $json;
    if (!close $fh) { unlink $tmp; return 0; }
    if (!move($tmp, $f)) { unlink $tmp; return 0; }
    return 1;
}

# Liest die angeforderten Ausgaenge EINES Miniservers: ein Abruf je Baustein.
# Rueckgabe (\@antworten, \@rest). Ein nicht gelesener Ausgang (Baustein nicht
# erreichbar, Ausgang nicht in der Antwort oder ungueltige Baustein-Kennung)
# wird mit v => undef beantwortet, damit der Server ihn als "nicht lesbar"
# merkt und nicht erneut anfordert. Bei abgelaufener deadline bleiben die
# Eintraege im Rest und werden im naechsten Lauf erneut versucht.
sub anforderungen_lesen {
    my ($liste, $abruf, %opt) = @_;
    my $deadline = $opt{deadline};
    my %je;
    push @{ $je{ $_->{b} } }, $_ for @$liste;
    my (@cr, @rest);
    for my $b (sort keys %je) {
        if ($b !~ /\A[0-9A-Za-z-]{1,64}\z/) {
            push @cr, { b => $b, o => $_->{o}, v => undef } for @{ $je{$b} };
            next;
        }
        if (defined $deadline && time() > $deadline) {
            push @rest, @{ $je{$b} };
            next;
        }
        my ($ok, $body) = $abruf->($b);
        my $aus = $ok ? parse_all($body) : undef;
        my %wert = $aus ? (map { $_->[0] => [ $_->[1], $_->[2] ] } @$aus) : ();
        for my $e (@{ $je{$b} }) {
            my $c = { b => $b, o => $e->{o}, v => undef };
            if (exists $wert{ $e->{o} }) {
                $c->{v} = $wert{ $e->{o} }[0];
                $c->{e} = $wert{ $e->{o} }[1] if defined $wert{ $e->{o} }[1] && $wert{ $e->{o} }[1] ne '';
            }
            push @cr, $c;
        }
    }
    return (\@cr, \@rest);
}

# { msno => [ {b,o}, ... ] } aus der Auswahlliste.
sub gruppen_der_auswahl {
    my ($liste) = @_;
    my %g;
    push @{ $g{ $_->{msno} } }, { b => $_->{b}, o => $_->{o} } for grep { ref($_) eq 'HASH' } @$liste;
    return \%g;
}

1;
