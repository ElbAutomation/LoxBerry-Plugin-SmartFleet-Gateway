package FM::Spool;

# Der Zwischenspeicher zwischen Sammler und Transporter.
#
# Eine Datei, eine JSON-Zeile je Messung. Sie liegt auf der Ramdisk: das
# schont die SD-Karte, kostet aber den Inhalt bei einem Neustart. Fuer
# Telemetrie ist das der richtige Tausch - eine verlorene Minute faellt nicht
# auf, ein verschlissener Kartenspeicher schon.
#
# ZWEI FALLEN, die den Aufbau bestimmen:
#
# 1. Der Transporter liest, sendet, und leert DANACH. Zwischen Lesen und Leeren
#    kann der Sammler angehaengt haben - beide laufen aus demselben Minutentakt.
#    Wer die Datei einfach loescht, wirft diese Zeilen weg. Deshalb gibt read()
#    die gelesene Bytelaenge zurueck, und truncate_to() entfernt genau so viele
#    Bytes vom Anfang.
#
# 2. Ist der Server tagelang weg, laeuft der Spool voll und nimmt die Ramdisk
#    mit. Bei Ueberschreitung fliegen die AELTESTEN Zeilen - ein aktueller
#    Messwert ist mehr wert als ein drei Tage alter.

use strict;
use warnings;
use JSON::PP;
use File::Spec;
use File::Path qw(make_path);
use Fcntl qw(:flock);

use constant MAX_BYTES => 512 * 1024;

sub _file { my ($dir) = @_; return File::Spec->catfile($dir, 'spool.jsonl'); }

# Eine eigene Sperrdatei neben dem Spool, die nur zum Sperren dient und nie
# ersetzt wird - anders als der Spool selbst, der ueber _write_atomic per
# rename ausgetauscht wird. Eine Sperre auf dessen Handle wuerde beim rename
# ins Leere zeigen, weil der alte Inode dann keinen Dateinamen mehr hat, an
# dem ein anderer Prozess sich noch anmelden koennte.
sub _lockfile { my ($dir) = @_; return File::Spec->catfile($dir, 'spool.lock'); }

# Oeffnet die Sperrdatei und sperrt sie exklusiv oder geteilt. Das Filehandle
# muss offen bleiben, solange die Sperre gilt - flock() endet, sobald es
# geschlossen wird oder aus dem Geltungsbereich faellt.
sub _lock {
    my ($dir, $mode) = @_;
    make_path($dir) if !-d $dir;
    my $lf = _lockfile($dir);
    open my $fh, '>>', $lf or die "FM::Spool: $lf nicht sperrbar: $!\n";
    flock($fh, $mode) or die "FM::Spool: $lf nicht sperrbar: $!\n";
    return $fh;
}

sub size {
    my ($dir) = @_;
    my $s = -s _file($dir);
    return $s ? $s : 0;
}

sub append {
    my ($dir, $rec) = @_;
    make_path($dir) if !-d $dir;
    my $f = _file($dir);

    # ->utf8 ist Pflicht: ohne sie liefert encode() eine Perl-Zeichenkette
    # (Unicode-Zeichen, keine Bytes). Geschrieben wird aber ueber ein
    # :raw-Handle, das NICHT kodiert - ein Umlaut aus einem Geraetenamen
    # (FM::Miniserver::devicetree(), XML::LibXML dekodiert korrekt) landete
    # dadurch als EIN falsches Byte statt der zwei richtigen UTF-8-Bytes auf
    # der Platte (Fund 2026-09-10: "K\xFCche" statt "K\xC3\xBCche" - derselbe
    # Fehler an der Testmaschine hat jeden Sync-Request unlesbar gemacht,
    # sobald ein Geraetename einen Umlaut enthielt). read() unten muss aus
    # demselben Grund ebenfalls ->utf8 benutzen.
    my $line = JSON::PP->new->canonical->utf8->encode($rec) . "\n";

    # Die Sperre gilt fuer den ganzen Vorgang - Anhaengen UND das eventuelle
    # Kuerzen danach -, damit kein Leser oder anderer Schreiber dazwischen an
    # eine halb fertige Datei geraet.
    my $lock = _lock($dir, LOCK_EX);

    open my $fh, '>>:raw', $f or die "FM::Spool: $f nicht schreibbar: $!\n";
    print {$fh} $line;
    close $fh;

    # _enforce_limit nimmt die Sperre NICHT selbst - sie wird hier schon
    # gehalten, ein zweiter Versuch wuerde sich gegen sich selbst blockieren.
    _enforce_limit($dir);

    close $lock;
    return 1;
}

# Faellt die Datei ueber die Obergrenze, werden vorne Zeilen abgeschnitten,
# bis sie wieder passt. Immer an einer Zeilengrenze, sonst entstuende eine
# halbe JSON-Zeile.
#
# Setzt voraus, dass der Aufrufer bereits die exklusive Sperre auf
# spool.lock haelt (siehe append oben) - nimmt sie hier bewusst NICHT
# selbst.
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

    # So viel wegschneiden, dass ein Viertel Luft bleibt - sonst muss bei jeder
    # weiteren Zeile erneut geschnitten werden.
    my $ziel = int(MAX_BYTES * 0.75);
    my $weg  = length($all) - $ziel;
    $weg = 0 if $weg < 0;
    my $nl = index($all, "\n", $weg);
    my $rest = ($nl >= 0) ? substr($all, $nl + 1) : '';

    _write_atomic($f, $rest);
    return;
}

# Schreibt ueber eine temporaere Datei und benennt sie um.
#
# Der Fehlerfall raeumt AUF, bevor er stirbt: schlaegt close oder rename fehl,
# ist die wahrscheinlichste Ursache eine volle Ramdisk - also genau der Fall,
# fuer den _enforce_limit ueberhaupt existiert. Bliebe die temporaere Datei
# liegen, wuerde sie den Platz weiter belegen, und weil der Sammler aus
# cron.01min laeuft, ist $$ jede Minute eine andere: die Reste sammelten sich
# an und verschaerften genau die Not, die sie ausgeloest hat.
sub _write_atomic {
    my ($f, $content) = @_;
    my $tmp = "$f.new.$$";
    open my $out, '>:raw', $tmp or die "FM::Spool: $tmp nicht schreibbar: $!\n";
    if (!print {$out} $content) {
        my $e = $!;
        close $out;
        unlink $tmp;
        die "FM::Spool: $tmp nicht beschreibbar: $e\n";
    }
    if (!close $out) {
        my $e = $!;
        unlink $tmp;
        die "FM::Spool: $tmp nicht geschlossen: $e\n";
    }
    if (!rename $tmp, $f) {
        my $e = $!;
        unlink $tmp;
        die "FM::Spool: $tmp nicht nach $f verschiebbar: $e\n";
    }
    return;
}

# Liefert (\@records, $offset, \@offsets).
#
# \@offsets ist der Versatz NACH jedem einzelnen Datensatz: $offsets[$i]
# gehoert zu $records[0..$i]. Damit kann ein Aufrufer einen Teil des
# Gelesenen nehmen und trotzdem den passenden, waehrend des Lesens
# gemessenen Versatz verwenden - ohne ihn aus den dekodierten Datensaetzen
# zurueckzurechnen (siehe unten, kaputte Zeilen).
#
# Ohne $max_recs werden alle vollstaendigen Zeilen gelesen und $offset ist
# ihre gesamte Bytelaenge - wie bisher.
#
# Mit $max_recs bricht das Lesen ab, sobald so viele Datensaetze gesammelt
# wurden, und $offset gehoert dann zu GENAU DIESEN Datensaetzen: er wird
# waehrend des Durchlaufs mitgezaehlt, nicht hinterher aus der JSON-Kodierung
# zurueckgerechnet - eine falsche Rueckrechnung wuerde entweder ungesendete
# Messwerte verwerfen oder sie doppelt verschicken.
#
# Eine kaputte Zeile zaehlt dabei mit: ihre Bytes gehoeren zum Versatz, auch
# wenn sie keinen Datensatz liefert - sonst bliebe sie fuer immer im Spool
# liegen und wuerde bei jedem Lauf erneut uebersprungen.
sub read {
    my ($dir, $max_recs) = @_;
    my $f = _file($dir);
    return ([], 0) if !-e $f;

    my $lock = _lock($dir, LOCK_SH);

    open my $fh, '<:raw', $f or do { close $lock; return ([], 0); };
    local $/;
    my $all = <$fh>;
    close $fh;
    close $lock;
    return ([], 0) if !defined $all || $all eq '';

    # Eine abgebrochene letzte Zeile ohne Zeilenende wird nicht mitgelesen -
    # sie ist moeglicherweise noch im Entstehen.
    my $last_nl = rindex($all, "\n");
    return ([], 0) if $last_nl < 0;
    my $usable = substr($all, 0, $last_nl + 1);

    my @recs;
    my @offsets;
    my $offset = 0;
    # ->utf8: die Datei enthaelt echte UTF-8-Bytes (siehe append() oben) - der
    # Decoder muss sie auch als solche lesen, sonst zerlegt er eine
    # Mehrbyte-Sequenz in mehrere falsche Zeichen.
    my $j = JSON::PP->new->utf8;
    for my $line (split /\n/, $usable) {
        # split hat das Zeilenende entfernt - fuer den Versatz zaehlt es mit.
        $offset += length($line) + 1;

        if ($line =~ /\S/) {
            my $r = eval { $j->decode($line) };
            # Eine kaputte Zeile wird uebersprungen, nicht als Fehler
            # behandelt: ein abgebrochener Schreibvorgang darf den ganzen
            # Spool nicht sperren. Ihre Bytes zaehlen trotzdem zum Versatz
            # (siehe oben) - sonst haengt sie beim naechsten Lauf wieder da.
            if ($r && ref($r) eq 'HASH') {
                push @recs, $r;
                # Der Versatz BIS EINSCHLIESSLICH dieser Zeile - inklusive der
                # Bytes aller davor uebersprungenen kaputten Zeilen.
                push @offsets, $offset;
            }
        }

        if ($max_recs && $max_recs > 0 && scalar(@recs) >= $max_recs) {
            last;
        }
    }
    return (\@recs, $offset, \@offsets);
}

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

    # Der Versatz stammt aus einem frueheren read() und kann inzwischen
    # veraltet sein: hat _enforce_limit() zwischenzeitlich vorne gekuerzt
    # (Sammler und Transporter laufen aus demselben Minutentakt), zeigt er
    # nicht mehr auf eine Zeilengrenze. Gueltig ist er nur, wenn er genau auf
    # das Dateiende zeigt, oder wenn das Byte davor ein Zeilenende ist; zeigt
    # er ueber das Dateiende hinaus, ist er ebenso veraltet.
    #
    # Im veralteten Fall wird NICHT gekuerzt, und 0 statt 1 zurueckgegeben -
    # der Aufrufer merkt so, dass sein Versatz verfallen ist, und liest beim
    # naechsten Lauf von vorn. Das kostet einen Stapel Messwerte, die dann
    # doppelt gesendet werden. Eine doppelt gezaehlte Messung in einem
    # Historien-Eimer ist eine bekannte, begrenzte Ungenauigkeit. Ein still
    # verlorener Messwert waere ein Fehler, den niemand je bemerkt. Deshalb
    # lieber doppelt als weg.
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
