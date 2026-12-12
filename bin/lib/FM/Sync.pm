package FM::Sync;

# Die Auswahl dessen, was ein einzelner Poll mitnimmt.
#
# Eigene Einheit, damit die Obergrenze ohne Netz pruefbar ist: ein Spool nach
# tagelangem Serverausfall wuerde sonst den Groessenrahmen des Requests
# sprengen, und das faellt erst im Betrieb auf.

use strict;
use warnings;
use FM::Spool;

# Hoechstens so viele Datensaetze je Poll. Bei 5-Minuten-Takt sind das gut
# vier Stunden Rueckstand; der Rest geht in den folgenden Minuten mit.
use constant SYNC_MAX => 50;

# Hoechstens so viele EINZELWERTE je Poll.
#
# Der Server begrenzt in Metrics::MAX_VALUES auf 5000 Einzelwerte, nicht auf
# Datensaetze. Eine reine Datensatzgrenze reicht deshalb nicht: mit den
# Vorgabemetriken traegt ein Datensatz 11 LoxBerry-Werte plus 22 je
# Miniserver (21 Metriken und rt_ms). Ab fuenf Miniservern sind das 121 Werte
# je Satz, mal 50 Saetze also 6050 - deutlich ueber der Servergrenze. Der
# Server hoerte mitten im Stapel auf, antwortete aber trotzdem mit 200, und
# der Agent kuerzte den Spool um den vollen Versatz: die Differenz waere
# endgueltig weg gewesen.
#
# 4000 statt 5000 ist der Sicherheitsabstand: Agent und Server zaehlen nicht
# zwangslaeufig identisch (der Server zaehlt nur, was er wirklich schreibt,
# und beide Kataloge koennen verschieden alt sein). Der Abstand kostet nichts
# - was nicht mitgeht, geht in der naechsten Minute.
use constant SYNC_MAX_VALUES => 4000;

# Zaehlt die Einzelwerte eines Datensatzes: die LoxBerry-Schluessel, je
# Miniserver dessen 'v'-Schluessel und rt_ms. Die Chart-Werte 'ch' zaehlt der
# Server nicht mit (Metrics::countValues), er hat dafuer eine eigene Grenze;
# der Agent zaehlt sie vorsichtshalber trotzdem gegen seine 4000 mit.
sub count_values {
    my ($rec) = @_;
    return 0 if ref($rec) ne 'HASH';
    my $n = 0;
    $n += scalar(keys %{ $rec->{lb} }) if ref($rec->{lb}) eq 'HASH';
    if (ref($rec->{ms}) eq 'ARRAY') {
        for my $m (@{ $rec->{ms} }) {
            next if ref($m) ne 'HASH';
            $n++ if defined $m->{rt_ms};
            $n += scalar(keys %{ $m->{v} }) if ref($m->{v}) eq 'HASH';
        }
    }
    $n += scalar(@{ $rec->{ch} }) if ref($rec->{ch}) eq 'ARRAY';
    $n += scalar(@{ $rec->{cr} }) if ref($rec->{cr}) eq 'ARRAY';
    $n += scalar(@{ $rec->{ep} }) if ref($rec->{ep}) eq 'ARRAY';
    return $n;
}

# Liefert (\@batch, $offset). $offset ist der Versatz, der NACH erfolgreicher
# Uebertragung an FM::Spool::truncate_to gehoert - nicht vorher.
#
# Abgebrochen wird immer an einer DATENSATZGRENZE, nie mitten in einem
# Datensatz: der Server nimmt ganze Datensaetze an oder gar nicht, und der
# Versatz muss zu genau den gelieferten Datensaetzen passen.
#
# Mindestens ein Datensatz geht immer mit, auch wenn er allein schon ueber
# der Wertgrenze liegt - sonst bliebe der Spool bei einem aussergewoehnlich
# grossen Datensatz fuer immer stehen. Die Gegenseite passt dazu:
# Metrics::ingest verarbeitet den ersten Datensatz ebenfalls unabhaengig von
# seiner Groesse.
#
# Der Versatz kommt unveraendert von FM::Spool::read zurueck und wird hier
# NICHT nachgerechnet. read() zaehlt beim Lesen auch die Bytes uebersprungener
# kaputter Zeilen zum Versatz (siehe dortiger Kommentar) - eine Rekonstruktion
# aus den bereits dekodierten Datensaetzen, etwa durch erneutes Kodieren nach
# JSON, kaeme an diese Bytes gar nicht mehr heran. Der Versatz waere dann zu
# klein, truncate_to schnitte zu wenig ab, und ein Teil der schon gesendeten
# Datensaetze bliebe im Spool liegen und ginge beim naechsten Poll erneut mit
# - dauerhaft und ohne dass es auffiele. Deshalb der je Datensatz waehrend des
# Lesens gemessene Versatz aus \@offsets.
sub take_samples {
    my ($dir) = @_;
    my ($recs, $offset, $offsets) = FM::Spool::read($dir, SYNC_MAX);
    return ([], 0) if !@$recs;

    my @batch;
    my $werte = 0;
    for my $i (0 .. $#$recs) {
        my $n = count_values($recs->[$i]);
        last if @batch && $werte + $n > SYNC_MAX_VALUES;
        push @batch, $recs->[$i];
        $werte += $n;
    }

    # Gehen alle gelesenen Datensaetze mit, gilt der volle Versatz des
    # Lesevorgangs - er schliesst auch kaputte Zeilen NACH dem letzten
    # gueltigen Datensatz ein, die sonst fuer immer liegen blieben.
    my $off = (scalar(@batch) == scalar(@$recs))
        ? $offset
        : $offsets->[ scalar(@batch) - 1 ];

    return (\@batch, $off);
}

# Darf der Spool nach dieser Antwort gekuerzt werden?
#
# Der Server meldet in 'records', wie viele DATENSAETZE er vollstaendig
# verarbeitet hat. Nur wenn das alle gesendeten sind, ist das Kuerzen sicher.
# Sonst bleibt der Spool stehen und der Rest geht beim naechsten Poll erneut
# mit - doppelt statt weg, wie es FM::Spool::truncate_to begruendet.
#
# Ein aelterer Server kennt das Feld nicht. Dann gilt das bisherige Verhalten
# (kuerzen): ein Agent, der wegen eines fehlenden Feldes NIE kuerzt, laesst
# den Spool volllaufen, und _enforce_limit verwirft dann vorne - genau der
# Verlust, den diese Pruefung verhindern soll.
sub may_truncate {
    my ($ans, $sent) = @_;
    return 1 if ref($ans) ne 'HASH';
    my $r = $ans->{records};
    return 1 if !defined $r || ref($r) ne '' || $r !~ /\A[0-9]+\z/;
    return ($r + 0) >= ($sent + 0) ? 1 : 0;
}

1;
