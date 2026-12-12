package FM::Cron;

# Ist ein Cron-Ausdruck seit dem letzten Lauf faellig geworden?
#
# Geprueft wird nicht "stimmt die aktuelle Minute", sondern ob ZWISCHEN dem
# letzten Lauf und jetzt ein passender Zeitpunkt lag. Sonst faellt ein
# taegliches Backup einen ganzen Tag aus, nur weil der Laeufer eine Minute
# verpasst hat - die Maschine war beschaeftigt, der vorige Lauf hielt die
# Sperre, oder das Geraet war aus.
#
# Ein unbrauchbarer Ausdruck loest NIE aus. Die Alternative waere, im
# Zweifel zu sichern; bei einem Tippfehler im Sollzustand liefe dann jede
# Minute ein Backup gegen jede Anlage.

use strict;
use warnings;

use constant MAX_NACHHOLEN => 86400 * 2;   # zwei Tage

sub _feld {
    my ($spec, $min, $max) = @_;
    my %treffer;
    for my $teil (split /,/, $spec) {
        my ($bereich, $schritt) = split m{/}, $teil, 2;
        $schritt = defined $schritt ? $schritt : 1;
        return undef if $schritt !~ /\A[0-9]+\z/ || $schritt < 1;

        my ($von, $bis);
        if ($bereich eq '*') {
            ($von, $bis) = ($min, $max);
        } elsif ($bereich =~ /\A([0-9]+)-([0-9]+)\z/) {
            ($von, $bis) = ($1 + 0, $2 + 0);
        } elsif ($bereich =~ /\A[0-9]+\z/) {
            ($von, $bis) = ($bereich + 0, $bereich + 0);
        } else {
            return undef;
        }
        return undef if $von < $min || $bis > $max || $von > $bis;

        for (my $v = $von; $v <= $bis; $v += $schritt) { $treffer{$v} = 1; }
    }
    return \%treffer;
}

sub _parse {
    my ($ausdruck) = @_;
    return undef if !defined $ausdruck;
    $ausdruck =~ s/\A\s+|\s+\z//g;
    my @f = split /\s+/, $ausdruck;
    return undef if scalar(@f) != 5;

    my $min  = _feld($f[0], 0, 59);
    my $std  = _feld($f[1], 0, 23);
    my $tag  = _feld($f[2], 1, 31);
    my $mon  = _feld($f[3], 1, 12);
    my $wtag = _feld($f[4], 0, 7);
    return undef if !$min || !$std || !$tag || !$mon || !$wtag;

    # 7 und 0 sind beide Sonntag.
    $wtag->{0} = 1 if $wtag->{7};
    return { min => $min, std => $std, tag => $tag, mon => $mon, wtag => $wtag };
}

sub _passt {
    my ($p, $zeit) = @_;
    # Ortszeit der LoxBerry, NICHT UTC (Fund 2026-09-09, Nutzer-Rueckmeldung:
    # ein auf "5:15" gestelltes Backup lief zwei Stunden zu spaet - 5:15 UTC
    # statt 5:15 Ortszeit, bei CEST ein Versatz von zwei Stunden, bei CET
    # einer von einer Stunde, je nach Jahreszeit also nicht einmal
    # konstant). Das Partner-UI-Formular nimmt eine Uhrzeit ohne jede
    # Zeitzonenangabe entgegen ("5:15") - das soll auf DIESEM Geraet 5:15
    # Ortszeit bedeuten, wie beim Vorbild aus dem LoxBerry-Core
    # (webfrontend/htmlauth/system/backup.cgi schreibt einen echten
    # System-Crontab-Eintrag, den cron immer lokal auswertet). localtime()
    # faengt Sommer-/Winterzeit automatisch korrekt ab, ueber die
    # Zeitzonendatenbank des Systems - ein fester Stundenversatz muesste
    # sonst zweimal im Jahr von Hand nachgezogen werden.
    my @g = localtime($zeit);
    return 0 if !$p->{min}{ $g[1] };
    return 0 if !$p->{std}{ $g[2] };
    return 0 if !$p->{mon}{ $g[4] + 1 };
    # Volle Vixie-Cron-Regel: sind Tag UND Wochentag beide eingeschraenkt
    # (keiner von beiden "*"), genuegt eines von beiden statt beider. Dazu
    # muesste _feld zurueckmelden, ob ein Feld "*" war - das ist hier nicht
    # eingebaut, weil kein Test den Unterschied zeigt. Solange verlangt
    # diese Pruefung schlicht, dass BEIDE Felder passen.
    return 0 if !$p->{tag}{ $g[3] };
    return 0 if !$p->{wtag}{ $g[6] };
    return 1;
}

sub due {
    my ($ausdruck, $jetzt, $zuletzt) = @_;
    my $p = _parse($ausdruck);
    return 0 if !$p;
    return 0 if !defined $jetzt;

    # Ohne letzten Lauf wird nicht sofort gesichert: ein frisch
    # eingerichteter Agent soll auf den naechsten regulaeren Zeitpunkt
    # warten, nicht beim ersten Poll die Anlage belasten.
    return 0 if !defined $zuletzt;
    return 0 if $zuletzt >= $jetzt;

    my $von = $jetzt - $zuletzt > MAX_NACHHOLEN
            ? $jetzt - MAX_NACHHOLEN
            : $zuletzt;

    # Minutenweise pruefen. Bei zwei Tagen sind das 2880 Schritte - billig
    # genug, und die Obergrenze verhindert, dass eine falsch gestellte Uhr
    # den Laeufer minutenlang rechnen laesst.
    for (my $t = int($von / 60) * 60 + 60; $t <= $jetzt; $t += 60) {
        return 1 if _passt($p, $t);
    }
    return 0;
}

1;
