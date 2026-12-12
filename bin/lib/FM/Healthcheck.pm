package FM::Healthcheck;

# Wertet die JSON-Ausgabe von LoxBerrys eigenem healthcheck.pl aus.
#
# Der Core fuehrt den Healthcheck bereits taeglich selbst aus
# (system/cron/cron.d/lbdefaults, 04:23 Uhr, danach healthcheck.pl selbst
# nochmal zufaellig bis zu sechs Stunden verzoegert) - das Ergebnis landet
# aber nur im lokalen Benachrichtigungssystem des LoxBerry, der Partner sieht
# es nicht. Nutzerwunsch 2026-09-07: das Client-Plugin soll denselben
# Healthcheck zusaetzlich zu einer eigenen, festen Nachtzeit ausfuehren und
# Warnungen/Fehler als Event an den Server melden.
#
# status-Werte aus healthcheck.pl (dortiger Kopfkommentar): leer=Unknown
# (grau), 3=Error (rot), 4=Warning (gelb), 5=OK (gruen), 6=Info (blau). Nur
# 3 und 4 sind ein Grund fuer ein Event - OK/Info/Unknown sind Routine.

use strict;
use warnings;
use JSON::PP;

my %SEV = ( 3 => 'error', 4 => 'warn' );

# events($json_text) -> Liste von {sev, msg}, eine je betroffener Pruefung.
#
# Stirbt nie - jede kaputte/leere/unerwartet geformte Antwort ergibt eine
# leere Liste statt einer Ausnahme. Der Aufrufer meldet gerade den Zustand
# des Systems; wenn schon DAS Auswerten stirbt, wuerde die eigentliche
# Meldung mit verschwinden.
sub events {
    my ($json_text) = @_;
    my $checks = eval { JSON::PP->new->decode($json_text) };
    return () if !$checks || ref($checks) ne 'ARRAY';

    my @out;
    for my $c (@$checks) {
        next if ref($c) ne 'HASH';
        my $status = $c->{status};
        next if !defined $status;
        my $sev = $SEV{$status};
        next if !$sev;

        my $titel = (defined $c->{title} && $c->{title} ne '')
            ? $c->{title} : (defined $c->{sub} && $c->{sub} ne '' ? $c->{sub} : 'Pruefung');
        my $ergebnis = (defined $c->{result} && $c->{result} ne '')
            ? $c->{result} : '(kein Ergebnistext)';
        push @out, { sev => $sev, msg => "$titel: $ergebnis" };
    }
    return @out;
}

1;
