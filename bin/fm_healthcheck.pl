#!/usr/bin/perl

# Fuehrt LoxBerrys eigenen healthcheck.pl aus und meldet Warnungen/Fehler als
# Event an den Flottenserver (Nutzerwunsch 2026-09-07).
#
# Der Core fuehrt denselben Healthcheck bereits taeglich selbst aus
# (system/cron/cron.d/lbdefaults, 04:23 Uhr, danach healthcheck.pl selbst
# nochmal zufaellig bis zu sechs Stunden verzoegert) - das Ergebnis landet
# aber nur im lokalen Benachrichtigungssystem des LoxBerry, der Partner sieht
# es nicht. Dieses Skript laeuft ueber eine EIGENE Zeile in agent/cron/crontab
# zu einer festen, anderen Nachtzeit - nicht ueber cron.daily, das denselben
# Zeitpunkt wie der Core teilen wuerde.
#
# DIE VERZOEGERUNG (bis zu zwei Stunden, damit nicht alle Standorte auf
# dieselbe Sekunde fallen) SITZT IN DER CRONTAB-ZEILE SELBST, nicht hier im
# Skript (per sleep, genau wie beim Core-eigenen cron.daily/03-healthcheck).
# Damit laeuft dieses Skript bei jedem direkten Aufruf - auch manuell zum
# Testen - immer sofort. Ein eingebauter Jitter im Skript sah bei einem
# manuellen Testlauf ohne erkennbaren Grund wie ein haengendes Skript aus
# (Fund 2026-09-07, Nutzer-Rueckmeldung).

use strict;
use warnings;
use Getopt::Long;
use File::Spec;

use FindBin qw($Bin);
# Zwei Pfade, weil Repo und Installation verschieden liegen - siehe
# fm_backup.pl fuer die ausfuehrliche Begruendung.
use lib "$Bin/lib", "$Bin/../lib";

use FM::Paths;
use FM::Config;
use FM::Loxlog;
use FM::Events;
use FM::Meldung;
use FM::Healthcheck;

my ($dir, $lbhomedir, $verbose);
GetOptions(
    'dir=s'         => \$dir,
    'lbhomedir=s'   => \$lbhomedir,
    'verbose'       => \$verbose,
) or die "Aufruf: fm_healthcheck.pl --dir <konfigdir> --lbhomedir <pfad> [--verbose]\n";
die "fm_healthcheck: --dir fehlt\n" if !$dir;

my $rt = FM::Paths::laufzeit($dir);
FM::Paths::uebernehmen($dir);

# Noch nicht angemeldet ist kein Fehler - still aussteigen (wie fm_sync.pl).
my $cfg = FM::Config::load($dir);
if (!$cfg->{site}) {
    print "Noch nicht angemeldet - kein Healthcheck.\n" if $verbose;
    exit 0;
}

my $log;
# $hatte_problem haelt fest, ob dieser Lauf schon einmal WARN/ERR gemeldet
# hat (Nutzerwunsch 2026-09-08: "ein erfolgreiches Log muss mit OK
# abschliessen") - ein Healthcheck, der echte Befunde meldet, soll das im
# Log-Manager auch als WARN/ERR zeigen, nicht nachtraeglich schoengeredet
# werden. Nur ein Lauf OHNE jeden Befund bekommt am Ende die ausdrueckliche
# OK-Zeile, siehe ganz unten.
my $hatte_problem = 0;
sub say_v    { print "$_[0]\n" if $verbose; FM::Loxlog::inf($log, $_[0]); }
sub say_warn { $hatte_problem = 1; print "$_[0]\n" if $verbose; FM::Loxlog::warn($log, $_[0]); }
sub say_err  { $hatte_problem = 1; print "$_[0]\n" if $verbose; FM::Loxlog::err($log, $_[0]); }
sub say_deb  { print "$_[0]\n" if $verbose; FM::Loxlog::deb($log, $_[0]); }

$log = FM::Loxlog::start('healthcheck', 'Healthcheck-Lauf');

my $hc = $lbhomedir ? File::Spec->catfile($lbhomedir, 'sbin', 'healthcheck.pl') : undef;
if (!$hc || !-x $hc) {
    say_err('healthcheck.pl nicht gefunden oder nicht ausfuehrbar'
        . (defined $hc ? " ($hc)" : ' (kein --lbhomedir angegeben)'));
    FM::Events::add($rt, 'error', 'healthcheck', FM::Meldung->new('healthcheck_nicht_verfuegbar'), msno => 0);
    FM::Loxlog::ende($log);
    exit 1;
}

say_deb("-> $^X $hc action=check output=json");
my $json;
my $gestartet = open(my $fh, '-|', $^X, $hc, 'action=check', 'output=json');
if (!$gestartet) {
    say_err("healthcheck.pl liess sich nicht starten: $!");
    FM::Events::add($rt, 'error', 'healthcheck', FM::Meldung->new('healthcheck_nicht_gestartet'), msno => 0);
    FM::Loxlog::ende($log);
    exit 1;
}
{
    local $/;
    $json = <$fh>;
}
close $fh;
my $rc = $? >> 8;
say_deb('<- Exitcode ' . $rc . ', ' . length($json // '') . ' Byte');

my @events = FM::Healthcheck::events($json // '');

if (!@events && $rc != 0) {
    say_err("healthcheck.pl beendete sich mit Exitcode $rc, keine auswertbare Antwort");
    FM::Events::add($rt, 'error', 'healthcheck', FM::Meldung->new('healthcheck_fehlgeschlagen', $rc), msno => 0);
    FM::Loxlog::ende($log);
    exit 1;
}

for my $e (@events) {
    FM::Events::add($rt, $e->{sev}, 'healthcheck', $e->{msg}, msno => 0);
    if ($e->{sev} eq 'error') { say_err($e->{msg}); }
    else                      { say_warn($e->{msg}); }
}
say_v('Healthcheck abgeschlossen: ' . scalar(@events) . ' Ereignis(se) gemeldet');

# Nur OHNE jeden WARN/ERR dieses Laufs (siehe $hatte_problem oben) - ein
# Healthcheck mit echten Befunden soll im Log-Manager als WARN/ERR stehen
# bleiben, nicht durch ein nachtraegliches OK ueberschrieben werden.
FM::Loxlog::ok($log, 'Healthcheck ohne Befund') if !$hatte_problem;
FM::Loxlog::ende($log);
exit 0;
