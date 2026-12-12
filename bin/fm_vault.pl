#!/usr/bin/perl

# Reiht die Miniserver-Passwoerter fuer den SmartFleet-Tresor ein.
#
# Laeuft aus dem Minutentakt, VOR fm_sync.pl, damit ein geaenderter Wert noch
# im selben Lauf hinausgeht. Ohne gueltiges Opt-in tut das Skript nichts und
# sagt nichts - das ist der Normalfall. Verschluesselt wird nur, wenn der
# Schluessel des Servers gepinnt ist und sich das Passwort geaendert hat
# (FM::Vault::ms_einreihen). Ohne --verbose ist das Skript still, Fehler gehen
# nach STDERR.

use strict;
use warnings;
use Getopt::Long;

use FindBin qw($Bin);
# Zwei Pfade, weil Repo und Installation verschieden liegen: Im Repo ist lib/
# ein Geschwister von bin/, im Plugin-Archiv liegt es UNTER bin/.
use lib "$Bin/lib", "$Bin/../lib";

use FM::Config;
use FM::Miniserver;
use FM::Settings;
use FM::Vault;

my ($dir, $verbose);
GetOptions('dir=s' => \$dir, 'verbose' => \$verbose)
    or die "Aufruf: fm_vault.pl --dir <konfigdir> [--verbose]\n";
die "fm_vault: --dir fehlt\n" if !$dir;

sub say_v { print "@_\n" if $verbose; }

if (!eval { FM::Vault::optin_gueltig($dir) }) {
    say_v('Kein gueltiges Opt-in - nichts zu tun.');
    exit 0;
}

my $sitekey = eval { FM::Vault::_slurp(FM::Config::keyfile($dir)) };
if (!defined $sitekey || !length($sitekey)) {
    say_v('Kein site.key - der Laeufer beendet sich.');
    exit 0;
}

# Das Tunnel-Passwort (Fernwartung) liegt auf dem LoxBerry und geht auch ohne
# LoxBerry::System und ohne Namen vom Server in den Tresor, sobald ein Pin da ist.
my $t = FM::Vault::tunnel_einreihen_gespeichert($dir, $sitekey);
say_v('Tunnel-Passwort: ' . ($t ? 'eingereiht' : 'nichts einzureihen'));

# LoxBerry::System weich laden. get_miniservers steht in KEINER Exportliste
# - ein import dafuer stirbt. Und \&Paket::sub scheitert nicht, wenn die
# Funktion fehlt: Perl legt eine leere Vorwaertsdeklaration an, der Fehler
# kaeme erst beim Aufruf, ausserhalb des eval.
my $ok_lb = eval {
    require LoxBerry::System;
    no strict 'refs';
    die "get_miniservers fehlt\n"
        if !defined &{"LoxBerry::System::get_miniservers"};
    1;
};
if (!$ok_lb) {
    say_v('LoxBerry::System ist hier nicht verfuegbar - der Laeufer beendet sich.');
    exit 0;
}

# Die Eintraege tragen den Namen, den der Miniserver in der WebUI des Servers hat
# (auch einen benutzerdefinierten). Der Server schickt ihn mit der Poll-Antwort;
# solange noch keine Antwort mit Namen da ist, wird noch nichts gesendet -
# sonst ginge zuerst ein anderer Name (der des LoxBerry) in den Tresor.
if (!FM::Vault::namen_bekannt($dir)) {
    say_v('Noch keine Anzeigenamen vom Server - der Laeufer beendet sich.');
    exit 0;
}

my %miniservers = LoxBerry::System::get_miniservers();
# Nur die Miniserver, die dieses Geraet uebertraegt (Plugin-Einstellung) -
# die Passwoerter weggelassener versiegelt das Gateway, das sie uebertraegt.
%miniservers = FM::Miniserver::auswahl(\%miniservers, FM::Settings::get($dir, 'ms_weglassen', {}));

# Nur lokal angebundene Miniserver, wie bei Telemetrie und Backup - siehe
# FM::Miniserver::ist_lokal() fuer den Grund (Lizenzgrenze). ist_lokal()
# liefert 1 fuer lokal: ueberspringen wird also, was NICHT lokal ist.
for my $msno (sort { $a <=> $b } keys %miniservers) {
    my $ms = $miniservers{$msno};
    if (!FM::Miniserver::ist_lokal($ms)) {
        say_v("Miniserver $msno: per Cloud DNS angebunden - wird nicht eingereiht");
        next;
    }
    my $pw = FM::Miniserver::backup_passwort($ms);
    next if !defined $pw;
    my ($user) = split(/:/, ($ms->{Credentials_RAW} // ''), 2);
    my $name = FM::Vault::server_name($dir, $msno);
    $name = FM::Vault::zeichen($ms->{Name} // '') if !defined $name;   # dem Server noch unbekannt: Name vom LoxBerry
    my $r = FM::Vault::ms_einreihen($dir, $sitekey, $msno, $name, ($user // ''), $pw);
    say_v("Miniserver $msno: " . ($r ? 'eingereiht' : 'nichts einzureihen'));
}

exit 0;
