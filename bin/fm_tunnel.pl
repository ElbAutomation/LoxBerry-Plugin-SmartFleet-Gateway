#!/usr/bin/perl
#
# fm_tunnel.pl - Start/Stopp/Status des Support-Tunnels (Spec 4.3, 5.8).
#
# Wird als eigener Prozess aufgerufen, wie fm_backup.pl: der Auftrag
# 'tunnel_open' aus fm_sync.pl ruft --start mit den drei Feldern der
# Challenge-Antwort aus dem Auftrag (payload). --stop und --status stehen
# fuer den Handbetrieb und fuer Task 6 (Zeitlimit) bereit.
#
# Die eigentliche Pruef- und Startlogik steckt in FM::Tunnel - dieses
# Skript laedt nur, was FM::Tunnel bewusst NICHT selbst laedt: die
# LoxBerry-Umgebung fuer den Zielpunkt (lokale IP, Webserverport) und den
# zusaetzlichen Suchpfad fuer cloudflared ($lbsbindir).

use strict;
use warnings;
use FindBin qw($Bin);
# Zwei Pfade, weil Repo und Installation verschieden liegen: Im Repo ist lib/
# ein Geschwister von bin/, im Plugin-Archiv liegt es UNTER bin/ - denn
# plugininstall.pl kopiert aus dem Archiv nur bin/, config/, data/, cron/,
# templates/, webfrontend/, dpkg/ und sudoers/. Ein lib/ im Archivwurzel-
# verzeichnis wuerde stillschweigend gar nicht mitkommen, und das Plugin
# stuerbe beim ersten Lauf an einem fehlenden Modul.
use lib "$Bin/lib", "$Bin/../lib";
use Getopt::Long;
use File::Spec;

use FM::Paths;
use FM::Config;
use FM::Settings;
use FM::TunnelPw;
use FM::Tunnel;
use FM::Events;

my ($dir, $verbose, $start, $stop, $status, $enforce, $nonce, $ts, $antwort, $dauerhaft);
GetOptions(
    'dir=s'     => \$dir,
    'verbose'   => \$verbose,
    'start'     => \$start,
    'stop'      => \$stop,
    'status'    => \$status,
    'enforce'   => \$enforce,
    'nonce=s'   => \$nonce,
    'ts=s'      => \$ts,
    'antwort=s' => \$antwort,
    'dauerhaft' => \$dauerhaft,
) or die "Aufruf: fm_tunnel.pl --dir <konfigdir> --start --nonce <n> --ts <t> --antwort <hex> [--dauerhaft] | --stop | --status | --enforce [--verbose]\n";

die "fm_tunnel: --dir fehlt\n" if !$dir;
# Laufzeitdaten gehoeren nicht auf die Speicherkarte: Zustand, Spool,
# Meldungen und Sperren werden im Minutentakt geschrieben. FM::Paths legt
# sie unter /dev/shm ab und faellt auf das Konfigurationsverzeichnis
# zurueck, wenn es das nicht gibt. Die Begruendung im Einzelnen steht dort.
my $rt = FM::Paths::laufzeit($dir);
FM::Paths::uebernehmen($dir);

my $anzahl_modi = ($start ? 1 : 0) + ($stop ? 1 : 0) + ($status ? 1 : 0) + ($enforce ? 1 : 0);
die "fm_tunnel: genau eines von --start/--stop/--status/--enforce angeben\n" if $anzahl_modi != 1;

sub say_v { print "$_[0]\n" if $verbose; }

my $cfg = FM::Config::load($dir);

# Den Support-Riegel aus den Einstellungen des Betreibers nachziehen.
#
# FM::Tunnel::riegel_offen() ist eine reine Funktion und liest keine Datei -
# das Zusammenfuehren geschieht hier, wo das Konfigurationsverzeichnis bekannt
# ist. FM::Settings::get() nimmt zuerst plugin.json und faellt auf agent.json
# zurueck, damit eine Installation von vor der Aufteilung ihren gesetzten
# Riegel behaelt. Ohne diese Zeile stuende dort nach einem Plugin-Update ein
# leeres Feld - und der Riegel waere zu, obwohl der Betreiber ihn geoeffnet
# hatte.
$cfg->{tunnel_erlaubt} = FM::Settings::get($dir, 'tunnel_erlaubt', $cfg);
if (!$cfg->{site}) {
    print "fm_tunnel: Standort ist nicht angemeldet.\n";
    exit 1;
}

# --- Stopp ------------------------------------------------------------
#
# Meldet IMMER, auch wenn kein Tunnel lief: Der Auftrag tunnel_close kommt
# aus dem Fernwartung-Popup, und das wartet auf genau diese Meldung. Ohne sie
# stuende dort vier Minuten "Warte ..." und dann "keine Rueckmeldung", obwohl
# der LoxBerry den Auftrag laengst erledigt hat. Der Text ist ein Grundcode,
# den der Server uebersetzt (FM\Fernwartung::meldungText).
if ($stop) {
    FM::Tunnel::stop();
    FM::Events::add($rt, 'info', FM::Tunnel::EVENT_SRC_CLOSED, 'manuell');
    say_v('Tunnel gestoppt (falls einer lief).');
    exit 0;
}

# --- Status -------------------------------------------------------------
#
# Rein lesend, keine Nebenwirkung (anders als --enforce) - fuer den
# Handbetrieb und fuer die Sichtbarkeit vor Ort (index.cgi, Task 6). Bei
# offenem Tunnel zwei Zeilen "schluessel=wert", sonst die bisherige
# Textzeile mit RC 1.
if ($status) {
    my $pid = FM::Tunnel::pid_verfolgt();
    my $url = $pid ? FM::Tunnel::url_aus_log() : undef;
    if ($pid && $url) {
        my $ablauf = FM::Tunnel::ablauf_lesen();
        my $seit   = FM::Tunnel::start_lesen();
        print "url=$url\n";
        # ablauf=0: dauerhaft offen (Schalter im Popup der Partner-UI).
        print 'ablauf=' . (defined $ablauf ? $ablauf : '') . "\n";
        print 'seit=' . (defined $seit ? $seit : '') . "\n";
        exit 0;
    }
    print "kein Tunnel offen\n";
    exit 1;
}

# --- Durchsetzen des Zeitlimits ------------------------------------------
#
# Wird von fm_sync.pl bei JEDEM Poll aufgerufen (Spec 5.8: 60 Minuten, auch
# ohne tunnel_close). FM::Tunnel::durchsetzen() traegt bereits die ganze
# Zustandsmaschine; dieses Skript reicht nur die Schliessungsmeldung an den
# Server weiter, wenn eine Schliessung stattgefunden hat - und zwar genau
# einmal pro Schliessung (siehe der Kommentar bei durchsetzen()).
if ($enforce) {
    my $ergebnis = FM::Tunnel::durchsetzen(riegel => FM::Tunnel::riegel_offen($cfg));
    if ($ergebnis->{status} eq 'geschlossen') {
        my $grund = defined $ergebnis->{grund} ? $ergebnis->{grund} : 'unbekannt';
        # Grundcode (zeitlimit, nicht_mehr_aktiv, kein_zeitstempel), vom
        # Server uebersetzt.
        FM::Events::add($rt, 'info', FM::Tunnel::EVENT_SRC_CLOSED, $grund);
        say_v("Tunnel beendet: $grund");
    }
    else {
        say_v("Tunnel-Status: $ergebnis->{status}");
    }
    exit 0;
}

# --- Start ----------------------------------------------------------------
# LoxBerry::System ist nur auf einem echten LoxBerry vorhanden - weiches
# Laden wie in fm_collect.pl: get_localip() steht in KEINER Exportliste,
# lbwebserverport() zwar schon, wird hier aber aus demselben Grund trotzdem
# vollqualifiziert aufgerufen - ein Import, der bei einer der beiden
# Funktionen stirbt, ist schlechter als zwei gleich aussehende Aufrufe.
# Fehlt das Modul,
# bleibt der Zielpunkt undef - FM::Tunnel::start() meldet das sauber als
# 'kein Zielpunkt angegeben', statt dieses Skript sterben zu lassen. Die
# ersten drei Stufen (Riegel, Zeitfenster, HMAC) brauchen LoxBerry::System
# ohnehin nicht.
my $get_localip;
my $lbwebserverport;
my $lbsbindir;
{
    my $ok = eval {
        require LoxBerry::System;
        no strict 'refs';
        for my $f (qw(get_localip lbwebserverport)) {
            die "LoxBerry::System::$f fehlt\n" if !defined &{"LoxBerry::System::$f"};
        }
        $get_localip     = \&LoxBerry::System::get_localip;
        $lbwebserverport = \&LoxBerry::System::lbwebserverport;
        # 'used only once': dieses Skript liest die Paketvariable kein
        # zweites Mal - kein Tippfehler, sondern der einzige Zugriff, den
        # es braucht. no warnings hier statt global, damit ein echter
        # Tippfehler anderswo im Skript weiter auffiele.
        no warnings 'once';
        $lbsbindir       = $LoxBerry::System::lbsbindir;
        1;
    };
    say_v('LoxBerry::System ist hier nicht verfuegbar - kein Zielpunkt ermittelbar.') if !$ok;
}

my $ziel_url;
if ($get_localip && $lbwebserverport) {
    $ziel_url = 'http://' . $get_localip->() . ':' . $lbwebserverport->();
}
my @zusatzpfade;
push @zusatzpfade, File::Spec->catfile($lbsbindir, 'cloudflared') if $lbsbindir;

my $K = FM::TunnelPw::laden($dir);

my ($ok, $ergebnis) = FM::Tunnel::oeffnen(
    cfg         => $cfg,
    K           => $K,
    nonce       => $nonce,
    ts          => $ts,
    antwort     => $antwort,
    ziel_url    => $ziel_url,
    zusatzpfade => \@zusatzpfade,
    dauerhaft   => ($dauerhaft ? 1 : 0),
);

if ($ok) {
    # Uebertragen wird ausschliesslich ueber den Meldungskanal (FM::Events ->
    # fm_event) - kein eigener Rueckkanal fuer eine einzelne Zeile Text
    # (Task-Auftrag). Server-seitig loescht Events::forgetTunnelUrl() diese
    # Zeile wieder, sobald eine 'tunnel_closed'-Meldung eintrifft.
    #
    # Der Rueckgabewert wird AUSGEWERTET. FM::Events::add() wirft nie, sondern
    # meldet einen Fehlschlag mit 0 zurueck (voller Spool, Verzeichnis nicht
    # anlegbar, Platte voll) - fuer eine wiederholte Messwert-Meldung ist das
    # richtig, hier nicht: Die URL kommt genau EINMAL. Geht sie verloren,
    # laeuft ein Tunnel, dessen Adresse niemand kennt - offen und unsichtbar,
    # bis das Zeitlimit greift. Genau der Zustand, den Spec 5.8 als
    # "wahrscheinlichsten realen Sicherheitsvorfall" bezeichnet.
    #
    # Deshalb: Meldung gescheitert -> Tunnel wieder zu. Ein nicht geoeffneter
    # Tunnel ist ein sichtbarer Fehlschlag, ein unsichtbar offener nicht.
    # detail = Ablaufzeitpunkt (Epoche), damit das Popup "schliesst
    # automatisch um" aus dem Wert des Agents zeigt, nicht aus einer Schaetzung.
    my $ablauf = FM::Tunnel::ablauf_lesen();
    if (!FM::Events::add($rt, 'info', FM::Tunnel::EVENT_SRC_URL, $ergebnis,
                         (defined $ablauf ? (detail => "$ablauf") : ()))) {
        say_v('URL-Meldung fehlgeschlagen - Tunnel wird wieder geschlossen');
        FM::Tunnel::stop();
        print "meldung_fehlgeschlagen\n";
        exit 1;
    }
    say_v("Tunnel gestartet: $ergebnis");
    print "$ergebnis\n";
    exit 0;
}

# Fehlschlag als Systemstatus-Meldung: $ergebnis ist ein Code aus
# FM::Tunnel (riegel_geschlossen, hmac_falsch, keine_url, ...). Das Popup der
# Partner-UI zeigt ihn uebersetzt an, der Systemstatus ebenso. Ein
# unvollstaendiger Aufruf (fehlende Felder) kommt hier gar nicht erst an -
# den faengt schon der Handler in fm_sync.pl ab und meldet ihn selbst.
FM::Events::add($rt, 'error', FM::Tunnel::EVENT_SRC_ERROR, $ergebnis);
say_v("Tunnel nicht gestartet: $ergebnis");
print "$ergebnis\n";
exit 1;
