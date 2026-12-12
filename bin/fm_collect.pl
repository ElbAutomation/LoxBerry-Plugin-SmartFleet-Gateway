#!/usr/bin/perl
#
# fm_collect.pl - der Sammler. Laeuft aus cron.01min, sammelt aber nur alle
# paar Minuten.
#
# Die Selbstdrosselung ist Absicht: das Intervall kommt vom Server im
# Sollzustand, und so laesst es sich zentral aendern, ohne eine Datei auf dem
# LoxBerry anzufassen. Das Muster ist von Stats4Lox uebernommen.
#
# Der Sammler spricht NIE mit dem Flottenserver. Er schreibt in den Spool, der
# Transporter leert ihn. Ist der Server tagelang weg, sammelt der Agent
# weiter - und der Miniserver merkt von Serverproblemen nichts.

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
use Time::HiRes qw(time);
use FM::Paths;
use FM::Config;
use FM::Settings;
use FM::State;
use FM::Spool;
use FM::Catalog;
use FM::Miniserver;
use FM::Linfo;
use FM::Geraeteupdate;
use FM::Http;
use FM::Collect;
use FM::Events;
use FM::Loxlog;

# --dry-run (Nutzerwunsch 2026-09-07: der Verbindungstest soll dieselbe
# Prozedur ausloesen koennen, die sonst alle paar Minuten laeuft) ist
# BEWUSST kein "--force": "KEINE LOKALE UEBERSTEUERUNG" (siehe Kommentar
# bei $interval unten) gilt weiter - das Sammelintervall selbst aendert
# sich dadurch nicht. --dry-run umgeht nur die FAELLIGKEITSPRUEFUNG fuer
# EINEN einmaligen Diagnoselauf, schreibt aber NICHTS fort: kein
# collect_next, kein ms_ident/ms_messages-Zwischenspeicher, kein Spool-
# Eintrag. Der naechste reguläre Lauf sieht denselben Stand vor wie ohne
# den Testlauf. Genau wie --dry-run in fm_backup.pl.
my ($dir, $verbose, $dry);
GetOptions('dir=s' => \$dir, 'verbose' => \$verbose, 'dry-run' => \$dry)
    or die "Aufruf: fm_collect.pl --dir <konfigdir> [--verbose] [--dry-run]\n";
die "fm_collect: --dir fehlt\n" if !$dir;
# Laufzeitdaten gehoeren nicht auf die Speicherkarte: Zustand, Spool,
# Meldungen und Sperren werden im Minutentakt geschrieben. FM::Paths legt
# sie unter /dev/shm ab und faellt auf das Konfigurationsverzeichnis
# zurueck, wenn es das nicht gibt. Die Begruendung im Einzelnen steht dort.
my $rt = FM::Paths::laufzeit($dir);
FM::Paths::uebernehmen($dir);

# EIN Ausgabepunkt, mehrere Ziele - wie fm_backup.pl/fm_sync.pl (Fund
# 2026-09-07: fm_collect.pl fuehrte bis dahin UEBERHAUPT kein Logfile, nur
# --verbose auf der Konsole - der Sammler war im Log-Manager unsichtbar,
# selbst auf Debug gestellt). log_oeffnen() wird erst aufgerufen, wenn
# wirklich gesammelt wird (nicht bei "Intervall noch nicht erreicht") -
# sonst waere es wieder ein Logfile fuer 1440 fast-leere Laeufe am Tag.
my $log;
sub log_oeffnen {
    return if $log;
    $log = FM::Loxlog::start('collect', 'Sammellauf');
}
sub say_v   { my $t = "@_"; print "$t\n" if $verbose; FM::Loxlog::inf($log, $t); }
sub say_err { my $t = "@_"; print "$t\n" if $verbose; FM::Loxlog::err($log, $t); }
# Debug: die rohe Kommunikation mit dem Miniserver - "ob er sich mit den
# Credentials aus general.json erfolgreich einloggen kann" (Nutzerwunsch
# 2026-09-07). Erscheint im Logfile nur bei Loglevel 7, --verbose zeigt es
# zusaetzlich auf der Konsole.
sub say_deb { my $t = "@_"; print "$t\n" if $verbose; FM::Loxlog::deb($log, $t); }

# Die eindeutige LoxBerry-ID (Datei unter $lbsconfigdir, 0600 loxberry:
# loxberry - lesbar, weil dieser Sammler unter dem loxberry-User laeuft).
# Kein fester Pfad: $lbsconfigdir kommt aus LoxBerry::System, nicht hart
# geschrieben (CLAUDE.md: "kein hart kodierter LoxBerry-Basispfad"). Ein
# blosser Dateizugriff wie general.json/lbfriendlyname() - kein eigener
# Parser noetig, der Inhalt ist ein roher String ohne Struktur (an der
# Testmaschine nachgesehen: 128 Zeichen, kein Zeilenumbruch). Fehlt die
# Datei oder ist sie nicht lesbar (kein LoxBerry-User, aeltere/fremde
# Installation), liefert diese Funktion still undef - derselbe Umgang wie
# beim Rest dieses Skripts.
#
# "no warnings 'once'": LoxBerry::System wird weich geladen (require zur
# Laufzeit), zur Kompilierzeit kennt Perl die Paketvariable also nicht und
# meldete sie bei JEDEM Lauf als "used only once: possible typo" - jede
# Minute eine Zeile im Cron-Log auf der RAM-Disk.
sub lb_id_lesen {
    no warnings 'once';
    my $pfad = "$LoxBerry::System::lbsconfigdir/loxberryid.cfg";
    open(my $fh, '<', $pfad) or return undef;
    local $/;
    my $inhalt = <$fh>;
    close($fh);
    return undef if !defined $inhalt;
    $inhalt =~ s/^\s+|\s+$//g;
    return $inhalt ne '' ? $inhalt : undef;
}

# LoxBerry::System ist nur auf einem echten LoxBerry vorhanden - dieses
# Skript soll auch ohne installierten LoxBerry starten koennen (Tests,
# Entwicklung), deshalb ist das Nachladen weich: fehlt das Modul, beendet
# sich der Sammler still statt zu sterben. Ohne Miniserverliste und ohne
# Linfo-Port gibt es ohnehin nichts zu sammeln. Kein hart kodierter
# LoxBerry-Basispfad noetig, `require` findet das Modul ueber @INC/PERL5LIB
# der Installation.
my $lbwebserverport;
my $get_miniservers;
my $lbfriendlyname;
my $lbversion;
{
    # Vollqualifiziert aufgerufen statt importiert: get_miniservers() steht
    # nicht in LoxBerry::System's @EXPORT/@EXPORT_OK, ein import() dafuer
    # stirbt mit "is not exported". lbfriendlyname() STEHT zwar in @EXPORT
    # (anders als get_miniservers), wird hier aber aus Konsistenz genauso
    # vollqualifiziert behandelt wie die anderen - eine einzige Pruef- und
    # Ladelogik fuer alle vier, kein Sonderfall fuer die exportierten
    # Funktionen dazwischen. lbversion() steht wie get_miniservers() NICHT
    # in @EXPORT (Skill 'loxberry', core-libs.md) und liefert dieselbe
    # Zeichenkette wie general.json/Base.Version (an der Testmaschine
    # nachgesehen: "4.0.0.15").
    my $ok = eval {
        require LoxBerry::System;
        # \&Paket::sub scheitert NICHT bei fehlender Funktion - Perl legt
        # dafuer eine leere Vorwaertsdeklaration an, und der Fehler kaeme
        # erst beim Aufruf, ausserhalb dieses eval (kein weicher Fall mehr).
        # Deshalb hier ausdruecklich pruefen, dass alle vier Funktionen
        # wirklich definiert sind, und selbst sterben, wenn nicht - dann
        # greift der bestehende Fehlerzweig unten.
        {
            no strict 'refs';
            for my $f (qw(lbwebserverport get_miniservers lbfriendlyname lbversion)) {
                die "LoxBerry::System::$f fehlt\n"
                    if !defined &{"LoxBerry::System::$f"};
            }
        }
        $lbwebserverport = \&LoxBerry::System::lbwebserverport;
        $get_miniservers = \&LoxBerry::System::get_miniservers;
        $lbfriendlyname  = \&LoxBerry::System::lbfriendlyname;
        $lbversion       = \&LoxBerry::System::lbversion;
        1;
    };
    if (!$ok) {
        say_v('LoxBerry::System ist hier nicht verfuegbar - der Sammler beendet sich.');
        exit 0;
    }
}

# Eine eigene Sperre, getrennt von der des Transporters: die beiden duerfen
# gleichzeitig laufen, jeder aber nur einmal.
my $lock = FM::State::lock($rt, 'collect');
if (!$lock) {
    say_v('Ein anderer Sammellauf ist aktiv - dieser beendet sich.');
    exit 0;
}

my $cfg = FM::Config::load($dir);
if (!$cfg->{site}) {
    say_v('Standort ist nicht angemeldet.');
    exit 0;
}

my $state = FM::State::load($rt);
my $desired = ref($state->{desired}) eq 'HASH' ? $state->{desired} : {};
my $tcfg = ref($desired->{telemetry}) eq 'HASH' ? $desired->{telemetry} : {};
my $interval = $tcfg->{interval} && $tcfg->{interval} >= 60 ? $tcfg->{interval} : 300;

# KEINE LOKALE UEBERSTEUERUNG. Das Sammelintervall bestimmt allein der
# Server.
#
# Hier stand einmal eine: Wer einen Grund vor Ort hat, sollte den Takt
# heruntersetzen koennen. Der Preis dafuer ist zu hoch. Ein Standort, der
# jede Minute statt alle fuenf sammelt, schickt die fuenffache Datenmenge an
# einen Server, der fuer zwanzig Standorte ausgelegt ist - und der Partner
# sieht in seiner Oberflaeche weiterhin den Wert, den ER gesetzt hat. Die
# Ursache waere nur auf dem Geraet zu finden, an das er nicht herankommt.
#
# Wer den Takt aendern will, aendert ihn am Server. Dort steht er richtig:
# Wer die Last traegt, bestimmt sie auch.

my $now = time();
if (!$dry && !FM::Collect::due($state, $now, $interval)) {
    say_v('Intervall noch nicht erreicht.');
    exit 0;
}
log_oeffnen();
$state->{collect_next} = int($now) + $interval if !$dry;

# Sofort speichern, nicht erst am Ende.
#
# Alles ab hier kann sterben - FM::Spool::append trifft als erstes eine volle
# Ramdisk. Stuende der Speicherpunkt erst hinter dem Sammeln, waere die
# Drosselung nach so einem Absturz wirkungslos: der Agent fragte JEDE Minute
# statt alle fuenf saemtliche Endpunkte jedes Miniservers ab, auf einer
# fremden Anlage, unbeaufsichtigt. Der Preis ist umgekehrt harmlos - stirbt
# der Lauf, faellt eine Messung aus.
#
# --dry-run schreibt NICHTS fort (siehe Kommentar bei $dry oben) - auch
# diesen Zeitpunkt nicht.
FM::State::save($rt, $state) if !$dry;

# --- LoxBerry ---
# Nicht gesetzt bedeutet Vorgabe, ausdruecklich leer bedeutet nichts (Spec
# 5.3, "jede einzeln abschaltbar") - die Unterscheidung trifft
# FM::Catalog::select.
my $lb_metrics = FM::Catalog::select([ FM::Catalog::loxberry_all() ], $tcfg->{loxberry});
my $lb_values  = {};
if (@$lb_metrics) {
    my $port = $lbwebserverport->() || 80;
    my $lb_url = "http://localhost:$port/system/tools/linfo/index.php?out=json";
    my ($v, $lb_missing, $lb_err) = FM::Linfo::collect($lb_url, $lb_metrics);
    $lb_values = $v;
    # Die Liste der fehlenden Metriken wird NUR protokolliert, nicht
    # gesendet: der Server hat keinen Verwerter dafuer (Abschlussfund 7).
    # Dieselbe Entscheidung gilt fuer die Miniserver-Seite.
    say_v("LoxBerry: " . scalar(keys %$lb_values) . " Werte"
          . (@$lb_missing ? ', fehlend: ' . join(',', @$lb_missing) : '')
          . ($lb_err ? " ($lb_err)" : ''));
}
else {
    say_v('LoxBerry-Telemetrie ist fuer diesen Standort abgeschaltet.');
}

# --- Miniserver ---
my $ms_metrics = FM::Catalog::select([ FM::Catalog::miniserver_all() ], $tcfg->{miniserver});

# Das Anlagen-Inventar ist die vierte Kategorie aus Spec 5.3 und deshalb
# ebenso einzeln abschaltbar: telemetry.inventory = 0. Nicht gesetzt heisst
# an, wie bisher.
my $want_inventory = (exists $tcfg->{inventory} && !$tcfg->{inventory}) ? 0 : 1;

# Der Geraetebaum ist eine vierte, unabhaengig abschaltbare Kategorie
# (Spec 5.3-Muster wie telemetry.inventory) - Vorgabe AN. Der Drosselfaktor
# kommt ebenfalls vom Server (desired.telemetry.devicetree_every), Vorgabe 3 -
# noch keine Server-UI schreibt dieses Feld, genau wie bei "interval" und
# "inventory" heute schon (siehe FM::Collect::devicetree_due()).
my $want_devicetree = (exists $tcfg->{devicetree} && !$tcfg->{devicetree}) ? 0 : 1;
my $devtree_every = ($tcfg->{devicetree_every} && $tcfg->{devicetree_every} >= 1) ? $tcfg->{devicetree_every} : 3;

my %miniservers = $get_miniservers->();
# Nur die Miniserver, die dieses Geraet uebertraegt (Plugin-Einstellung).
%miniservers = FM::Miniserver::auswahl(\%miniservers, FM::Settings::get($dir, 'ms_weglassen', {}));

# Nur lokal angebundene Miniserver werden an den Server gemeldet - siehe
# FM::Miniserver::ist_lokal() fuer den Grund (Lizenzgrenze umgeht sonst
# beliebig viele per Cloud DNS angebundene fremde Miniserver).
for my $msno (keys %miniservers) {
    next if FM::Miniserver::ist_lokal($miniservers{$msno});
    say_v("Miniserver $msno: per Cloud DNS angebunden - wird nicht gemeldet");
    delete $miniservers{$msno};
}

my @ms_records;

# Die UUID der Geraeteueberwachung steht in der Strukturdatei. Die ist 277 KB
# gross, deshalb wird sie nur geholt, wenn LoxAPPversion3 sich geaendert hat.
# Nur unter derselben Kopplung (FM::Collect::ident_cache).
my $ident_cache = FM::Collect::ident_cache($state, $cfg->{site});
# Werte, die ein Miniserver nicht liefert, werden 24 Stunden lang nicht mehr
# abgefragt (FM::Collect::FEHLT_PRUEFUNG). Der Zwischenspeicher liegt im
# Zustand auf der RAM-Disk: nach einem Neustart wird einmal neu geprueft.
my $fehlt_cache = ref($state->{ms_fehlt}) eq 'HASH' ? $state->{ms_fehlt} : {};

if (!@$ms_metrics && !$want_inventory) {
    say_v('Miniserver-Telemetrie und Inventar sind fuer diesen Standort abgeschaltet.');
}
else {
    for my $msno (sort { $a <=> $b } keys %miniservers) {
        my ($rec, $missing) = FM::Collect::miniserver_record(
            $miniservers{$msno}, $msno, $ms_metrics, $ident_cache, $now,
            inventory => $want_inventory, devicetree => $want_devicetree,
            devicetree_interval => $interval, devicetree_every => $devtree_every,
            fehlt => $fehlt_cache, sagen => \&say_deb);
        push @ms_records, $rec;
        # Auch hier: fehlende Metriken nur ins Protokoll, nicht auf die
        # Leitung (Abschlussfund 7).
        say_v("Miniserver $msno: " . scalar(keys %{ $rec->{v} }) . " Werte, "
              . "erreichbar=$rec->{reachable}"
              . (exists $rec->{devtree} ? ', Geraetebaum aktualisiert' : '')
              . (@$missing ? ', fehlend: ' . join(',', @$missing) : ''));
    }
}

$state->{ms_ident} = $ident_cache if !$dry;
$state->{ms_ident_site} = $cfg->{site} if !$dry;
$state->{ms_fehlt} = $fehlt_cache if !$dry;

# --- Systemmeldungen (MessageCenter) ---
#
# Der Miniserver kann diese Meldungen nicht selbst an den Server schicken -
# das muss der Agent tun, der ihn direkt erreicht (Nutzerwunsch). Eigener
# Kanal, unabhaengig vom Metrik-Spool: Events::add() (events.jsonl), nicht
# der Sample-Record oben - eine Systemmeldung ist kein Messwert.
#
# An die UUID aus dem Inventar-Zwischenspeicher gebunden, NICHT an
# $want_inventory: Ist Inventar zwischenzeitlich abgeschaltet worden, bleibt
# die zuletzt bekannte UUID im Cache stehen und die Meldungen laufen weiter -
# ein Standort, der Inventar abschaltet, soll nicht zugleich stillschweigend
# alle Systemmeldungen verlieren.
my $ms_messages_seen = ref($state->{ms_messages}) eq 'HASH' ? $state->{ms_messages} : {};
for my $msno (sort { $a <=> $b } keys %miniservers) {
    my $mc_uuid = $ident_cache->{$msno} ? $ident_cache->{$msno}{message_center_uuid} : undef;
    next if !defined $mc_uuid || $mc_uuid eq '';

    my @entries = FM::Miniserver::messages($miniservers{$msno}, $mc_uuid, \&say_deb);
    my $seen_vorher = ref($ms_messages_seen->{$msno}) eq 'HASH' ? $ms_messages_seen->{$msno} : {};
    my $rooms = $ident_cache->{$msno} ? $ident_cache->{$msno}{rooms} : {};
    my ($events, $seen_nachher) = FM::Collect::ms_message_events(\@entries, $seen_vorher, $rooms);
    $ms_messages_seen->{$msno} = $seen_nachher;

    for my $ev (@$events) {
        my %opt = (msno => $msno);
        $opt{room}   = $ev->{room}   if defined $ev->{room};
        $opt{detail} = $ev->{detail} if defined $ev->{detail};
        FM::Events::add($rt, $ev->{sev}, $ev->{src}, $ev->{msg}, %opt);
    }
    say_v("Miniserver $msno: " . scalar(@entries) . " Systemmeldung(en), "
          . scalar(@$events) . " davon gemeldet/behoben") if @entries || @$events;
}
$state->{ms_messages} = $ms_messages_seen if !$dry;

# --dry-run legt nichts in den Spool - das waere ein echter, an den Server
# gehender Messwert ausserhalb des konfigurierten Takts, genau das, was
# "KEINE LOKALE UEBERSTEUERUNG" oben verhindern soll. Der Testlauf zeigt
# nur, was er sehen WUERDE.
if (!$dry) {
    my $rec = FM::Collect::build_record(
        int($now), $lb_values, ((!@$ms_metrics && !$want_inventory) ? undef : \@ms_records),
        $lbfriendlyname->(), $lbversion->(), lb_id_lesen());
    # Updates der Geraete (Spec 2026-10-06-geraete-updates, 4.3): eigene Version,
    # Auto-Update-Stufe und - einmal am Tag aus der release.cfg - die verfuegbare
    # Version. lb_version ist die des LoxBerry, nicht die des Plugins.
    eval {
        my $e = FM::Geraeteupdate::eigene();
        if ($e) {
            $rec->{lb_plugin_version} = $e->{version} if defined $e->{version} && $e->{version} ne '';
            $rec->{lb_update_stufe} = $e->{stufe} + 0 if defined $e->{stufe} && $e->{stufe} =~ /\A[0-4]\z/;
            my $v = FM::Geraeteupdate::verfuegbar_pruefen($rt, int($now), $e->{releasecfg},
                sub { my ($s, $c) = FM::Http::get_extern($_[0]); return ($s, $c); });
            $rec->{lb_update_verfuegbar} = $v if defined $v;
        }
        1;
    };
    FM::Spool::append($rt, $rec);
    FM::State::save($rt, $state);
    say_v('Spool: ' . FM::Spool::size($rt) . ' Byte');
}
else {
    say_v('Testlauf (--dry-run): nichts wurde in den Spool gelegt oder gespeichert.');
}
# ok() statt say_v() fuer die Schlusszeile (Nutzerwunsch 2026-09-08, "ein
# erfolgreiches Log muss mit OK abschliessen") - dieser Sammellauf hat sonst
# nur INF gemeldet, say_err() steht in diesem Skript zwar bereit, wird aber
# nirgends erreicht, ohne dass der Lauf vorher schon beendet waere. Ohne
# diese Zeile blieb ein vollstaendig erfolgreicher Sammellauf im Log-Manager
# auf INFO stehen.
FM::Loxlog::ok($log, 'Sammellauf abgeschlossen');
FM::Loxlog::ende($log);
exit 0;
