#!/usr/bin/perl
#
# fm_sync.pl - der Minutentakt. Laeuft aus cron.01min.
#
# Kein Daemon: kein PID-Management, kein Watchdog, keine Zombies. Ein
# abgestuerzter Agent ist eine Minute spaeter wieder da. Der Preis ist
# Latenz - ein Auftrag wird bis zu 60 Sekunden spaeter ausgefuehrt.
#
# Der Ablauf:
#   1. Sperre holen, sonst still beenden
#   2. Rumpf bauen: Sequenz, Zeit, offene Quittungen
#   3. signieren und senden
#   4. Antwortsignatur gegen den beim Enrollment gemerkten Serverschluessel
#      pruefen - erst danach wird die Antwort ueberhaupt gelesen
#   5. Sollzustand merken, Auftraege ausfuehren, Quittungen fuer den
#      naechsten Lauf zuruecklegen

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
use JSON::PP;
use FM::B64 qw(b64u_decode);
use FM::Paths;
use FM::Config;
use FM::Loxlog;
use FM::Settings;
use FM::State;
use FM::Sig;
use FM::Http;
use FM::Jobs qw(run_jobs);
use FM::Selftest;
use FM::Sync;
use FM::Spool;
use FM::Events;
use FM::Meldung;
use FM::Vault;
use FM::Backup::Sfx1;
use FM::Geraeteupdate;
use POSIX ();
use FM::Chart;
use FM::Element;
use File::Spec;

# ACHTUNG: Jedes Modul, dessen Funktionen hier aufgerufen werden, muss oben
# stehen - auch wenn es zufaellig schon ueber ein anderes geladen wird.
#
# FM::Events fehlte, und der Durchstich starb mit "Undefined subroutine
# &FM::Events::MAX_PER_POLL". Kein Test hatte es bemerkt: die Testdateien
# laden ihre Module selbst, und die Perl-Tests rufen dieses Skript gar nicht
# als Ganzes auf. FM::Spool lief nur deshalb, weil FM::Sync es mitzieht -
# das ist Zufall und kein Vertrag.

my ($dir, $verbose, $mit_log);
# --nachpoll: der eine sofortige Folgelauf nach einem Fernwartungsauftrag
# (siehe ganz unten). Er startet selbst keinen weiteren.
my $nachpoll;
GetOptions('dir=s' => \$dir, 'verbose' => \$verbose, 'log' => \$mit_log, 'nachpoll' => \$nachpoll)
    or die "Aufruf: fm_sync.pl --dir <konfigdir> [--verbose]\n";
die "fm_sync: --dir fehlt\n" if !$dir;
# Laufzeitdaten gehoeren nicht auf die Speicherkarte: Zustand, Spool,
# Meldungen und Sperren werden im Minutentakt geschrieben. FM::Paths legt
# sie unter /dev/shm ab und faellt auf das Konfigurationsverzeichnis
# zurueck, wenn es das nicht gibt. Die Begruendung im Einzelnen steht dort.
my $rt = FM::Paths::laufzeit($dir);
FM::Paths::uebernehmen($dir);


my $log;
# EIN Ausgabepunkt, zwei Ziele - siehe fm_backup.pl. Das Log haengt NICHT an
# --verbose: Der Minutentakt ruft ohne den Schalter auf, und gerade fuer diese
# Laeufe ist es da, bei denen niemand zusieht.
sub say_v {
    my $text = "@_";
    print "$text\n" if $verbose;
    FM::Loxlog::inf($log, $text);
}
# Geschwister mit der richtigen Schwere, wie in fm_backup.pl (Fund
# 2026-09-07: dort liefen bislang alle Meldungen als INFO). say_deb()
# traegt hier zusaetzlich die rohe Kommunikation mit dem Flottenserver -
# "was wird im Raw gesendet, was wird im Raw empfangen" (Nutzerwunsch) -,
# sichtbar vor allem beim Verbindungstest (--log), der einzigen Stelle, an
# der dieses Skript ueberhaupt ein Logfile fuehrt.
sub say_err  { my $text = "@_"; print "$text\n" if $verbose; FM::Loxlog::err($log, $text); }
sub say_deb  { my $text = "@_"; print "$text\n" if $verbose; FM::Loxlog::deb($log, $text); }

# NUR AUF VERLANGEN: Der Minutentakt ruft dieses Skript 1440-mal am Tag. Ein
# Logfile je Lauf ist kein Protokoll, sondern Muell, in dem das eine
# interessante untergeht. Die Verbindungspruefung in der Oberflaeche ruft
# deshalb mit --log auf, der Cron ohne. Fehler landen auch ohne Log sichtbar
# im cron.log (STDERR).

my $lock = FM::State::lock($rt);
if (!$lock) {
    say_v('Ein anderer Lauf ist noch aktiv - dieser beendet sich.');
    exit 0;
}

$log = FM::Loxlog::start('sync', 'Verbindungstest') if $mit_log;

my $cfg = FM::Config::load($dir);
if (!$cfg->{site} || !$cfg->{server}) {
    say_v('Dieser Standort ist noch nicht angemeldet. fm_enroll.pl zuerst ausfuehren.');
    FM::Loxlog::ende($log);
    exit 0;
}

my $state   = FM::State::load($rt);
my $keyfile = FM::Config::keyfile($dir);
my $srv_pub = b64u_decode($cfg->{srv_pub});

# Den Selbsttest ausfuehren, wenn der Server einen verlangt - hoechstens
# einmal am Tag. Er kostet einen HTTP-Abruf und beweist, dass die
# Backup-Ablage des Servers von aussen wirklich gesperrt ist.
my $now = time();
my $selftest;
my $su = eval { $state->{desired}{selftest}{url} };
if ($su && (!$state->{selftest_last} || $now - $state->{selftest_last} > 86400)) {
    my $st = FM::Selftest::run($cfg->{server}, $su);
    if (defined $st) {
        $selftest = { url => $su, status => $st + 0 };
        $state->{selftest_last} = $now;
        say_v("Selbsttest der Backup-Ablage: HTTP $st"
              . ($st == 403 ? ' - gesperrt, wie es sein soll' : ' - ACHTUNG, nicht gesperrt'));
    }
}

# --- Automatisches Zeitlimit fuer einen offenen Support-Tunnel (Spec 5.8) ---
#
# Laeuft VOR FM::Events::take() weiter unten, damit eine hier ausgeloeste
# 'tunnel_closed'-Meldung noch in DIESEM Poll mitgeht - sonst wartet der
# Partner eine zusaetzliche Minute, bis die Tunnel-URL beim Server wieder
# verschwindet. Ein eigener Prozess wie bei backup_now/tunnel_open, kein
# direkter FM::Tunnel-Aufruf hier: fm_tunnel.pl bleibt die einzige Stelle,
# die den PID-Dateipfad kennt und den Sollwert (60 Minuten) durchsetzt.
#
# Laeuft bei JEDEM Poll, unabhaengig davon, ob je ein Tunnel geoeffnet wurde -
# FM::Tunnel::durchsetzen() ist dafuer bewusst billig (ein Dateizugriff, kein
# cloudflared-Start, siehe dort). Kein eigener Zeitgeber, der sterben kann:
# der Rueckgabewert wird nicht geprueft, ein einmaliger Fehlschlag wird eine
# Minute spaeter vom naechsten Poll erneut versucht.
system($^X, "$Bin/fm_tunnel.pl", '--dir', $dir, '--enforce');

# --- Rumpf bauen ---
$state->{seq}++;
my ($samples, $spool_offset) = FM::Sync::take_samples($rt);

# Meldungen aus FM::Events gehen im selben Rumpf mit - dieselbe Reihenfolge
# wie beim Spool, aus demselben Grund: gekuerzt wird erst nach geprueftem
# Erfolg (siehe unten), sonst gingen bei jedem Netzausfall Meldungen
# verloren, allen voran ausgerechnet die Meldung UEBER den Netzausfall.
my ($events, $ev_offset) = FM::Events::take($rt, FM::Events::MAX_PER_POLL());

my %body = (
    v       => 1,
    seq     => $state->{seq},
    ts      => $now,
    ack     => $state->{pending_acks},
    samples => $samples,
    events  => $events,
);
$body{selftest} = $selftest if $selftest;
# Backups mit dem Passwort Tresor (Spec 2026-10-21-backup-tresor): nur
# anbieten, wenn php mit sodium und der Helfer da sind. Die Pruefung startet
# php - daher hoechstens alle sechs Stunden, das Ergebnis im Zustand (RAM).
if (!defined $state->{sfx1_ok} || ($state->{sfx1_at} // 0) < $now - 6 * 3600) {
    $state->{sfx1_ok} = FM::Backup::Sfx1::verfuegbar("$Bin/fm_sfx1.php");
    $state->{sfx1_at} = $now;
}
$body{backup_siegel} = 1 if $state->{sfx1_ok};
# Tresor: Korb nur mit gueltigem Opt-in, Widerruf solange er offen ist; ohne
# Lizenzfunktion 'tresor' (vault_eintraege 0 im letzten Poll) keine Eintraege.
FM::Vault::rumpf_erweitern($dir, \%body, $state->{vault_eintraege} // 1);
# ->utf8 ist Pflicht: ohne sie liefert encode() eine Perl-Zeichenkette statt
# Bytes, und FM::Http::post_json() schickt sie unveraendert ueber die
# Leitung - ein Umlaut aus einem Geraetenamen (devicetree) wuerde dann als
# ein falsches Byte statt zwei richtigen UTF-8-Bytes gesendet, und der
# Server kann den Rumpf nicht mehr als JSON lesen (Fund 2026-09-10, siehe
# FM::Spool::append()).
my $body = JSON::PP->new->canonical->utf8->encode(\%body);

# --- Signieren und senden ---
# Signiert wird der volle Pfad inklusive eines etwaigen Unterverzeichnis-
# Praefixes (Shared Hosting: der Server liegt selten auf dem Domain-Root) -
# der Server sieht in REQUEST_URI immer den vollen Pfad. Die Ziel-URL bleibt
# unveraendert: $cfg->{server} enthaelt das Praefix bereits. Fehlt
# path_prefix (aeltere Konfiguration), ist es die leere Zeichenkette, und das
# Verhalten ist wie zuvor.
#
# api/sync.php, nicht /api/v1/sync (siehe fm_enroll.pl-Klassenkommentar):
# die saubere Adresse scheiterte auf der ersten echten Installation an einer
# Apache/.htaccess-Eigenheit, die sich nicht hoster-uebergreifend
# beherrschen liess.
my $path     = '/api/sync.php';
my $sig_path = ($cfg->{path_prefix} || '') . $path;
my $headers  = FM::Sig::headers($keyfile, $cfg->{site}, 'POST', $sig_path, $body);
my ($st, $resp, $rh) = FM::Http::post_json("$cfg->{server}$path", $body, $headers, \&say_deb);

if ($st != 200) {
    # Kein Fehlerabbruch: der Server kann kurz weg sein. Die Sequenz bleibt
    # erhoeht, die Quittungen bleiben liegen und gehen beim naechsten Lauf mit.
    #
    # FESTHALTEN, DASS ES NICHT GEKLAPPT HAT. Ohne diese Notiz sieht ein
    # gescheiterter Poll von aussen aus wie ein geglueckter: Die Zustandsdatei
    # wird in beiden Faellen geschrieben, und wer ihr Aenderungsdatum als
    # "letzter Kontakt" liest, bekommt eine Verbindung angezeigt, die es
    # nicht gibt.
    $state->{sync_fehler}    = "HTTP $st";
    $state->{sync_fehler_at} = time();
    FM::State::save($rt, $state);
    say_err("Server antwortet mit HTTP $st - naechster Versuch in einer Minute.");
    FM::Loxlog::ende($log);
    exit 0;
}

# --- Antwort pruefen, BEVOR sie gelesen wird ---
# HTTP::Tiny liefert Antwort-Header immer kleingeschrieben - kein Fallback
# auf 'X-FM-Sig' noetig, der liefe ohnehin nie.
my $rsig = $rh->{'x-fm-sig'};
if (!FM::Sig::verify_response($resp, $rsig, $srv_pub)) {
    # Eine unsignierte oder falsch signierte Antwort wird verworfen, ohne
    # gelesen zu werden. TLS allein reicht nicht: ein uebernommener
    # TLS-Endpunkt koennte sonst Auftraege erfinden.
    FM::State::save($rt, $state);
    FM::Loxlog::ende($log);
    die "fm_sync: die Antwortsignatur des Servers stimmt nicht - Antwort verworfen.\n";
}


# ->utf8: $resp sind die rohen Bytes der Server-Antwort (PHPs json_encode()
# liefert UTF-8) - derselbe Grund wie beim Senden oben, nur umgekehrt.
my $ans = eval { JSON::PP->new->utf8->decode($resp) };
if (!$ans) {
    FM::State::save($rt, $state);
    FM::Loxlog::ende($log);
    die "fm_sync: der Server liefert kein gueltiges JSON.\n";
}

# Erst jetzt kuerzen: HTTP 200, gueltige Antwortsignatur und lesbares JSON
# liegen vor - wie beim Spool, aus demselben Grund. Anders als beim Spool
# gibt es hier keine servergemeldete Teilverarbeitung zu pruefen: der
# Endpunkt uebernimmt aus 'events' entweder alles oder nichts, siehe
# Events::ingest im Server.
if ($ev_offset) {
    FM::Events::truncate_to($rt, $ev_offset);
}

# --- Sollzustand merken ---
$state->{desired} = ref($ans->{desired}) eq 'HASH' ? $ans->{desired} : {};

# Updates der Geraete (Spec 2026-10-06-geraete-updates, 4.2): die eigene
# Auto-Update-Stufe folgt dem Server - unabhaengig von der Pluginverwaltung.
# Geschrieben wird nur bei einer Abweichung. Ausnahme von der Plugin-Regel,
# siehe FM::Geraeteupdate.
eval {
    my $soll = FM::Geraeteupdate::soll_stufe($state->{desired});
    my $eigen = defined $soll ? FM::Geraeteupdate::eigene() : undef;
    FM::Geraeteupdate::stufe_setzen(md5 => $eigen->{md5}, soll => $soll) if $eigen;
    1;
};

# Charts: fehlt das Feld, bleibt die Auswahl unveraendert (aelterer Server,
# keine Lizenz); eine leere Liste bedeutet "nichts aufzeichnen".
if (ref($ans->{charts_auswahl}) eq 'ARRAY') {
    eval { FM::Chart::auswahl_speichern($dir, $ans->{charts_auswahl}); 1 }
        or say_v('Charts: Auswahl nicht gespeichert');
}

# Einzelanforderungen fuer die Systemwerte-Ansicht: fehlt das Feld (aelterer
# Server), bleibt alles unveraendert; eine leere Liste heisst "nichts offen".
if (ref($ans->{chart_anforderungen}) eq 'ARRAY') {
    eval { FM::Chart::anforderungen_speichern($rt, $ans->{chart_anforderungen}) or die "nicht gespeichert\n"; 1 }
        or say_v('Charts: Anforderungen nicht gespeichert');
}

if (ref($ans->{element_pruefung}) eq 'ARRAY') {
    eval { FM::Element::pruefung_speichern($rt, $ans->{element_pruefung}) or die "nicht gespeichert\n"; 1 }
        or say_v('Elementdatei: Pruefliste nicht gespeichert');
}

# Tresor: Schluessel des Servers pruefen/pinnen (auch ohne Opt-in, die
# Backups brauchen ihn), Eintraege und Widerruf quittieren. Wirft nie - der
# Sync darf am Tresor nie scheitern.
$state->{backup_siegel} = $ans->{backup_siegel} ? 1 : 0;
$state->{vault_eintraege} = (exists $ans->{vault_eintraege} && !$ans->{vault_eintraege}) ? 0 : 1;
for my $ev (FM::Vault::antwort_verarbeiten($dir, $cfg->{site}, $ans, \%body)) {
    FM::Events::add($rt, 'warn', 'vault', FM::Meldung->new('kennung', $ev->[0], $ev->[1]));
}

# Die abgeschickten Quittungen sind angekommen - Liste leeren, bevor neue
# Auftraege dazukommen.
$state->{pending_acks} = [];

# Erst jetzt kuerzen: HTTP 200, gueltige Antwortsignatur und lesbares JSON
# liegen vor. Scheitert eines davon, bleibt der Spool stehen und geht beim
# naechsten Lauf erneut mit.
#
# Und auch dann nur, wenn der Server ALLE gesendeten Datensaetze verarbeitet
# hat: er begrenzt selbst auf eine Zahl von Einzelwerten und kann einen
# Stapel unvollstaendig annehmen, ohne dass am HTTP-Status etwas zu sehen
# waere. Wer trotzdem um den vollen Versatz kuerzt, verliert die Differenz
# endgueltig. Siehe FM::Sync::may_truncate - ein aelterer Server ohne das
# Feld 'records' fuehrt zum bisherigen Verhalten.
if ($spool_offset) {
    my $gesendet = scalar(@$samples);
    if (!FM::Sync::may_truncate($ans, $gesendet)) {
        say_v("Spool: der Server hat nur " . ($ans->{records} // '?')
              . " von $gesendet Datensaetzen verarbeitet - nicht gekuerzt, "
              . 'der Rest geht beim naechsten Lauf erneut mit.');
    }
    else {
        my $ok = FM::Spool::truncate_to($rt, $spool_offset);
        say_v('Spool: Versatz verfallen - der Stapel geht erneut mit.') if !$ok;
    }
}

# Ein abgebrochener Backup-Upload wird hier NICHT mehr nachgeholt: seit dem
# Datenstrom (Spec 2026-10-08-plugin-backup-datenstrom) gibt es keine lokale
# Generation mehr, die liegenbleiben koennte. Den halben Upload raeumt der
# Server ab, der naechste Lauf von fm_backup.pl sichert neu.

# --- Auftraege ausfuehren ---
# Setzen die Handler tunnel_open/tunnel_close - dann laeuft am Ende ein
# sofortiger Nachpoll, der die Meldung des Auftrags zum Server bringt.
my $fernwartung_lief = 0;

my %HANDLER = (
    # In Subsystem 1 gibt es genau einen Auftrag. Der Katalog waechst hier,
    # und NUR hier: der Server waehlt aus, was der Agent ohnehin kann. Es gibt
    # bewusst kein 'exec' und kein 'set_config'.
    ping => sub { return (1, FM::Meldung->new('job_pong')); },

    # Ein Backup ausserhalb des Zeitplans. Der Auftrag startet den Laeufer
    # mit --force, der im Datenstrom sichert und hochlaedt. Kein exec, keine
    # URL, kein Pfad aus dem Auftrag - nur die Miniservernummer, und die wird
    # geprueft.
    backup_now => sub {
        # FM::Jobs::run_jobs uebergibt den ganzen Auftrag, nicht payload -
        # sonst fehlte msno immer und jedes Einzel-Backup sicherte alle.
        my ($job) = @_;
        my $payload = (ref($job) eq 'HASH' && ref($job->{payload}) eq 'HASH') ? $job->{payload} : {};
        my $msno = (defined $payload->{msno}
                    && $payload->{msno} =~ /\A[0-9]{1,10}\z/)
                 ? $payload->{msno} + 0 : undef;

        my @arg = ($^X, "$Bin/fm_backup.pl", '--dir', $dir, '--force');
        push @arg, ('--msno', $msno) if defined $msno;

        my $rc = system(@arg);
        return ($rc == 0 ? 1 : 0, $rc == 0 ? FM::Meldung->new('job_backup_gesichert') : FM::Meldung->new('job_backup_fehler', $rc));
    },

    # Support-Tunnel (Spec 4.3/5.8). Die eigentliche Pruefung (Riegel ->
    # Zeitfenster -> HMAC, alles in FM::Tunnel::oeffnen) und der Prozessstart
    # laufen in einem eigenen Prozess, wie bei backup_now - dieser Handler
    # reicht nur die drei Felder der Challenge-Antwort durch und prueft
    # selbst nichts. Der Server legt die Antwort ungeprueft in payload (er
    # hat K nicht) - genau deshalb prueft sie erst der Agent.
    # Der Server bittet um einen erneuten Abruf der Projektdatei ("Aktualisieren"
    # im Reiter Systemwerte). Der Agent legt nur einen Marker ab; fm_projekt.pl
    # holt und laedt die Datei im selben Minutenlauf hoch.
    # Updates der Geraete (Spec 2026-10-06, 4.4): ZIP der neueren Version aus
    # der release.cfg laden und plugininstall.pl abgekoppelt starten - die
    # Installation ersetzt die Dateien dieses Prozesses. Quittiert wird der
    # Start; ob es geklappt hat, zeigt die naechste gemeldete Plugin-Version.
    plugin_update => sub {
        my $eigen = FM::Geraeteupdate::eigene();
        return (0, FM::Meldung->new('job_plugin_daten')) if !$eigen;
        my ($st, $text) = FM::Http::get_extern(defined $eigen->{releasecfg} ? $eigen->{releasecfg} : '');
        my $rel = (defined $st && $st == 200) ? FM::Geraeteupdate::release_cfg($text) : undef;
        my $tmp = File::Spec->catdir($rt, 'update');
        mkdir $tmp if !-d $tmp;
        return FM::Geraeteupdate::update_starten(
            laufend => $eigen->{version}, release => $rel, temp => $tmp, md5 => $eigen->{md5},
            holen   => sub { my ($s, $c) = FM::Http::get_extern($_[0]); return ($s, $c); },
            starter => sub {
                my ($zip, $md5) = @_;
                no warnings 'once';
                my $pi = File::Spec->catfile($LoxBerry::System::lbhomedir, 'sbin', 'plugininstall.pl');
                my $log = File::Spec->catfile(
                    defined $LoxBerry::System::lbplogdir ? $LoxBerry::System::lbplogdir : $rt, 'plugin_update.log');
                my $pid = fork();
                return 0 if !defined $pid;
                if (!$pid) {
                    POSIX::setsid();
                    open STDIN, '<', File::Spec->devnull;
                    open STDOUT, '>>', $log;
                    open STDERR, '>&', \*STDOUT;
                    exec('sudo', $pi, 'action=autoupdate', "pid=$md5", "file=$zip", 'cgi=1',
                         'tempfile=smartfleet-update-' . time) or POSIX::_exit(1);
                }
                return 1;
            },
        );
    },

    projekt_neu => sub {
        my ($job) = @_;
        my $f = File::Spec->catfile($rt, 'projekt_neu.req');
        open my $fh, '>', $f or return (0, FM::Meldung->new('job_nicht_ablegbar'));
        close $fh;
        return (1, FM::Meldung->new('job_projekt_neu'));
    },
    # Der Server fordert die Tresor-Passwoerter erneut an (Tresor neu angelegt oder von Hand
    # ausgeloest). Nichts kommt aus dem Auftrag ausser dem Schalter "neu": Der Agent
    # verwirft die Merker "schon uebertragen" - beziehungsweise bei einem neu angelegten
    # Tresor den alten Pin - und fm_vault.pl reiht im naechsten Lauf alles wieder ein.
    # Ohne gueltiges Opt-in tut er nichts.
    vault_resend => sub {
        my ($job) = @_;
        my $payload = (ref($job) eq 'HASH' && ref($job->{payload}) eq 'HASH') ? $job->{payload} : {};
        my $neu = $payload->{neu} ? 1 : 0;
        my $r = FM::Vault::neu_anfordern($dir, $neu);
        return (0, FM::Meldung->new('job_tresor_aus')) if $r ne 'ok';
        return (1, FM::Meldung->new($neu ? 'job_tresor_neu' : 'job_tresor_erneut'));
    },

    tunnel_open => sub {
        my ($job) = @_;
        $fernwartung_lief = 1;
        my $payload = (ref($job) eq 'HASH' && ref($job->{payload}) eq 'HASH')
                    ? $job->{payload} : {};
        my $nonce   = $payload->{nonce};
        my $ts      = defined $payload->{ts} ? "$payload->{ts}" : undef;
        my $antwort = $payload->{antwort};
        if (!defined $nonce   || $nonce eq ''
            || !defined $ts      || $ts !~ /\A[0-9]+\z/
            || !defined $antwort || $antwort eq '') {
            # Auch dieser Fehlschlag gehoert in den Systemstatus - das Popup
            # der Partner-UI wartet auf eine Meldung, nicht auf die Quittung.
            FM::Events::add($rt, 'error', 'tunnel_error', 'auftrag_unvollstaendig');
            return (0, FM::Meldung->new('job_unvollstaendig'));
        }

        my @arg = ($^X, "$Bin/fm_tunnel.pl", '--dir', $dir, '--start',
                   '--nonce', $nonce, '--ts', $ts, '--antwort', $antwort);
        # "dauerhaft": Schalter im Popup, nur fuer Ausnahmefaelle. Ohne ihn
        # gilt die Vorgabe (6 Stunden, FM::Tunnel::ABLAUF_SEK).
        push @arg, '--dauerhaft' if defined $payload->{dauer} && $payload->{dauer} eq 'dauerhaft';
        my $rc = system(@arg);
        return ($rc == 0 ? 1 : 0, FM::Meldung->new($rc == 0 ? 'job_tunnel_gestartet' : 'job_tunnel_nicht_gestartet'));
    },
    # Fernwartung beenden (Knopf im Popup der Partner-UI). Kein Passwort: nur
    # das Oeffnen ist privilegiert (Spec 5.6). fm_tunnel.pl --stop meldet
    # 'tunnel_closed' auch dann, wenn gar kein Tunnel lief - das Popup wartet
    # darauf.
    tunnel_close => sub {
        $fernwartung_lief = 1;
        my $rc = system($^X, "$Bin/fm_tunnel.pl", '--dir', $dir, '--stop');
        return ($rc == 0 ? 1 : 0, FM::Meldung->new($rc == 0 ? 'job_tunnel_beendet' : 'job_tunnel_nicht_beendet'));
    },
);

$state->{pending_acks} = run_jobs($ans->{jobs}, \%HANDLER, \&say_v);

# HIER, UND NUR HIER, WAR DER POLL ERFOLGREICH: HTTP 200, gueltige
# Antwortsignatur, lesbares JSON. Die Oberflaeche zeigt ihren
# Verbindungszustand aus diesem Zeitstempel - nicht aus dem Aenderungsdatum
# der Zustandsdatei, das auch ein Fehlschlag setzt.
$state->{sync_ok_at} = time();
delete $state->{sync_fehler};
delete $state->{sync_fehler_at};

# run_jobs() kann ueber backup_now einen EIGENEN Prozess anstossen
# (fm_backup.pl --force), der state.json UNABHAENGIG UND ZEITGLEICH
# schreibt (backup_last). $state ist hier noch der zu BEGINN dieses Laufs
# geladene Stand (Zeile 95) - ein Speichern ohne Neuladen wuerde genau
# dieses frische Feld wieder verwerfen: ein klassischer verlorener
# Schreibzugriff.
#
# Gefunden 2026-09-07: nach einem manuellen "Backup jetzt erstellen"
# verschwand backup_last spurlos aus state.json, und der naechtliche
# Zeitplan feuerte danach nie mehr - FM::Cron::due() haelt ein fehlendes
# backup_last fuer dauerhaft "nicht faellig" (siehe fm_backup.pl, dort
# inzwischen zusaetzlich selbstheilend gemacht). Deshalb: frisch von der
# Platte lesen und nur die Felder ueberschreiben, fuer die DIESER Lauf
# selbst zustaendig ist - alles andere (aktuell: backup_last) bleibt
# stehen, wie es der nebenlaeufige Prozess hinterlassen hat.
my $frisch = FM::State::load($rt);
$frisch->{$_} = $state->{$_} for qw(selftest_last seq desired pending_acks sync_ok_at
                                    backup_siegel vault_eintraege sfx1_ok sfx1_at);
delete $frisch->{sync_fehler};
delete $frisch->{sync_fehler_at};

FM::State::save($rt, $frisch);
# ok() statt say_v() (Nutzerwunsch 2026-09-08, "ein erfolgreiches Log muss
# mit OK abschliessen") - jeder Abbruch oberhalb dieser Zeile hat sich schon
# selbst mit say_err()/FM::Loxlog::ende() beendet, hier unten steht also nur
# der tatsaechlich erfolgreiche Durchlauf. Ohne diese Zeile blieb die
# --log-Sitzung im Log-Manager auf INFO stehen, selbst wenn alles glatt lief.
print 'Sync abgeschlossen, Sequenz ' . $state->{seq} . "\n" if $verbose;
FM::Loxlog::ok($log, 'Sync abgeschlossen, Sequenz ' . $state->{seq});
# VOR exit, nicht danach: Fund 2026-09-07 - FM::Loxlog::ende($log) stand
# bisher HINTER "exit 0" und wurde deshalb NIE erreicht. Ohne LOGEND bleibt
# eine --log-Sitzung im Log-Manager fuer immer als "laufend" stehen, auch
# wenn das Skript laengst beendet ist - derselbe Fehler, den fm_backup.pl
# schon immer richtig vermied.
FM::Loxlog::ende($log);

# --- Nachpoll nach einem Fernwartungsauftrag ------------------------------
#
# Die Meldung eines Fernwartungsauftrags (tunnel_url, tunnel_error,
# tunnel_closed) entsteht erst NACH dem Poll, der den Auftrag brachte - sie
# ginge sonst erst eine Minute spaeter zum Server, und das Popup der
# Partner-UI wartete so lange. Deshalb einmal sofort nachlegen: Sperre
# freigeben, sich selbst mit --nachpoll neu starten. Der Nachpoll startet
# keinen weiteren, auch wenn er selbst wieder einen Fernwartungsauftrag
# bekommt - dessen Meldung geht dann im naechsten Minutenlauf mit.
if ($fernwartung_lief && !$nachpoll) {
    close($lock);
    exec($^X, "$Bin/fm_sync.pl", '--dir', $dir, '--nachpoll', ($verbose ? '--verbose' : ()))
        or warn "fm_sync: Nachpoll nicht startbar: $!\n";
}
exit 0;
