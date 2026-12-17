#!/usr/bin/perl

# Sichert die Miniserver-Konfiguration und die eigene Plugin-Konfiguration
# und laedt sie im Datenstrom zum Server.
#
# Laeuft aus dem Minutentakt und entscheidet selbst, ob der Zeitplan aus dem
# Sollzustand faellig ist.
#
# IM DATENSTROM, OHNE ABLAGE AUF DER SPEICHERKARTE (Nutzerwunsch 2026-10-08,
# Spec 2026-10-08-plugin-backup-datenstrom): wie das SmartFleet-Gateway holt
# der Lauf eine Datei nach der anderen, packt und verschluesselt sie und
# schickt das Archiv in 1-MB-Stuecken hinaus (FM::Backup::Strom). Eine Datei
# vom Miniserver liegt dabei nur kurz in einem Wegwerfverzeichnis unter
# /dev/shm. Vorher entstand jede Generation als Datei in einer Ablage auf der
# Karte, wurde dort gehalten und erst danach hochgeladen - bei taeglichen
# Backups mehrerer Miniserver die groesste Schreiblast des Plugins.
#
# Ob ein Stand schon bekannt ist, entscheidet der Server (Listen-Fingerabdruck
# bei init, Inhalts-Fingerabdruck bei complete). Ein abgebrochener Lauf ist
# verloren und wird nicht fortgesetzt; der naechste Termin oder ein
# Auftrag "Backup jetzt" holt ihn nach.

use strict;
use warnings;
use Getopt::Long;
use File::Spec;
use File::Path qw(make_path remove_tree);
use JSON::PP;

use FindBin qw($Bin);
# Zwei Pfade, weil Repo und Installation verschieden liegen: Im Repo ist lib/
# ein Geschwister von bin/, im Plugin-Archiv liegt es UNTER bin/ - denn
# plugininstall.pl kopiert aus dem Archiv nur bin/, config/, data/, cron/,
# templates/, webfrontend/, dpkg/ und sudoers/. Ein lib/ im Archivwurzel-
# verzeichnis wuerde stillschweigend gar nicht mitkommen, und das Plugin
# stuerbe beim ersten Lauf an einem fehlenden Modul.
use lib "$Bin/lib", "$Bin/../lib";

use FM::Paths;
use FM::Config;
use FM::Settings;
use FM::State;
use FM::Loxlog;
use FM::Cron;
use FM::Miniserver;
use FM::Backup::Catalog;
use FM::Backup::Fetch;
use FM::Backup::Fehlliste;
use FM::Firewall;
use FM::Backup::Pack;
use FM::Backup::Strom;
use FM::Backup::Strom7z;
use FM::Backup::Sfx1;
use FM::Vault;
use FM::Events;
use FM::Meldung;

my ($dir, $msno_wahl, $force, $dry, $verbose);
GetOptions(
    'dir=s'   => \$dir,
    'msno=i'  => \$msno_wahl,
    'force'   => \$force,
    'dry-run' => \$dry,
    'verbose' => \$verbose,
) or die "Aufruf: fm_backup.pl --dir <konfigdir> [--msno N] [--force] [--dry-run] [--verbose]\n";
die "fm_backup: --dir fehlt\n"   if !$dir;
# Laufzeitdaten gehoeren nicht auf die Speicherkarte: Zustand, Spool,
# Meldungen und Sperren werden im Minutentakt geschrieben. FM::Paths legt sie
# unter /dev/shm ab und faellt auf das Konfigurationsverzeichnis zurueck, wenn
# es das nicht gibt. Die Begruendung im Einzelnen steht dort.
my $rt = FM::Paths::laufzeit($dir);
FM::Paths::uebernehmen($dir);

# Ohne Anmeldung gibt es niemanden, an den gesichert werden koennte - still
# aussteigen, nicht sterben. Der Minutentakt ruft dieses Skript jede Minute;
# ein Fehlerabbruch schriebe jedes Mal ins Fehlerlog, und zwar bei einem
# Zustand, der voellig normal ist: ein Geraet, das noch nicht gekoppelt wurde.
my $cfg = FM::Config::load($dir);
if (!$cfg->{site} || !$cfg->{server}) {
    print "Dieser Standort ist noch nicht angemeldet - es wird nicht gesichert." . chr(10) if $verbose;
    exit 0;
}
my $keyfile = FM::Config::keyfile($dir);

# EIN Ausgabepunkt, zwei Ziele: die Konsole (nur mit --verbose) und das
# Logfile des Plugins im LoxBerry-Stil.
#
# Warum beides ueber dieselbe Funktion: Ein zweiter Satz Log-Aufrufe neben den
# vorhandenen say_v() waere von Anfang an unvollstaendig - man ergaenzt ihn an
# den Stellen, an die man gerade denkt, und ausgerechnet die scheinbar
# uninteressanten Meldungen fehlen dann bei der Fehlersuche. So geht ALLES ins
# Log, was das Skript ueberhaupt zu sagen hat.
#
# Das Log haengt NICHT an --verbose. Der Minutentakt ruft dieses Skript ohne
# den Schalter auf; ein Log, das dann leer bliebe, waere nutzlos - es ist ja
# gerade fuer die Laeufe da, bei denen niemand zusieht.
my $log;
sub say_v {
    print "$_[0]\n" if $verbose;
    FM::Loxlog::inf($log, $_[0]);
}
# Wie say_v(), aber mit der jeweils passenden Schwere - Fund 2026-09-07:
# bislang lief JEDE Meldung als INFO ins Log, ein nicht beschreibbares
# Verzeichnis genauso wie eine reine Fortschrittsmeldung. Der Betreiber
# konnte im Log-Manager also nie nach "nur Fehler" filtern. Vier
# Geschwister statt eines Schwere-Parameters an say_v(): der Aufrufer soll
# an der Funktion selbst sehen, was er meldet.
sub say_ok   { print "$_[0]\n" if $verbose; FM::Loxlog::ok($log, $_[0]); }
sub say_warn { print "$_[0]\n" if $verbose; FM::Loxlog::warn($log, $_[0]); }
sub say_err  { print "$_[0]\n" if $verbose; FM::Loxlog::err($log, $_[0]); }
# Debug (Loglevel 7, siehe FM::Loxlog::deb()) - der eigentliche Ablauf beim
# Holen der Dateien vom Miniserver, Verzeichnis fuer Verzeichnis und Datei
# fuer Datei (Nutzerwunsch 2026-09-07: "das sollte wirklich gespraechig
# sein"). Erscheint im Logfile nur, wenn der Betreiber im Log-Reiter Debug
# eingestellt hat - LoxBerry::Log filtert das selbst, hier wird nicht
# vorgefiltert. --verbose zeigt es zusaetzlich auf der Konsole.
sub say_deb  { print "$_[0]\n" if $verbose; FM::Loxlog::deb($log, $_[0]); }

# NOCH KEIN LOG. Der Minutentakt ruft dieses Skript 1440-mal am Tag, und
# meistens ist nichts zu tun ("kein Zeitplan", "noch nicht faellig"). Ein
# Logfile je Lauf ist kein Protokoll, sondern Muell, in dem das eine
# interessante untergeht.
#
# Es entsteht erst, wenn wirklich gesichert wird - log_oeffnen() unten. Die
# Meldungen davor gehen nur auf die Konsole (mit --verbose); wer sie braucht,
# ruft von Hand auf.
sub log_oeffnen {
    return if $log;
    $log = FM::Loxlog::start('backup', 'Sicherung laeuft');
}

# Nur ein Backup gleichzeitig. Ein zweiter Lauf beendet sich still - er
# holt beim naechsten Minutentakt nach.
my $lock = FM::State::lock($rt, 'backup');
if (!$lock) {
    say_v('Ein Backup laeuft bereits - die Sperre ist belegt.');
    exit 0;
}

my $state = FM::State::load($rt);
my $now   = time();

# Der Sollzustand kommt vom Server und liegt im Zustand. Fehlt er, gibt es
# keinen Zeitplan - und ohne Zeitplan wird nicht gesichert.
my $desired = ref($state->{desired}) eq 'HASH' ? $state->{desired} : {};
my $bcfg    = ref($desired->{backup}) eq 'HASH' ? $desired->{backup} : {};
my $cron    = $bcfg->{cron};
my $scope   = ref($bcfg->{scope}) eq 'HASH' ? $bcfg->{scope} : FM::Backup::Catalog::DEFAULT_SCOPE();

# --dry-run ist eine Vorschau und darf ohne konfigurierten Zeitplan
# funktionieren - sonst liesse sich der Laeufer auf einer frischen Anlage
# (noch ohne Sollzustand vom Server) gar nicht von Hand pruefen. Er
# uebertraegt nichts und schreibt auch backup_last nicht fort.
if (!$force && !$dry) {
    if (!defined $cron || $cron eq '') {
        say_v('Kein Zeitplan im Sollzustand - es wird nicht gesichert.');
        exit 0;
    }
    if (!FM::Cron::due($cron, $now, $state->{backup_last})) {
        # Ohne einen vorherigen Bezugspunkt bliebe FM::Cron::due() FUER IMMER
        # bei "nicht faellig" stehen - es braucht einen Zeitpunkt, ab dem es
        # rueckwaerts nachsehen kann, und ohne ihn HIER zu setzen entsteht er
        # nie: die unbedingte Zuweisung weiter unten wird ja gerade NICHT
        # erreicht, wenn due() false liefert. "Der erste Start wartet auf den
        # naechsten Zeitpunkt" (34-cron.t, due() mit undef $zuletzt) gilt nur,
        # WENN dieser Bezugspunkt jetzt gesetzt wird - sonst wartet er ewig.
        #
        # Gefunden 2026-09-07: ein manuelles "Backup jetzt erstellen" setzt
        # backup_last zwar selbst (--force, siehe die Zuweisung unten), aber
        # der umschliessende fm_sync.pl-Lauf ueberschrieb state.json danach
        # noch einmal mit seinem eigenen, zu Beginn geladenen (und damit
        # veralteten) Stand - siehe fm_sync.pl-Klassenkommentar zum selben
        # Fund, dort inzwischen behoben. backup_last verschwand dadurch
        # wieder, und der naechtliche Zeitplan feuerte danach nie mehr, weil
        # hier nichts nachgeholfen hat. Diese Zeile macht den Ausfall
        # selbstheilend: die naechste Minute setzt den Bezugspunkt neu.
        if (!defined $state->{backup_last}) {
            $state->{backup_last} = $now;
            FM::State::save($rt, $state);
        }
        say_v('Zeitplan noch nicht faellig.');
        exit 0;
    }
}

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

my %miniservers = LoxBerry::System::get_miniservers();
# Nur die Miniserver, die dieses Geraet uebertraegt (Plugin-Einstellung).
%miniservers = FM::Miniserver::auswahl(\%miniservers, FM::Settings::get($dir, 'ms_weglassen', {}));
# Auch Miniserver hinter Loxone Cloud DNS: get_miniservers() hat ihre
# aktuelle Adresse schon aufgeloest.

if (!%miniservers) {
    say_v('Kein lokal angebundener Miniserver konfiguriert.');
}

# Verschluesselung ist seit 2026-09-06 IMMER aktiv (Nutzerentscheidung): das
# AES-256-Passwort ist dasselbe, mit dem der Agent den jeweiligen Miniserver
# ohnehin anspricht (general.json, Credentials_RAW - siehe
# FM::Miniserver::backup_passwort()). Kein zusaetzliches Geheimnis, keine
# eigene Ablage: jeder konfigurierte Miniserver hat sein Passwort bereits,
# der Server bekommt es nie zu sehen. Gewonnen wird es unten JE Miniserver,
# nicht hier zentral - jeder hat sein eigenes.
#
# Ein stiller Rueckfall auf Klartext waere trotzdem die schlimmste Antwort -
# der Partner hielte das Backup fuer geschuetzt, obwohl es keins ist. Fehlt
# eines der beiden Pakete fuer AES und LZMA2 (agent/dpkg/apt), wird deshalb
# gar nicht gesichert statt unverschluesselt.
if (!FM::Backup::Strom7z::verfuegbar()) {
    # msno => 0 (LoxBerry), wie JEDES Backup-Ereignis (Nutzerwunsch
    # 2026-09-07): der Fehler liegt am Agenten/an der Umgebung, nicht am
    # Miniserver - das Geraet in der Meldungsliste soll das auch zeigen.
    FM::Events::add($rt, 'error', 'backup', FM::Meldung->new('backup_pakete_fehlen'), msno => 0);
    log_oeffnen();
    say_err('libcryptx-perl oder libcompress-raw-lzma-perl fehlt - keine Sicherung ohne Verschluesselung.');
    # exit 1, nicht 0: trifft ALLE Miniserver gleichzeitig, ein manuell
    # ausgeloester backup_now-Auftrag soll das als Fehlschlag sehen.
    exit 1;
}

# Das Wegwerfverzeichnis im RAM. Was ein abgebrochener Lauf (kill, Neustart
# des Dienstes) dort hinterliess, raeumt der naechste weg.
my $tmpdir = File::Spec->catdir($rt, 'backup');
remove_tree($tmpdir) if -d $tmpdir;
make_path($tmpdir);

# Den Zeitpunkt SOFORT fortschreiben, nicht erst am Ende. Stirbt der Lauf
# mittendrin, laeuft er sonst im Minutentakt erneut an und zieht dabei jedes
# Mal die volle Konfiguration von jeder Anlage. Ein Trockenlauf schreibt den
# Zeitplan nicht fort - er hat nichts getan, das ihn faellig gemacht haette.
if (!$dry) {
    $state->{backup_last} = $now;
    FM::State::save($rt, $state);
}

my $fehler_gesamt = 0;
my $erfolg = 0;

# Ergebnis von FM::Backup::Strom::senden() melden - als Event an den Server
# (Nutzerwunsch 2026-09-07: jeder Fehlschlag UND jeder Erfolg, damit es sich
# im Systemstatus-Reiter nachvollziehen laesst) und ins Log. msno => 0
# (LoxBerry) wie jedes Backup-Ereignis; der Miniserver steht im Text.
sub melden {
    my ($wer, $r) = @_;
    my $l = $r->{lage};
    if ($l eq 'error') {
        FM::Events::add($rt, 'error', 'backup', FM::Meldung->new('backup_fehlgeschlagen', $wer, $r->{meldung}), msno => 0);
        say_err("$wer: Backup fehlgeschlagen - $r->{meldung}"
            . ($r->{stuecke} ? " (nach $r->{stuecke} Stueck(en))" : ''));
        $fehler_gesamt++;
    } elsif ($l eq 'abgelehnt') {
        # Mehrere Gateways: ein anderes Gateway uebertraegt diesen
        # Miniserver. Kein Fehler des Laufs - der Hinweis sagt, wo er
        # abzuwaehlen ist.
        FM::Events::add($rt, 'warn', 'backup', FM::Meldung->new('nicht_hochgeladen_abwaehlen', $wer, $r->{meldung}), msno => 0);
        say_warn("$wer: nicht hochgeladen - $r->{meldung}");
    } elsif ($l eq 'voll') {
        FM::Events::add($rt, 'warn', 'backup', FM::Meldung->new('nicht_hochgeladen', $wer, $r->{meldung}), msno => 0);
        say_warn("$wer: nicht hochgeladen - $r->{meldung}");
    } elsif ($l eq 'known') {
        # Unveraendert: keine neue Generation, und auch kein Event - sieben
        # Generationen sollen sieben VERSCHIEDENE Staende sein, und eine
        # Meldung je Nacht und Miniserver ohne Neuigkeit waere Rauschen.
        say_ok("$wer: unveraendert ($r->{meldung}) - keine neue Generation");
        $erfolg++;
    } else {
        FM::Events::add($rt, 'info', 'backup', FM::Meldung->new('backup_erfolgreich', $wer), msno => 0);
        say_ok(sprintf('%s: Backup hochgeladen, %.2f MB, %d Dateien, %d Stueck(e)',
                       $wer, ($r->{size} || 0) / 1048576, $r->{files}, $r->{stuecke}));
        $erfolg++;
    }
    if (@{ $r->{fehlend} || [] } && $l ne 'error') {
        # Eine nicht holbare Datei beendet das Backup NICHT. Sie wird vermerkt,
        # der Rest wird gesichert, und der Server erfaehrt davon (Spec 5.5).
        # Ein unvollstaendiges Backup traegt das sichtbar - sonst sieht es aus
        # wie ein vollstaendiges, und genau das macht es gefaehrlich.
        # Name und Grund der ersten zwei in der Meldung, alle im Detail
        # (FM::Backup::Fehlliste, wie die Firmware) - vorher nur die Zahl.
        my $n = scalar @{ $r->{fehlend} };
        my $gruende = $r->{fehlgrund} || [ map { { pfad => $_, status => 0 } } @{ $r->{fehlend} } ];
        my $text = FM::Backup::Fehlliste::meldung($wer, $gruende, $n, $n + $r->{files});
        FM::Events::add($rt, 'warn', 'backup', $text, msno => 0,
                        detail => FM::Backup::Fehlliste::detail($gruende, $n));
        say_warn($text);
    }
}

my %strom_basis = (
    cfg => $cfg, keyfile => $keyfile, ts => $now,
    sagen => \&say_v, roh => \&say_deb,
);

# Backups mit dem Passwort Tresor (Spec 2026-10-21-backup-tresor): nimmt der
# Server versiegelte Backups an (backup_siegel im letzten Poll), wird jedes
# Backup fuer den Tresor versiegelt statt mit dem Miniserver-Passwort
# verschluesselt - und ohne Tresor oder ohne php mit sodium entsteht keins,
# auch kein Rueckfall. Ein aelterer Server bekommt sie weiter wie bisher.
my $tresor;
my $ohne_tresor = '';
if ($state->{backup_siegel}) {
    my $helfer = "$Bin/fm_sfx1.php";
    my $pin = FM::Vault::pin($dir);
    if (!FM::Backup::Sfx1::verfuegbar($helfer)) {
        $ohne_tresor = 'backup_kein_php';
    } elsif (!$pin) {
        $ohne_tresor = 'backup_kein_tresor';
    } else {
        $tresor = { %$pin, helfer => $helfer };
        # Das Siegel steht schon im Upload; das Passwort des Miniservers wird nicht gebraucht.
        $strom_basis{tresor} = $tresor;
    }
}
if ($ohne_tresor ne '' && !$dry) {
    log_oeffnen();
    FM::Events::add($rt, 'error', 'backup', FM::Meldung->new($ohne_tresor), msno => 0);
    say_err("$ohne_tresor - kein Backup");
    $fehler_gesamt++;
}

# ---------------------------------------------------------------------
# Das Eigenbackup des Plugins (msno=0): sichert NUR das eigene
# Konfigurationsverzeichnis ($dir - agent.json, plugin.json, site.key,
# tunnel.key, alles Kuenftige automatisch mit), damit sich das Plugin daraus
# vollstaendig wiederherstellen laesst (FM::Restore). Weder das LoxBerry-
# System noch andere Plugins.
#
# VERSCHLUESSELT wie jedes Miniserver-Backup, Nutzerentscheidung 2026-09-18 -
# und damit das Gegenteil des ersten Entwurfs, der es ausdruecklich
# unverschluesselt liess. Der Grund fuer die Umkehr: In diesem Archiv liegt
# tunnel.key. Spec 4.3 sichert zu, dass ein Angreifer ALLE DREI Bedingungen
# braucht (Serverzugang, Tunnel-Passwort, Server-Signaturschluessel); ein
# unverschluesseltes Eigenbackup auf dem Server haette K frei lesbar
# mitgeliefert und Bedingung B geschenkt.
#
# Das Passwort wird GELIEHEN: das des lokalen Miniservers mit der
# NIEDRIGSTEN msno (FM::Miniserver::backup_passwort()). Fehlt es, entsteht
# KEIN Eigenbackup statt eines unverschluesselten. Der Preis ist bewusst in
# Kauf genommen: ein Standort ohne lokalen Miniserver bekommt kein
# Eigenbackup.
#
# --msno respektiert dieselbe Filterlogik wie die Miniserver-Schleife: nur
# wenn keine Einschraenkung verlangt ist oder ausdruecklich 0 gemeint ist.
# ---------------------------------------------------------------------
if ($ohne_tresor eq '' && (!defined $msno_wahl || $msno_wahl == 0)) {
    my @lb_dateien;
    if (opendir(my $dh, $dir)) {
        for my $name (sort readdir $dh) {
            next if $name eq '.' || $name eq '..';
            next if $name =~ /\.lock\z/ || $name eq 'pin.session';
            my $pfad = File::Spec->catfile($dir, $name);
            next if !-f $pfad;
            # fp_pfad ohne fuehrenden '/': so stand es im Fingerabdruck der
            # Generationen vor dem Datenstrom - ein unveraenderter Stand
            # bleibt dadurch "bekannt".
            # modus: die Rechte reisen im Archiv mit - site.key und
            # tunnel.key muessen beim Einspielen wieder 0600 tragen.
            my @st = stat $pfad;
            push @lb_dateien, { name => $name, fp_pfad => $name, size => $st[7] + 0,
                                datum => $st[9], modus => $st[2] & 07777, holen => sub { $pfad } };
        }
        closedir $dh;
    }

    my ($erster_msno) = sort { $a <=> $b } keys %miniservers;
    my $pw0 = defined $erster_msno
        ? FM::Miniserver::backup_passwort($miniservers{$erster_msno}) : undef;

    if (!@lb_dateien) {
        say_v('Plugin (msno 0): keine Datei im Konfigurationsverzeichnis');
    }
    elsif (!$tresor && (!defined $pw0 || $pw0 eq '')) {
        # Kein stiller Rueckfall auf Klartext - siehe der Block-Kommentar
        # oben. Gemeldet wird es aber ausdruecklich, lokal UND an den
        # Server: Ein Standort, der aus diesem Grund dauerhaft kein
        # Eigenbackup bekommt, soll das nicht erst merken, wenn er es
        # braucht.
        log_oeffnen();
        FM::Events::add($rt, 'error', 'backup', FM::Meldung->new('backup_plugin_kein_passwort'), msno => 0);
        say_err('Plugin (msno 0): kein Miniserver-Passwort verfuegbar - kein Eigenbackup');
        $fehler_gesamt++;
    }
    elsif ($dry) {
        say_v('Plugin (msno 0): Trockenlauf - ' . scalar(@lb_dateien) . ' Dateien, nichts uebertragen');
    }
    else {
        log_oeffnen();
        # Das Manifest kennzeichnet das Archiv als Eigenbackup (FM::Restore
        # prueft es). Es geht nicht in den Fingerabdruck - es traegt den
        # Zeitpunkt und machte sonst jeden Stand zu einem neuen.
        my $mversion = eval {
            no strict 'refs';
            defined &{'LoxBerry::System::pluginversion'}
                ? LoxBerry::System::pluginversion() : undef;
        } || '';
        my $manifest = JSON::PP->new->canonical->encode({
            typ => FM::Backup::Pack::MANIFEST_TYP(),
            plugin_version => $mversion,
            erzeugt_am => $now,
        });
        my $r = FM::Backup::Strom::senden(%strom_basis,
            msno => 0, scope => 'system', passwort => $pw0,
            dateien => [ @lb_dateien,
                         { name => 'manifest.json', size => length $manifest, ohne_fp => 1,
                           holen => sub { \$manifest } } ]);
        melden(FM::Meldung->new('wer_plugin'), $r);
    }
}

for my $msno (sort { $a <=> $b } keys %miniservers) {
    last if $ohne_tresor ne '';
    next if defined $msno_wahl && $msno != $msno_wahl;

    my $ms   = $miniservers{$msno};
    my $base = FM::Miniserver::base_url($ms);
    my $cred = $ms->{Credentials_RAW};

    log_oeffnen();
    say_v("Miniserver $msno: Auflisten");
    my $dirs = FM::Backup::Catalog::scope_dirs($scope);
    my $roh_ms = sub { say_deb("Miniserver $msno: $_[0]") };
    # Application Firewall des Miniservers: HTTP 429 abwarten. Nach dem Warten
    # steht ihr Stand im Log - daran sieht man, ob 404-Antworten aus einem
    # anderen Programm dieses LoxBerry die Sperre ausgeloest haben.
    my $fw = FM::Firewall->new(
        melden => sub { say_warn("Miniserver $msno: $_[0]") },
        danach => sub {
            my ($ok, $body) = FM::Miniserver::get($base, $cred, '/jdev/sys/firewall', $roh_ms);
            my $t = $ok ? FM::Firewall::stand_text($body, FM::Firewall::eigene_ip($base)) : undef;
            say_v("Miniserver $msno: " . ($t // 'Stand der Application Firewall nicht lesbar'));
        });
    my $t0 = Time::HiRes::time();
    my ($dateien, $fehler) = FM::Backup::Fetch::walk($base, $cred, $dirs, undef, $roh_ms, $fw);

    if (@$fehler) {
        FM::Events::add($rt, 'error', 'backup', FM::Meldung->new('ms', $msno, $fehler->[0]), msno => 0);
        say_err("Miniserver $msno: " . $fehler->[0]);
        $fehler_gesamt++;
        next;
    }
    say_v(sprintf('Miniserver %s: %d Dateien aufgelistet in %.1f s', $msno, scalar(@$dateien), Time::HiRes::time() - $t0));

    if ($dry) {
        say_v("Miniserver $msno: Trockenlauf - nichts uebertragen");
        next;
    }

    # Das AES-Passwort ist das Miniserver-eigene (general.json,
    # Credentials_RAW - siehe FM::Miniserver::backup_passwort()). Fehlt es,
    # gibt es fuer DIESEN Miniserver keine Sicherung statt einer
    # unverschluesselten.
    my $pw = FM::Miniserver::backup_passwort($ms);
    if (!$tresor && (!defined $pw || $pw eq '')) {
        FM::Events::add($rt, 'error', 'backup', FM::Meldung->new('ms', $msno, FM::Meldung->new('grund_kein_ms_passwort')),
            msno => 0);
        say_err("Miniserver $msno: kein Passwort hinterlegt - wird nicht gesichert");
        $fehler_gesamt++;
        next;
    }

    # Loxone-kompatibler Dateiname (Nutzerwunsch 2026-09-09): Loxone Config
    # erkennt ein entpacktes Backup in seinem eigenen Backups-Verzeichnis nur,
    # wenn das Zielverzeichnis genau so heisst wie beim LoxBerry-eigenen
    # Backup-Plugin - "Backup_<IP>_<lokale Zeit>_<Firmware ohne Punkte>".
    # Beide Werte kommen ueber die API des Miniservers, NICHT aus
    # general.json - der Betreiber koennte dort einen Hostnamen eingetragen
    # haben. Rein optional: ohne ihn faellt der Server auf das bisherige
    # Namensschema zurueck.
    my $ms_ip = FM::Miniserver::ip($ms, sub { say_deb("Miniserver $msno: $_[0]") });
    my $ms_version = FM::Miniserver::firmware_version($ms, sub { say_deb("Miniserver $msno: $_[0]") });
    my $loxname = FM::Miniserver::loxname($ms_ip, $ms_version, $now);

    # Je Datei: erst ins Wegwerfverzeichnis im RAM, dann in den Strom. Ein
    # Lesefehler mitten in der Datei kostet so nur diese Datei - direkt in
    # den Strom geschrieben, stuende eine halbe Datei im Archiv.
    my $ziel = File::Spec->catfile($tmpdir, 'datei');
    my @liste = map {
        my $d = $_;
        { name => substr($d->{path}, 1), size => $d->{size}, datum => $d->{datum}, weg => 1,
          holen => sub {
              my ($got, $bytes, $status) = FM::Backup::Fetch::get_to_file($base, $cred, $d->{path}, $ziel,
                  $roh_ms, $fw);
              # 429 trotz Wartens: abbrechen statt jede weitere Datei einzeln
              # als "nicht gesichert" zu verbuchen. Strom::senden macht aus der
              # Meldung den Grund des Fehlschlags.
              die FM::Meldung->new('grund_firewall') if !$got && ($status // 0) == 429;
              return (undef, $status) if !$got;
              say_deb("Miniserver $msno: $d->{path} ($bytes Byte)");
              return $ziel;
          } }
    } @$dateien;
    my $r = FM::Backup::Strom::senden(%strom_basis,
        msno => $msno, scope => FM::Backup::Strom::scope_string($scope),
        loxname => $loxname, passwort => $pw, dateien => \@liste,
        sagen => $roh_ms);
    melden(FM::Meldung->new('wer_ms', $msno), $r);
}

remove_tree($tmpdir);

# "Letztes Backup" auf der Startseite des Plugins: der Zeitpunkt des letzten
# Laufs, in dem etwas gesichert wurde oder der Server den Stand schon kannte.
# Im Zustand (RAM), nicht auf der Karte.
if ($erfolg && !$dry) {
    my $frisch = FM::State::load($rt);
    $frisch->{backup_ok} = $now;
    FM::State::save($rt, $frisch);
}

FM::Loxlog::ende($log);

# Exitcode: 1, sobald ein Miniserver (oder das Eigenbackup) scheiterte. Der
# Auftrag "Backup jetzt erstellen" (fm_sync.pl, backup_now) meldet sonst
# Erfolg, obwohl nichts gesichert wurde.
exit($fehler_gesamt > 0 ? 1 : 0);
