#!/usr/bin/perl
#
# fm_enroll.pl - loest einen Bereitstellungscode ein. Einmal je Standort.
#
# Ablauf, aus der Spec:
#   1. Schluesselpaar erzeugen - der private Schluessel verlaesst den
#      LoxBerry nie
#   2. Serverkette holen und pruefen: gegen die eingebaute Wurzel UND gegen
#      den Fingerprint aus dem Bereitstellungscode
#   3. erst danach die Schluesselanforderung senden
#   4. das zurueckkommende Site-Zertifikat pruefen, bevor es gespeichert wird
#
# Schritt 2 ist der doppelte Boden: ein untergeschobener Server scheitert,
# BEVOR der Token die Leitung verlaesst.
#
# Die Endpunkte heissen api/hello.php und api/enroll.php, nicht /api/v1/hello
# wie in der urspruenglichen Spec (2026-08-23) vorgesehen: Auf der ersten
# echten Installation (testapp.smartfleetmanager.de) scheiterte die saubere
# Adresse an einer Apache-Eigenheit, die sich nicht zuverlaessig beherrschen
# liess - sobald api/.htaccess ein "Require all denied" enthaelt, wird die
# Berechtigung gegen den URSPRUENGLICH angefragten Namen geprueft, nicht
# gegen das Rewrite-Ziel, selbst wenn beide Regeln in derselben Datei stehen
# und das Rewrite nachweislich feuert. Da dieser Server auf ganz
# unterschiedlichen Hostern laeuft, nicht nur auf diesem einen, war das kein
# Fall fuer eine weitere Rewrite-Regel, sondern fuer den kleinsten
# gemeinsamen Nenner: die echten Dateinamen, die auf jedem PHP-Hoster ohne
# Sonderfall funktionieren.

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
use Digest::SHA qw(sha256);
use FM::B64 qw(b64u_encode b64u_decode);
use FM::Config;
use FM::Loxlog;
use FM::Keys;
use FM::Cert;
use FM::Http;

# Standortname: auf einem echten LoxBerry liefert LoxBerry::System::lbhostname()
# den konfigurierten Namen. Das Modul ist aber nur dort vorhanden - dieses
# Skript soll auch ohne installierten LoxBerry laufen (Tests, Entwicklung),
# deshalb ist das Nachladen weich: fehlt das Modul, faellt es auf `hostname`
# zurueck statt abzubrechen. Kein hart kodierter LoxBerry-Basispfad noetig,
# `require` findet das Modul ueber @INC/PERL5LIB der Installation.
sub _sitename {
    my ($cfg) = @_;
    return $cfg->{name} if $cfg->{name};
    my $name = eval {
        require LoxBerry::System;
        LoxBerry::System->import(qw(lbhostname));
        return lbhostname();
    };
    if (!defined $name || $name eq '') {
        $name = `hostname`;
        chomp $name if defined $name;
    }
    return (defined $name && $name ne '') ? $name : 'LoxBerry';
}

my ($dir, $code, $force);
GetOptions('dir=s' => \$dir, 'code=s' => \$code, 'force' => \$force)
    or die "Aufruf: fm_enroll.pl --dir <konfigdir> --code <bereitstellungscode> [--force]\n";
die "fm_enroll: --dir fehlt\n"  if !$dir;
die "fm_enroll: --code fehlt\n" if !$code;

# Jede Ausgabe geht auch ins Logfile des Plugins.
#
# Bisher druckte dieses Skript direkt mit print - fuer einen Aufruf von Hand
# genuegt das, aber der Weg ueber die Plugin-Oberflaeche ist der Normalfall,
# und dort sieht niemand die Konsole. Ohne Log bliebe von einer gescheiterten
# Verbindung nichts als die Fehlermeldung im Browser; mit Log steht darin,
# wie weit es gekommen ist.
#
# force_debug => 1: Die Kopplung findet je Standort GENAU EINMAL statt - ein
# zweiter Versuch nach einem Fehlschlag startet mit einem neuen
# Bereitstellungscode, der alte Lauf laesst sich nicht wiederholen. Den
# normalen Betriebs-Loglevel (haeufig 3, "nur Fehler") gelten zu lassen hiesse,
# ausgerechnet bei diesem einmaligen Vorgang auf gute Diagnose zu verzichten.
my $log = FM::Loxlog::start(
    'connect', 'Verbindung zum Server wird aufgebaut',
    force_debug => 1,
);
sub sag {
    my $text = "@_";
    print "$text\n";
    FM::Loxlog::inf($log, $text);
}
# Zwischenschritte, die im normalen Betrieb nur Rauschen waeren, bei der
# Fehlersuche aber den Unterschied machen (siehe force_debug oben - sie
# erscheinen hier IMMER, nicht erst ab Stufe 7).
sub diag {
    FM::Loxlog::deb($log, "@_");
}

# Beendet den Lauf: schreibt den Grund ZUERST als Fehler ins Log, dann erst
# die Standardmeldung von Perls die() (STDOUT/STDERR, von der Plugin-
# Oberflaeche eingefangen und uebersetzt - siehe index.cgi:enroll_fehlertext()).
# Ohne dieses Umleiten stand der Fehlschlag NUR einmalig im Browser: Perls
# die() weiss nichts von FM::Loxlog, und ein spaeterer Blick ins Log dieses
# Standorts zeigte nichts als abgebrochene Fortschrittszeilen - der eigentliche
# Grund war schon durch die Anzeige gescrollt oder die Seite laengst neu
# geladen.
sub stirb {
    my ($text) = @_;
    FM::Loxlog::err($log, $text);
    FM::Loxlog::ende($log);
    die "$text\n";
}

# Kuerzt ein Geheimnis fuer die Log-Ausgabe auf einen Anfang, der beim
# Wiedererkennen hilft ("ist das derselbe Code wie im Bereitstellungslink"),
# aber nicht genuegt, um ihn zu erraten oder zu missbrauchen. Der
# Bereitstellungscode ist ein Einmal-Token (Spec 4.1) - waehrend eines
# fehlgeschlagenen Versuchs ist er noch NICHT eingeloest und damit noch
# gueltig; ihn vollstaendig ins Log zu schreiben waere ein Log, das man nicht
# gefahrlos zur Fehlersuche weitergeben koennte.
sub kurz {
    my ($geheimnis) = @_;
    return '(leer)' if !defined $geheimnis || $geheimnis eq '';
    return length($geheimnis) <= 12
        ? substr($geheimnis, 0, 4) . '...'
        : substr($geheimnis, 0, 8) . '...(' . length($geheimnis) . ' Zeichen)';
}

# Fuehrt einen Codeblock aus und meldet einen Fehlschlag ueber stirb() - fasst
# Aufrufe zusammen, die selbst keine Ahnung von FM::Loxlog haben (FM::Keys,
# FM::Config::save). Ohne das stuende deren Fehlschlag NUR in der einmaligen
# Browseranzeige, wie es vor diesem Umbau fuer das ganze Skript galt.
sub versuchen {
    my ($code) = @_;
    my @erg = eval { $code->() };
    if ($@) {
        (my $grund = $@) =~ s/\s+\z//;
        stirb($grund);
    }
    return wantarray ? @erg : $erg[0];
}

my $cfg = FM::Config::load($dir);
diag("Konfigurationsverzeichnis: $dir");
if ($cfg->{site} && !$force) {
    stirb("fm_enroll: dieser Standort ist bereits angemeldet ($cfg->{site}).\n"
      . "Mit --force wird die Anmeldung ersetzt - der alte Standort bleibt auf dem\n"
      . "Server bestehen und muss dort geloescht werden.");
}

my $p = eval { FM::Config::parse_code($code) };
if (!$p) {
    (my $grund = $@) =~ s/\s+\z//;
    stirb($grund);
}
diag("Code entschluesselt - Serveradresse: $p->{url}, Fingerprint: " . kurz($p->{fp})
     . ", Token: " . kurz($p->{token}));
sag("Server: $p->{url}");
# Server auf einem LoxBerry ("l":1 im Code): selbst signiertes Zertifikat,
# also ohne Zertifikatspruefung - aber NUR dann. FM::Config::load oben hat die
# Pruefung nach der alten agent.json gesetzt; massgeblich ist jetzt der Code.
FM::Http::verify_ssl(!$p->{lb});
sag("Server laeuft auf einem LoxBerry (Testinstallation) - Zertifikat wird nicht geprueft.") if $p->{lb};

# --- 1. Schluesselpaar ---
my $keyfile = FM::Config::keyfile($dir);
# Nur ein BRAUCHBARER Schluessel wird wiederverwendet. Eine leere oder
# kaputte site.key (etwa nach einem Upgrade auf voller Platte) hat frueher
# jede erneute Anmeldung mit "Pubkey konnte nicht abgeleitet werden" scheitern
# lassen - und war ohne Handarbeit auf dem Geraet nicht loszuwerden.
if (-s $keyfile && !$force && eval { FM::Keys::public_raw($keyfile); 1 }) {
    sag("Vorhandenen Schluessel wiederverwenden.");
} else {
    versuchen(sub { FM::Keys::generate($keyfile) });
    sag("Neues Schluesselpaar erzeugt.");
}
my $pub = FM::Keys::public_raw($keyfile);
diag("Oeffentlicher Schluessel (b64u): " . b64u_encode($pub));

# --- 2. Server pruefen, BEVOR etwas gesendet wird ---
diag("GET $p->{url}/api/hello.php");
my ($st, $body) = FM::Http::get("$p->{url}/api/hello.php");
diag("hello: HTTP $st, " . length($body // '') . " Bytes Antwort");
stirb("fm_enroll: hello antwortet mit HTTP $st") if $st != 200;
my $hello = eval { JSON::PP->new->decode($body) };
stirb("fm_enroll: hello liefert kein gueltiges JSON") if !$hello;

# Vertrauensanker ist allein der Fingerabdruck der CA im Bereitstellungscode.
# Passt er nicht, endet es hier - bevor der Token gesendet wird.
my ($srv_cert, $ca_cert) = split /~/, ($hello->{chain} // ''), 2;
my $ca_payload = eval { FM::Cert::decode($ca_cert) };
stirb("fm_enroll: die Serverkette ist ungueltig: $@") if !$ca_payload;
my $fp = b64u_encode(sha256(b64u_decode($ca_payload->{pub})));
diag("Partner-CA aus hello: $ca_payload->{sub}, Fingerprint " . kurz($fp));
if ($fp ne $p->{fp}) {
    stirb("fm_enroll: der Fingerprint der Partner-CA passt nicht zum Bereitstellungscode.\n"
      . "  erwartet: $p->{fp}\n  gefunden: $fp\n"
      . "Abbruch, ohne dass der Token gesendet wurde.");
}
my $srv_leaf = eval {
    FM::Cert::verify_chain($hello->{chain}, expect_typ => 'srv', ca_fp => $p->{fp});
};
stirb("fm_enroll: die Serverkette ist ungueltig: $@") if !$srv_leaf;
diag("Serverkette gueltig - Blatt: $srv_leaf->{sub}");
sag("Server geprueft: $srv_leaf->{sub} unter $ca_payload->{sub}");

# --- 3. Schluesselanforderung senden ---
my $pub_b64 = b64u_encode($pub);
my $ts      = time();
my $selfsig = b64u_encode(versuchen(sub {
    FM::Keys::sign($keyfile, "enroll\n$p->{token}\n$pub_b64\n$ts")
}));

my $name = _sitename($cfg);
diag("Standortname: $name, Zeitstempel: $ts");

my $req = JSON::PP->new->canonical->encode({
    v => 1, token => $p->{token}, pub => $pub_b64,
    name => $name, ts => $ts, selfsig => $selfsig,
});
diag("POST $p->{url}/api/enroll.php (token im Log gekuerzt: " . kurz($p->{token}) . ")");
my ($st2, $body2) = FM::Http::post_json("$p->{url}/api/enroll.php", $req);
diag("enroll: HTTP $st2, Antwort: " . (defined $body2 ? substr($body2, 0, 500) : '(leer)'));
stirb("fm_enroll: enroll antwortet mit HTTP $st2: $body2") if $st2 != 200;
my $ans = eval { JSON::PP->new->decode($body2) };
stirb("fm_enroll: enroll liefert kein gueltiges JSON") if !$ans;
stirb("fm_enroll: Server meldet Zustand '$ans->{status}'") if ($ans->{status} || '') ne 'issued';

# --- 4. Die Antwort pruefen, bevor sie gespeichert wird ---
my $leaf = eval {
    FM::Cert::verify_chain($ans->{chain}, expect_typ => 'site',
                           expect_sub => $ans->{site}, ca_fp => $p->{fp});
};
stirb("fm_enroll: das ausgestellte Zertifikat ist ungueltig: $@") if !$leaf;
diag("Ausgestelltes Zertifikat gueltig - Standort: $ans->{site}, gueltig bis "
     . scalar(gmtime($leaf->{exp})) . " UTC");
stirb("fm_enroll: das Zertifikat traegt einen fremden Schluessel - Abbruch")
    if b64u_decode($leaf->{pub}) ne $pub;

# Der Server entscheidet ueber den ENDGUELTIGEN Namen (Enroll.php bevorzugt
# den beim Erzeugen des Codes eingegebenen Standortnamen vor dem hier
# gemeldeten lokalen Hostnamen - siehe dortiger Kommentar). Ohne diese
# Uebernahme zeigte die Partner-UI den vom Partner gewaehlten Namen, waehrend
# dieser LoxBerry selbst weiterhin seinen eigenen, oft nichtssagenden
# Hostnamen anzeigte ("loxberry", "raspberrypi") - zwei Namen fuer denselben
# Standort. Ein aelterer Server ohne dieses Feld liefert kein "name" - dann
# bleibt der lokal gemeldete Name die einzige verfuegbare Angabe.
$name = $ans->{name} if defined $ans->{name} && $ans->{name} ne '';

# Der Name DES PARTNERS (z.B. "ElbAutomation", beim Ausstellen der Partner-CA
# eingegeben) steht nur in der Datenbank des Servers, nirgends im Zertifikat -
# $ca_payload->{sub} ist die technische Kennung (z.B. "partner:e2e"), keine
# vorzeigbare Bezeichnung. Ein aelterer Server ohne dieses Feld liefert kein
# "partner_name" - dann bleibt die Kennung der einzige verfuegbare Name.
my $partner_name = (defined $ans->{partner_name} && $ans->{partner_name} ne '')
    ? $ans->{partner_name} : $ca_payload->{sub};

# lb_server nur fuer einen Server auf einem LoxBerry - und bei einer erneuten
# Anmeldung an einem anderen Server nicht aus der alten agent.json erben.
my %alt = %$cfg;
delete $alt{lb_server};
versuchen(sub { FM::Config::save($dir, {
    %alt,
    ($p->{lb} ? (lb_server => 1) : ()),
    site        => $ans->{site},
    name        => $name,
    server      => $p->{url},
    path_prefix => FM::Config::path_prefix($p->{url}),
    chain       => $ans->{chain},
    srv_pub     => $srv_leaf->{pub},
    partner     => $ca_payload->{sub},
    partner_name => $partner_name,
    enrolled_at => time(),
}) });

sag("Angemeldet als $ans->{site}");
sag("Gueltig bis " . scalar(gmtime($leaf->{exp})) . " UTC");
# Die Schlussaussage als eigene Meldung (Stufe "ok"), nicht als Text im
# LOGEND: In der Fusszeile liesse sie sich weder filtern noch nach Stufe
# unterscheiden - und sie ist das Wichtigste, was dieser Lauf zu sagen hat.
FM::Loxlog::ok($log, 'Verbindung hergestellt');
FM::Loxlog::ende($log);
exit 0;
