#!/usr/bin/perl
#
# index.cgi - Plugin-Oberflaeche auf dem Kunden-LoxBerry.
#
# Genau eine Aufgabe (Spec 7.0): ein Link auf den Server, der sich in einem
# neuen Tab oeffnet - danach laeuft alles ausserhalb des LoxBerry-Rahmens.
# Dazu der Zustand des Agenten, ausschliesslich aus der LOKALEN Konfiguration
# (agent.json, state.json, die Backup-Ablage) - der Server wird dafuer nicht
# gefragt.
#
# LoxBerry Design System: nur lb-*-Klassen, Farben ausschliesslich ueber
# Tokens, Vorlage ist das Sample Plugin V4. Kein eigenes Design - eine
# Plugin-Oberflaeche, die aus dem Rahmen faellt, sieht nach Fremdkoerper aus,
# und der Nutzer traut ihr weniger. Kein hart kodierter Basispfad.
#
# Dazu (Subsystem 5, Task 1) die Vergabe des Tunnel-Passworts: erzeugen,
# mit FM::TunnelPw::pruefen() gegen die 45-Bit-Schwelle abweisen oder
# annehmen, zu K ableiten und lokal ablegen. Das Passwort selbst verlaesst
# diese Seite nie - siehe FM::TunnelPw.

use strict;
use warnings;

use CGI;
# OBERGRENZE FUER HOCHGELADENE DATEN, 20 MB.
#
# Diese Seite nimmt seit dem Reiter "Wiederherstellung" einen Datei-Upload
# an, und CGI.pm liest einen POST-Rumpf vollstaendig ein, bevor irgendein
# Code von hier laeuft. Ohne Riegel bestimmt allein der Absender, wie viel
# Speicher dieser Prozess belegt - auf einem Raspberry Pi mit 1 GB ist das
# keine theoretische Sorge. 20 MB sind reichlich: Das gesicherte
# Konfigurationsverzeichnis ist wenige Kilobyte gross.
#
# CGI.pm bricht bei Ueberschreitung NICHT ab, es setzt cgi_error() und
# liefert leere Parameter. Ohne die Auswertung weiter unten saehe der
# Betreiber deshalb "Bitte eine Datei auswaehlen" - eine Meldung, die in die
# voellig falsche Richtung weist.
$CGI::POST_MAX = 20 * 1024 * 1024;
use LoxBerry::System;
use LoxBerry::Web;
use HTML::Template;

# Der Weg zu den FM-Modulen.
#
# $lbpbindir traegt den Pluginordner bereits - LoxBerry::System leitet ihn aus
# dem eigenen Pfad ab und deckt dabei alle sieben Verzeichnisse ab
# (webfrontend, templates, log, data, config, bin, system/daemons). Der Ordner
# ist dynamisch, weil der Core bei einer Namenskollision 01, 02, ... anhaengt -
# und genau deshalb wird er hier nicht selbst zusammengesetzt.
#
# Die Module liegen unter bin/ und nicht in einem eigenen lib/ auf gleicher
# Ebene: plugininstall.pl kopiert aus dem Archiv kein lib/ im
# Wurzelverzeichnis, es reist deshalb unter bin/ mit.
#
# Ein hartes "use LoxBerry::System" ist hier richtig, anders als in den
# bin-Skripten: Diese Seite laeuft ausschliesslich im LoxBerry-Rahmen. Ohne
# lbheader() und das Templateverzeichnis gaebe es nichts anzuzeigen, und ein
# weiches Laden wuerde nur verschleiern, dass die Seite ohne LoxBerry gar
# nicht gedacht ist.
use lib "$LoxBerry::System::lbpbindir/lib";

# Ohne Importliste: LoxBerry::System exportiert selbst decode_json, from_json
# und to_json. Zwei Exporteure fuer denselben Namen ergeben bei jedem
# Seitenaufruf "Prototype mismatch"-Warnungen im Fehlerprotokoll des
# Webservers. Hier wird die Klasse ohnehin nur vollqualifiziert benutzt.
use JSON::PP ();
use File::Spec;
use File::Path ();
use File::Temp ();
use POSIX ();
use FM::B64;
use FM::Paths;
use FM::Config;
use FM::Pin;
use FM::Restore;
use FM::Settings;
use FM::Miniserver;
use FM::State;
use FM::TunnelPw;
use FM::Vault;
use FM::Tunnel;

my $cgi     = CGI->new;
my $POST    = $cgi->Vars;
my $version = LoxBerry::System::pluginversion();
my %L;

my $configdir = $lbpconfigdir;

# Zustand, Sperren und der PIN-Freigabeschein liegen im RAM, nicht auf der
# Speicherkarte - siehe FM::Paths. Die Oberflaeche liest den Zustand nur; das
# Anlegen und die einmalige Uebernahme uebernehmen die bin-Skripte, die
# ohnehin jede Minute laufen.
my $rt = FM::Paths::laufzeit($configdir);
my $cfg       = FM::Config::load($configdir);

# Die Einstellungen des Betreibers stehen in plugin.json, nicht in agent.json:
# Sie gehoeren dem Geraet, nicht der Anmeldung, und ueberleben deshalb ein
# Abmelden. FM::Settings::get() faellt auf agent.json zurueck, solange dort
# noch Werte einer aelteren Installation stehen.
my $stg = {
    tunnel_erlaubt   => FM::Settings::get($configdir, 'tunnel_erlaubt',   $cfg),
    # Miniserver, die dieser LoxBerry NICHT uebertraegt - mitgefuehrt, damit
    # jedes andere Speichern die Auswahl nicht loescht (save() schreibt nur,
    # was in $stg steht).
    ms_weglassen     => FM::Settings::get($configdir, 'ms_weglassen',     $cfg),
};

# --- Sprache und Template ---
#
# Das Markup steht vollstaendig in templates/index.html, die Texte in
# templates/lang/language_de.ini und _en.ini. Aufbau wie im Sample Plugin V4:
# HTML::Template fuer den Inhalt, LoxBerry::Web fuer Kopf und Fuss.
#
# readlanguage() fuellt BEIDES - die Template-Variablen und den %L-Hash. Es
# steht deshalb GANZ OBEN und nicht erst bei der Ausgabe: Die
# Formularverarbeitung weiter unten baut bereits uebersetzte Meldungstexte,
# und alter_text() liest %L ebenfalls. Stuende es weiter unten, waeren beide
# leer - ohne dass es auffiele, denn ein fehlender Hash-Schluessel ist in Perl
# schlicht undef.
# DREI SEITEN, EIN SKRIPT - unterschieden ueber ?form=, wie im Sample Plugin.
#
# Getrennte Templates statt eines grossen mit drei TMPL_IF-Zweigen: Jede Seite
# hat ihre eigene Aufgabe, und ein Template, das alle drei enthaelt, waere beim
# Lesen kaum noch zu ueberblicken. Der Preis ist eine Fallunterscheidung hier;
# sie ist billiger als drei verschachtelte Bedingungen im Markup.
#
# Die Aktionen (Anmelden, Einstellungen speichern, Tunnel-Passwort) laufen
# unabhaengig davon oben durch - ein POST landet immer auf derselben Seite, von
# der er kam, weil das Formular ?form= mitschickt.
my %SEITEN = (
    status   => 'index.html',
    settings => 'settings.html',
    logs     => 'logs.html',
);
my $form = defined $POST->{form} ? $POST->{form} : '';
$form = $cgi->param('form') || '' if $form eq '';
# Der Wert kommt aus dem Request und wird deshalb gegen den Katalog geprueft,
# nicht in einen Dateinamen eingesetzt: "../../etc/passwd" waere sonst ein
# gueltiges Formular.
$form = 'status' if !exists $SEITEN{$form};

my $template = LoxBerry::System::read_file("$lbptemplatedir/$SEITEN{$form}");
my $out = HTML::Template->new_scalar_ref(
    \$template,
    global_vars       => 1,
    loop_context_vars => 1,
    die_on_bad_params => 0,
);
%L = LoxBerry::System::readlanguage($out, 'language.ini');

# DAZU DIE SYSTEMSPRACHE (SECUREPIN.*, COMMON.*). Die PIN-Abfrage ist die des
# Cores, zeichengetreu aus templates/system/mqtt.html uebernommen - dann muessen
# auch ihre Texte von dort kommen, sonst stuende auf einer bekannten Oberflaeche
# eine selbstgeschriebene Uebersetzung.
#
# Der DRITTE Parameter ist noetig: readlanguage() nimmt die Systemsprache nur,
# wenn er gesetzt ist ODER kein Pluginverzeichnis vorliegt - und hier liegt
# eines vor. Ohne ihn bekaeme das Template die Plugin-Sprache ein zweites Mal
# und alle SECUREPIN-Felder blieben leer.
LoxBerry::System::readlanguage($out, undef, 1);

my $now = time();

# --- HTML-Maskierung ---
#
# Standortname und Server-URL kommen aus der eigenen Konfiguration, sind
# damit aber letztlich Fremdeingabe (der Standortname geht vom Agenten aus
# in den Bereitstellungscode-Dialog, die Server-URL steht im Code selbst) -
# deshalb wie ueberall sonst im Projekt maskiert statt roh ausgegeben.
sub esc {
    my ($s) = @_;
    return '' if !defined $s;
    $s =~ s/&/&amp;/g;
    $s =~ s/</&lt;/g;
    $s =~ s/>/&gt;/g;
    $s =~ s/"/&quot;/g;
    return $s;
}

# Sekundenzahl menschenlesbar, dieselbe Staffelung wie die Flottenuebersicht
# des Servers - eigener Nachbau statt gemeinsamer Code, weil die beiden
# Oberflaechen vollstaendig getrennt bleiben: Diese hier folgt dem LoxBerry
# Design System, die des Servers laeuft auch bei einem Webhoster ohne
# LoxBerry-Bibliothek. undef heisst "noch nie".
sub alter_text {
    my ($sekunden) = @_;
    return $L{'FM.NIE'} if !defined $sekunden;
    $sekunden = 0 if $sekunden < 0;
    return sprintf($L{'FM.VOR_SEK'},  $sekunden)                   if $sekunden < 90;
    return sprintf($L{'FM.VOR_MIN'},  int($sekunden / 60 + 0.5))   if $sekunden < 5400;
    return sprintf($L{'FM.VOR_STD'},  int($sekunden / 3600 + 0.5)) if $sekunden < 172800;
    return sprintf($L{'FM.VOR_TAGE'}, int($sekunden / 86400 + 0.5));
}

# ORTSZEIT, NICHT UTC. Die Regel "immer UTC" gilt fuer den Server: Der laeuft
# beim Hoster in einer unbekannten Zeitzone, und dort waere jede oertliche
# Angabe geraten. Auf dem LoxBerry ist es umgekehrt - seine Zeitzone ist
# eingestellt und richtig, und wer vor dem Geraet steht, vergleicht die
# Anzeige mit seiner Armbanduhr. "14:32 UTC" zwingt ihn zum Kopfrechnen.
#
# Die Kennung wird mitgeschrieben (CEST, CET, ...), damit die Angabe auch dann
# eindeutig bleibt, wenn jemand sie abschreibt oder weiterleitet.
sub zeitpunkt_text {
    my ($ts) = @_;
    return '-' if !defined $ts;
    my @l = localtime($ts);
    my $zone = POSIX::strftime("%Z", @l);
    return sprintf('%04d-%02d-%02d %02d:%02d%s',
                   $l[5] + 1900, $l[4] + 1, $l[3], $l[2], $l[1],
                   (defined $zone && $zone ne '' ? " $zone" : ''));
}

# Aus der Fehlerausgabe von fm_enroll.pl einen Satz machen, den jemand ohne
# Kenntnis des Innenlebens versteht.
#
# WARUM UEBERSETZEN UND NICHT DURCHREICHEN: Die Rohmeldungen nennen Modulnamen
# und Exitcodes ("fm_enroll: hello antwortet mit HTTP 404"). Sie helfen beim
# Suchen im Quelltext, aber nicht der Person vor dem Bildschirm - die will
# wissen, ob sie sich vertippt hat oder ob das Netz weg ist.
#
# WARUM DER ROHTEXT TROTZDEM MITGEHT: Fuer alles, was hier nicht steht, ist er
# das Einzige, was der Partner beim Nachfragen verwerten kann. Ein
# freundliches "Es ist ein Fehler aufgetreten" ohne Details verschiebt die
# Arbeit nur auf den naechsten - und der ruft dann an.
sub enroll_fehlertext {
    my ($roh) = @_;
    $roh = '' if !defined $roh;

    # Reihenfolge: das Genaueste zuerst. 'nicht erreichbar' passt sonst auch
    # auf Faelle, fuer die es eine bessere Erklaerung gibt.
    my @faelle = (
        [ qr/beginnt nicht mit FM1-|leerer Bereitstellungscode|kein gueltiges base64url|kein gueltiges JSON|unvollstaendig/,
          'CODE_KAPUTT' ],
        [ qr/nur https ist zulaessig/,          'CODE_HTTP'    ],
        [ qr/Fingerprint der Partner-CA/,       'CODE_ANDERER_SERVER' ],
        [ qr/Serverkette ist ungueltig/,        'SERVER_UNBEKANNT' ],
        [ qr/fremden Schluessel|Zertifikat ist ungueltig/, 'SERVER_UNBEKANNT' ],
        # hello prueft den Code UEBERHAUPT NICHT (Schritt 2, noch vor jeder
        # Tokenpruefung) - ein 4xx dort kann also nichts ueber den Code
        # aussagen, egal welcher Status. Frueher matchte nur "HTTP 404" hier,
        # jeder andere 4xx von hello fiel in CODE_VERBRAUCHT durch und
        # behauptete faelschlich, der Code sei schon benutzt (gefunden: ein
        # 403 von hello, ausgeloest von einer .htaccess-Eigenheit des
        # Hosters, siehe CLAUDE.md - "Dieser Code wurde bereits verwendet"
        # war fuer diesen Fall schlicht falsch).
        [ qr/hello antwortet mit HTTP 4\d\d/,   'ADRESSE_FALSCH' ],
        # enroll.php antwortet mit 403 aus VIER unabhaengigen Gruenden
        # (Api\Enroll::handle()): einer betrifft den Code selbst
        # (enroll_denied - unbekannt, verbraucht, abgelaufen), die anderen
        # drei die LIZENZ DES PARTNERS (pruefeLizenz(), laeuft VOR dem
        # Einloesen des Tokens - der Code bleibt dabei unberuehrt). Ein
        # pauschales "jeder 4xx von enroll heisst Code verbraucht" behauptete
        # bei einer erreichten Standortgrenze etwas sachlich Falsches, obwohl
        # der Code nachweislich unbenutzt war (Fehlersuche 2026-09-03: die
        # Token-Zeile zeigte used_at=NULL). Die Antwort traegt den genauen
        # Grund als JSON-Feld "error" - der wird jetzt ausgewertet statt nur
        # der HTTP-Status.
        [ qr/"error"\s*:\s*"standortgrenze_erreicht"/, 'STANDORTGRENZE'    ],
        [ qr/"error"\s*:\s*"lizenz_abgelaufen"/,       'LIZENZ_ABGELAUFEN' ],
        [ qr/"error"\s*:\s*"lizenz_unlesbar"/,         'LIZENZ_UNLESBAR'   ],
        [ qr/"error"\s*:\s*"enroll_denied"|Server meldet Zustand/, 'CODE_VERBRAUCHT' ],
        # 599 ist KEIN Statuscode des Servers: HTTP::Tiny meldet damit seine
        # eigenen Fehler - Namensaufloesung, Zeitueberschreitung, abgewiesene
        # Verbindung. Deshalb vor der 5xx-Zeile, sonst hiesse es "auf dem
        # Server ist etwas schiefgegangen", waehrend gar keiner antwortet.
        [ qr/antwortet mit HTTP 599/,           'KEIN_NETZ'    ],
        [ qr/antwortet mit HTTP 5\d\d/,         'SERVER_FEHLER' ],
        [ qr/IO::Socket::SSL fehlt/,            'KEIN_SSL'     ],
        [ qr/Verbindung|timeout|Timeout|resolve|refused|Netz/i, 'KEIN_NETZ' ],
    );

    for my $f (@faelle) {
        next if $roh !~ $f->[0];
        return $L{'FM.ENROLL_' . $f->[1]};
    }

    # Unbekannt: der Rohtext, aber mit einer Einleitung, die sagt, was zu tun
    # ist. Fuehrende Modulnamen weg - sie sagen dem Leser nichts.
    my $kurz = $roh;
    $kurz =~ s/\b(fm_enroll|FM::[A-Za-z:]+)\s*:\s*//g;
    $kurz =~ s/\s+/ /g;
    $kurz =~ s/^\s+|\s+$//g;
    $kurz = substr($kurz, 0, 300) if length($kurz) > 300;
    return $L{'FM.ENROLL_UNBEKANNT'} . ($kurz ne '' ? " ($kurz)" : '');
}

my $angemeldet = ($cfg->{site} && $cfg->{server}) ? 1 : 0;

# ---------------------------------------------------------------------------
# Welche Aktion, und geht sie ueberhaupt?
#
# ALLE Formulare sind immer sichtbar - auch bevor der Standort angemeldet ist.
# Ein Feld, das erst nach der Anmeldung auftaucht, laesst den Betreiber raten,
# was ihn noch erwartet.
#
# Damit muss aber jede Aktion ANTWORTEN, auch wenn sie gerade nicht geht: Ein
# Formular, das man abschicken kann und das kommentarlos nichts tut, ist
# schlimmer als eines, das fehlt - beim einen sucht man den Fehler bei sich.
#
# Was eine Anmeldung braucht, und warum nur diese drei:
#   setzen   - das Tunnel-Passwort wird mit der SiteId als Salt abgeleitet
#              (Spec 4.3); ohne Standort gibt es keinen Salt.
#   pruefen  - ein Poll ohne Gegenstelle ist kein Test, sondern ein No-op.
#   abmelden - es gibt nichts abzumelden.
#
# Alles andere geht auch vorher: Ein Passwortvorschlag ist reiner Zufall, der
# Support-Riegel und die Backup-Ablage sind lokale Einstellungen, die eine
# spaetere Anmeldung unberuehrt laesst.
# DIE AKTION KOMMT AUS param(), NICHT AUS $POST.
#
# CGI->Vars verbindet mehrfach gesendete Felder mit einem NUL-Byte. Kommt
# "aktion" zweimal an - etwa weil ein Formular ein verstecktes Feld dieses
# Namens traegt und der Browser zusaetzlich einen Knopf mitschickt -, stuende
# in $POST->{aktion} dann "tunnel_erlaubt_aus\0tunnel_erlaubt_ein". Das
# trifft auf keine bekannte Aktion, und die Seite tut still gar nichts: keine
# Meldung, kein Fehler, nur eine Einstellung, die nicht gespeichert wird.
#
# Genau so ist es passiert. Behoben ist es im Formular selbst (dort steht
# jetzt set statt append), aber die Stelle hier bleibt die Absicherung: Wer
# ein neues Formular baut und dabei denselben Fehler macht, bekommt die erste
# Aktion ausgefuehrt statt eines stillen Nichts.
my $aktion = $cgi->param('aktion');
$aktion = '' if !defined $aktion;
# ALLES ausser dem Verbinden selbst. Solange die Elemente ausgegraut sind,
# kommt hier ohnehin nichts an - die Pruefung bleibt trotzdem, denn ein
# "disabled" im HTML ist eine Bequemlichkeit fuer den Betreiber, keine
# Absicherung: Wer die Anfrage von Hand schickt, umgeht es muehelos.
# Was OHNE Verbindung nicht geht - und nur das.
#
# Die Liste war vorher zu lang. Sie enthielt auch den Support-Riegel und die
# Einstellungen, und das Ergebnis war widersprueChlich: Der Betreiber schaltete
# die Fernwartung frei, klickte auf "Zufallspasswort erzeugen" - und fand
# danach alles wieder gesperrt, weil der Server jede dieser Aktionen abwies.
#
# Der Riegel, die Ordnerauswahl und das Sammelintervall sind LOKALE
# Entscheidungen dieses Geraets. Sie ueberleben eine spaetere Anmeldung
# unveraendert, und es gibt keinen Grund, sie vorher zu verweigern.
#
#   setzen   - das Passwort wird mit der SiteId als Salt abgeleitet
#              (Spec 4.3); ohne Standort gibt es keinen Salt.
#   pruefen  - ein Poll ohne Gegenstelle ist kein Test.
#   abmelden - es gibt nichts abzumelden.
my %BRAUCHT_ANMELDUNG = (setzen => 1, pruefen => 1, abmelden => 1);

# ---------------------------------------------------------------------------
# SecurePIN: die Einstellungen sind gesperrt, bis sie stimmt
#
# Vorbild ist die MQTT-Seite des Cores (webfrontend/htmlauth/system/mqtt.cgi):
# ein AJAX-Zweig prueft die PIN, das Formular wird danach freigeschaltet.
#
# ZWEI DINGE GEHEN DARUEBER HINAUS, weil ein Dialog im Browser allein nichts
# absichert:
#
#   1. Die Seite liefert die Einstellungen GAR NICHT AUS, solange keine
#      Freigabe vorliegt. Sonst staenden Serveradresse, Sicherungsordner und
#      der Zustand der Fernwartung im Quelltext - und ein Blick hinein
#      genuegte, um die PIN zu umgehen.
#   2. JEDE schreibende Aktion verlangt den Freigabeschein erneut. Wer die
#      Anfrage von Hand schickt, hat den Dialog nie gesehen; ohne Schein tut
#      der Server trotzdem nichts.
#
# RUECKGABEWERTE VON check_securepin() - am Quelltext des Cores nachgesehen
# (libs/perllib/LoxBerry/System.pm), weil die naheliegende Annahme falsch ist:
#
#   undef  richtig            <- NUR das ist Erfolg
#   1      falsche PIN
#   3      gesperrt (der Core sperrt nach fuenf Fehlversuchen)
#
# Eine Pruefung auf "== 0" haelt den Erfolgsfall fuer einen Fehler und weist
# ausgerechnet die richtige PIN ab. Deshalb ausdruecklich auf defined pruefen.
#
# Um das Raten kuemmert sich der Core selbst: Er zaehlt die Fehlversuche mit
# und wartet vor jeder Antwort so viele Sekunden, wie schon danebenlagen.
# Der Schalter wird in BEIDEN Quellen gesucht: Bei einem POST liest CGI->Vars
# den Rumpf, und ein Parameter aus der Adresse kommt dort je nach Fassung
# nicht an. Der PIN-Aufruf ist ein POST (die PIN gehoert nicht in eine URL) -
# also muss der Schalter aus dem Rumpf gelesen werden koennen.
my $ajax = $POST->{ajax} || $cgi->param('ajax') || '';

if ($ajax eq 'pin') {
    my $antwort = { ok => 0 };
    my $fehler  = LoxBerry::System::check_securepin($cgi->param('secpin'));
    if (!defined $fehler) {
        my $schein = eval { FM::Pin::ausstellen($rt) };
        $antwort = defined $schein ? { ok => 1, schein => $schein } : { ok => 0 };
    }
    elsif (int($fehler) == 3) {
        # Gesperrt ist etwas anderes als falsch: Wer hier "PIN falsch" liest,
        # tippt weiter und versteht nicht, warum nichts mehr geht.
        $antwort = { ok => 0, gesperrt => 1 };
    }
    print "Content-Type: application/json; charset=utf-8\n";
    print "Cache-Control: no-store\n\n";
    print JSON::PP->new->encode($antwort);
    exit 0;
}

# Liegt eine Freigabe vor? Der Schein kommt aus dem Formular oder aus der
# Adresse - beides schickt das Skript mit.
my $freigegeben = FM::Pin::gueltig($rt,
                      ($POST->{schein} || $cgi->param('schein') || ''));

# ---------------------------------------------------------------------------
# Verbindungstest als Datenstrom (?ajax=pruefen)
#
# Das Popup soll MITLESEN, waehrend der Test laeuft, nicht am Ende einen Block
# Text bekommen: Ein Poll dauert je nach Netz ein paar Sekunden, und in dieser
# Zeit soll sichtbar sein, dass etwas geschieht - und woran es haengt, wenn es
# haengt.
#
# Deshalb Klartext statt HTML und $| = 1: Ohne das sammelt Perl die Ausgabe im
# Puffer und schickt alles auf einmal, und "live" waere eine Behauptung.
#
# Der Aufruf endet VOR der ueblichen Seitenausgabe - diese Antwort ist kein
# HTML-Dokument, und ein lbheader() davor wuerde den Datenstrom mit
# Seitenrahmen vermischen.
if ($ajax eq 'pruefen') {
    print "Content-Type: text/plain; charset=utf-8\n";
    print "Cache-Control: no-store\n\n";
    $| = 1;

    if (!$freigegeben) {
        # Auch der Test: Er zeigt Serveradresse und Zertifikatsdaten in seiner
        # Ausgabe - das ist nichts fuer jemanden, der die PIN nicht kennt.
        print $L{'FM.PIN_FEHLT'}, "\n";
        exit 0;
    }
    if (!$angemeldet) {
        print $L{'FM.MELDUNG_ERST_ANMELDEN'}, "\n";
        exit 0;
    }

    my $collect_pl = File::Spec->catfile($lbpbindir, 'fm_collect.pl');
    my $sync_pl    = File::Spec->catfile($lbpbindir, 'fm_sync.pl');

    # STDERR mit einfangen: Wenn ein Lauf scheitert, steht das WARUM in einem
    # die-Aufruf, und der geht dorthin. Ein fork von Hand statt "2>&1" ueber
    # eine Shell - hier kommt zwar nichts aus einem Formularfeld, aber die
    # Regel gilt fuer jeden Unterprozess dieser Datei.
    #
    # Ausgefuehrt wird zuerst der volle Sammellauf fuer den/die Miniserver
    # (fm_collect.pl --dry-run), DANACH erst der Poll (fm_sync.pl) - Nutzer-
    # wunsch 2026-09-07: "ein Verbindungstest soll auch alle Werte beim
    # Miniserver abrufen, genau die gleiche Prozedur, die alle 300s
    # durchgefuehrt wird". --dry-run staendig loest die Faelligkeitspruefung,
    # legt aber NICHTS im Spool/Zustand ab (siehe dortiger Kommentar) - der
    # Test veraendert am Sammelltakt nichts, "KEINE LOKALE UEBERSTEUERUNG"
    # bleibt gewahrt. Sequenziell statt parallel: einfacher zu lesen, und ein
    # Poll dauert ohnehin nur Sekunden.
    my $auffaellig = 0;
    my $rc_gesamt  = 0;
    for my $lauf (
        [$collect_pl, ['--dir', $configdir, '--verbose', '--dry-run']],
        [$sync_pl,    ['--dir', $configdir, '--verbose', '--log']],
    ) {
        my ($prog, $arg) = @$lauf;
        my $pid = open(my $ph, '-|');
        if (defined $pid && $pid == 0) {
            open(STDERR, '>&', \*STDOUT);
            exec($^X, $prog, @$arg);
            exit 127;
        }
        if (!$pid) {
            print $L{'FM.PRUEFUNG_NICHT_STARTBAR'}, "\n";
            next;
        }
        while (my $z = <$ph>) {
            print $z;
            $auffaellig = 1 if $z =~ /HTTP [45][0-9][0-9]|fehlgeschlagen|nicht erreichbar|abgelehnt/i;
        }
        close $ph;
        $rc_gesamt = $? >> 8 if ($? >> 8) != 0;
    }
    print "
";
    # Der Exitcode allein taugt nicht als Urteil: fm_sync.pl endet auch bei
    # einem 401 mit 0 - absichtlich, denn der naechste Poll versucht es
    # erneut, und ein Fehlercode waere im Minutentakt ein Dauerfehler. Fuer
    # die Anzeige hiess das aber: "Alles in Ordnung" stand da, waehrend die
    # Zeile darueber einen 401 meldete. Wer das sieht, glaubt der Anzeige
    # nicht mehr.
    if ($rc_gesamt != 0) {
        print sprintf($L{'FM.PRUEFUNG_EXITCODE'}, $rc_gesamt), "
";
    }
    elsif ($auffaellig) {
        print $L{'FM.PRUEFUNG_NICHT_OK'}, "
";
    }
    else {
        print $L{'FM.PRUEFUNG_OK'}, "
";
    }
    exit 0;
}

# WO eine Meldung erscheint, entscheidet die Aktion - nicht die Variable, in
# der sie zufaellig landet.
#
# Vorher gab es drei Meldungsvariablen fuer sieben Abschnitte, und die
# Vorpruefung schrieb immer in dieselbe. Wer ein zu schwaches Passwort
# eintrug, fand die Erklaerung zwei Abschnitte weiter unten bei den
# Sicherungen - und suchte sie beim Passwortfeld vergeblich.
#
# Jetzt bestimmt der Katalog den Ort. Eine Aktion, die hier fehlt, meldet im
# Verbindungsabschnitt ganz oben: sichtbar, wenn auch nicht ideal - besser als
# eine Meldung, die gar nicht erscheint.
my %MELDUNG_ORT = (
    enroll             => 'verbindung',
    abmelden           => 'trennen',
    tunnel_erlaubt_ein => 'fernwartung',
    tunnel_erlaubt_aus => 'fernwartung',
    vault_optin        => 'tresor',
    vault_widerruf     => 'tresor',
    vault_pin_zuruecksetzen => 'tresor',
    vorschlag          => 'passwort',
    setzen             => 'passwort',
    wiederherstellung  => 'wiederherstellung',
    messwerte          => 'messwerte',
    miniserver_auswahl => 'miniserver',
    pruefen            => 'testen',
);

# Die eine Meldung dieses Aufrufs: Text, Erfolg, und wo sie hingehoert.
my $meldung;
sub melde {
    my ($ok, $text, $wo) = @_;
    $meldung = { ok => $ok, text => $text, wo => ($wo || 'verbindung') };
    return;
}

# Der Ort der GERADE ausgefuehrten Aktion - vor der Vorpruefung ermittelt,
# denn die setzt $aktion gleich zurueck.
my $ort = $MELDUNG_ORT{$aktion} || 'verbindung';
my $aktion_kam = ($aktion ne '') ? 1 : 0;
my $aktion_gemerkt = $aktion;   # $aktion wird von der Vorpruefung geleert

# OHNE FREIGABE GAR NICHTS. Diese Pruefung steht vor allen anderen: Sie gilt
# fuer jede Aktion, auch fuer solche, die spaeter dazukommen - wer eine neue
# ergaenzt, muss nicht daran denken.
if ($aktion ne '' && !$freigegeben) {
    melde(0, $L{'FM.PIN_FEHLT'}, $ort);
    $aktion = '';
}

if ($aktion ne '' && $BRAUCHT_ANMELDUNG{$aktion} && !$angemeldet) {
    melde(0, $L{'FM.MELDUNG_ERST_ANMELDEN'}, $ort);
    $aktion = '';   # keiner der Bloecke unten greift mehr
}

# ---------------------------------------------------------------------------
# Anmelden mit dem Bereitstellungscode
#
# Die eigentliche Arbeit macht fm_enroll.pl - als Unterprozess, nicht als
# Modulaufruf. Zwei Gruende: Das Skript ist der dokumentierte Weg und wird
# ohnehin gepflegt, und ein Fehlschlag reisst so diese Seite nicht mit
# (Schluesselerzeugung und Netzzugriff koennen beide sterben). Die Ausgabe des
# Skripts wird dem Nutzer gezeigt - sie nennt den Grund praeziser, als eine
# uebersetzte Sammelmeldung es koennte.
#
# Der Code selbst wird hier NICHT geprueft: FM::Config::parse_code() tut das,
# und zwar gruendlicher (Praefix, base64url, JSON, Pflichtfelder, https). Eine
# zweite Pruefung hier waere eine zweite Fassung derselben Regel.
if ($aktion eq 'enroll' && !$angemeldet) {
    my $code = defined $POST->{code} ? $POST->{code} : '';
    $code =~ s/\A\s+|\s+\z//g;

    if ($code eq '') {
        melde(0, $L{'FM.MELDUNG_CODE_LEER'}, $ort);
    }
    else {
        my $enroll_pl = File::Spec->catfile($lbpbindir, 'fm_enroll.pl');
        my @ausgabe;
        # Listenform ohne Shell: Der Code kommt aus einem Formularfeld, und
        # eine Zeichenkette an eine Shell zu uebergeben waere genau die
        # Stelle, an der ein Semikolon zum Kommando wird.
        # STDERR MUSS MIT: fm_enroll.pl meldet Fehler ueber die-Aufrufe, und
        # die gehen nach STDERR. Ein "open '-|', LISTE" faengt nur STDOUT -
        # damit kam hier ausnahmslos ein leerer Text an, und jeder Fehler
        # landete in der Sammelmeldung "unbekannt", auch die, fuer die es
        # einen verstaendlichen Satz gibt. Gemessen, nicht vermutet.
        #
        # Deshalb der fork von Hand: Im Kind wird STDERR auf STDOUT gelegt,
        # dann exec. Kein "2>&1" ueber eine Shell - der Code kommt aus einem
        # Formularfeld, und eine Shell dazwischen waere genau die Stelle, an
        # der ein Semikolon zum Kommando wird.
        my $pid = open(my $eh, '-|');
        if (defined $pid && $pid == 0) {
            open(STDERR, '>&', \*STDOUT);
            # KEIN --verbose: fm_enroll.pl kennt nur --dir, --code und --force.
            # Ein unbekannter Schalter laesst GetOptions abbrechen, und das
            # Verbinden scheiterte dadurch IMMER - unabhaengig vom Code. Der
            # Fehler blieb verborgen, solange STDERR nicht mitgelesen wurde.
            exec($^X, $enroll_pl, '--dir', $configdir, '--code', $code);
            exit 127;   # exec ist gescheitert
        }
        if ($pid) {
            while (my $z = <$eh>) { chomp $z; push @ausgabe, $z; }
            close $eh;
        }
        my $rc = $? >> 8;

        # Erfolg wird an der Konfiguration abgelesen, nicht am Exitcode
        # allein: Was zaehlt, ist, ob danach wirklich ein Standort eingetragen
        # ist. Ein Skript, das 0 liefert und nichts geschrieben hat, waere
        # sonst ein stiller Fehlschlag.
        $cfg        = FM::Config::load($configdir);
        $angemeldet = ($cfg->{site} && $cfg->{server}) ? 1 : 0;

        if ($angemeldet) {
            melde(1, $L{'FM.MELDUNG_ENROLL_OK'}, $ort);
        }
        else {
            my $roh = @ausgabe ? join(' ', @ausgabe) : '';
            melde(0, enroll_fehlertext($roh), $ort);
        }
    }
}

# ---------------------------------------------------------------------------
# Abmelden
#
# Loescht die Anmeldung LOKAL. Auf dem Server bleibt der Standort bestehen -
# der Client hat keine Moeglichkeit, ihn dort zu entfernen, und soll sie auch
# nicht haben: Wer Zugriff auf diesen LoxBerry hat, koennte sonst Standorte
# aus der Flotte des Partners loeschen.
#
# site.key wird mit geloescht. Ohne diesen Schritt bliebe ein privater
# Schluessel liegen, der zu einem Standort gehoert, den es hier nicht mehr
# gibt - und eine erneute Anmeldung erzeugt ohnehin ein neues Schluesselpaar.
if ($aktion eq 'abmelden') {
    my $ok = eval {
        unlink(FM::Config::keyfile($configdir));
        FM::Config::save($configdir, {});
        1;
    };
    $cfg        = FM::Config::load($configdir);
    $angemeldet = ($cfg->{site} && $cfg->{server}) ? 1 : 0;
    ($ok && !$angemeldet) ? melde(1, $L{'FM.MELDUNG_ABGEMELDET'}, $ort)
                          : melde(0, $L{'FM.MELDUNG_ABMELDEN_FEHLER'}, $ort);
}

# ---------------------------------------------------------------------------
# Messwerte
#
# Der Sicherungsordner, der hier frueher mitgespeichert wurde, ist mit dem
# Backup im Datenstrom entfallen (Spec 2026-10-08-plugin-backup-datenstrom):
# Backups gehen direkt zum Server, auf dem LoxBerry wird nichts abgelegt.
# ---------------------------------------------------------------------------
if ($aktion eq 'messwerte') {
    {
        # DAS SAMMELINTERVALL WIRD HIER NICHT MEHR ENTGEGENGENOMMEN.
        #
        # Es war eine lokale Uebersteuerung des Sollwerts vom Server. Wer sie
        # setzt, aendert die Last, die beim Partner ankommt - und der sieht in
        # seiner Oberflaeche weiterhin seinen eigenen Wert. Ein Standort, der
        # jede Minute statt alle fuenf sammelt, schickt die fuenffache Menge an
        # einen Server, der fuer zwanzig Standorte ausgelegt ist.
        #
        # Ein etwaiger Altbestand in plugin.json wird beim naechsten Speichern
        # stillschweigend fallengelassen: FM::Settings::save schreibt nur
        # Felder aus @FELDER, und dort steht collect_interval nicht mehr.

        if (!$meldung) {
            eval { FM::Settings::save($configdir, $stg); 1 }
                ? melde(1, $L{'FM.MELDUNG_EINSTELLUNGEN_OK'}, $ort)
                : melde(0, $L{'FM.MELDUNG_SPEICHERN_FEHLER'}, $ort);
        }
    }
}

# ---------------------------------------------------------------------------
# Miniserver-Auswahl (Spec 2026-10-06-mehrere-geraete, 7.1)
#
# Gespeichert wird, was WEGGELASSEN wird: alle Miniserver aus general.json,
# deren Schalter aus ist. Ein spaeter neu angelegter Miniserver ist damit
# automatisch dabei. Ueber Cloud DNS angebundene zaehlen nicht - sie werden
# ohnehin nie uebertragen (FM::Miniserver::ist_lokal()).
# ---------------------------------------------------------------------------
if ($aktion eq 'miniserver_auswahl') {
    my %alle = LoxBerry::System::get_miniservers();
    # Mehrere gleichnamige Felder liefert CGI->Vars mit \0 verbunden.
    my %an = map { ($_ => 1) } grep { $_ ne '' } split(/\0/, defined $POST->{ms_an} ? $POST->{ms_an} : '');
    my @lokal = grep { FM::Miniserver::ist_lokal($alle{$_}) } sort { $a <=> $b } keys %alle;
    my @weg = grep { !$an{$_} } @lokal;
    $stg->{ms_weglassen} = [ map { $_ + 0 } @weg ];
    eval { FM::Settings::save($configdir, $stg); 1 }
        ? melde(1, sprintf($L{'FM.MELDUNG_MS_AUSWAHL_OK'}, scalar(@lokal) - scalar(@weg), scalar(@lokal)), $ort)
        : melde(0, $L{'FM.MELDUNG_SPEICHERN_FEHLER'}, $ort);
}

# ---------------------------------------------------------------------------
# Wiederherstellung: ein zuvor erstelltes LoxBerry-Eigenbackup einspielen
#
# Rein lokal, unabhaengig von der Anmeldung - genau wie der Sicherungsordner
# selbst. Die eigentliche Pruefung (Manifest-Typ) und das Ersetzen des
# Konfigurationsverzeichnisses uebernimmt FM::Restore; hier wird nur die
# hochgeladene Datei entgegengenommen und das Ergebnis in Text uebersetzt.
if ($aktion eq 'wiederherstellung') {
    # ZUERST der Riegel von $CGI::POST_MAX (ganz oben gesetzt). Bei
    # Ueberschreitung hat CGI.pm den Rumpf verworfen: upload() liefert
    # nichts, und ohne diese Abfrage bekaeme der Betreiber "Bitte eine Datei
    # auswaehlen" zu sehen, obwohl er eine ausgewaehlt hat - sie war nur zu
    # gross. cgi_error() traegt den HTTP-Status als Text ("413 ...").
    my $cgi_fehler = $cgi->cgi_error();
    my $upload_fh = $cgi_fehler ? undef : $cgi->upload('wiederherstellung_datei');
    if ($cgi_fehler) {
        melde(0, $L{'FM.MELDUNG_WIEDERHERSTELLUNG_ZU_GROSS'}, $ort);
    }
    elsif (!$upload_fh) {
        melde(0, $L{'FM.MELDUNG_WIEDERHERSTELLUNG_KEINE_DATEI'}, $ort);
    }
    else {
        my $tmp_verzeichnis = eval { File::Temp::tempdir(CLEANUP => 1) };
        my $tmp_archiv = $tmp_verzeichnis
            ? File::Spec->catfile($tmp_verzeichnis, 'hochgeladen.7z') : undef;
        my $kopiert = $tmp_archiv && eval {
            open my $ausgabe, '>:raw', $tmp_archiv or die;
            binmode $upload_fh;
            my $puffer;
            while (read($upload_fh, $puffer, 65536)) { print {$ausgabe} $puffer; }
            close $ausgabe;
            1;
        };
        if (!$kopiert) {
            melde(0, $L{'FM.MELDUNG_WIEDERHERSTELLUNG_UPLOAD_FEHLER'}, $ort);
        }
        else {
            # Das Passwort kommt aus dem Formular und wird NICHT vorbelegt
            # (siehe FM::Restore::einspielen). Es geht so durch, wie es
            # getippt wurde - kein trim: Ein Leerzeichen am Rand kann Teil
            # des Miniserver-Passworts sein, und ein stillschweigend
            # abgeschnittenes ergaebe ein anderes Passwort als das echte.
            my $wh_pw = defined $POST->{wiederherstellung_passwort}
                ? $POST->{wiederherstellung_passwort} : '';
            my $ergebnis = eval { FM::Restore::einspielen($configdir, $rt, $tmp_archiv, $wh_pw) };
            if ($ergebnis && $ergebnis->{ok}) {
                melde(1, $L{'FM.MELDUNG_WIEDERHERSTELLUNG_OK'}, $ort);
            }
            else {
                my $grund = $ergebnis ? $ergebnis->{grund} : '';
                my %TEXT_JE_GRUND = (
                    kein_7z                  => $L{'FM.MELDUNG_WIEDERHERSTELLUNG_KEIN_7Z'},
                    entpacken_fehlgeschlagen => $L{'FM.MELDUNG_WIEDERHERSTELLUNG_KAPUTT'},
                    kein_manifest            => $L{'FM.MELDUNG_WIEDERHERSTELLUNG_KEIN_MANIFEST'},
                    falscher_typ             => $L{'FM.MELDUNG_WIEDERHERSTELLUNG_KEIN_MANIFEST'},
                    # Eigener Text, ausdruecklich KEIN "nochmal versuchen":
                    # Dieser Grund kommt erst nach dem Punkt ohne Umkehr,
                    # das Konfigurationsverzeichnis ist dann teilweise
                    # ersetzt (siehe FM::Restore).
                    kopieren_fehlgeschlagen  => $L{'FM.MELDUNG_WIEDERHERSTELLUNG_KOPIEREN_FEHLGESCHLAGEN'},
                );
                melde(0, $TEXT_JE_GRUND{$grund} || $L{'FM.MELDUNG_WIEDERHERSTELLUNG_FEHLER'}, $ort);
            }
        }
    }
}

# --- Tunnel-Passwort: Vorschlag oder Vergabe ---
#
# Nur sinnvoll, wenn der Standort angemeldet ist - erst dann gibt es eine
# SiteId, die als Salt in ableiten() eingeht (Spec 4.3: "Der Salt ist die
# SiteId"). Gespeichert wird ausschliesslich K, nie das Passwort selbst.
my $tunnel_vorschlag;
if ($aktion eq 'vorschlag') {
    $tunnel_vorschlag = eval { FM::TunnelPw::erzeugen() };
    if (!defined $tunnel_vorschlag) {
        melde(0, $L{'FM.MELDUNG_VORSCHLAG_FEHLER'}, $ort);
    }
}
elsif ($aktion eq 'setzen') {
    my $pw = defined $POST->{pw} ? $POST->{pw} : '';
    # Die Sternchen sind eine Anzeige, kein Passwort: Wer das Feld unberuehrt
    # laesst und auf Speichern klickt, soll keine Reihe Sterne als neues
    # Passwort setzen.
    $pw = '' if $pw =~ /\A\*+\z/;
    my $pruefung = eval { FM::TunnelPw::pruefen($pw) };
    if (!$pruefung) {
        melde(0, $L{'FM.MELDUNG_PRUEFUNG_FEHLER'}, $ort);
    }
    elsif (!$pruefung->{ok}) {
        # Die Meldung von FM::TunnelPw nennt Bits und Bibliotheksnamen - fuer
        # die Fehlersuche richtig, fuer den Betreiber unbrauchbar. Er sieht
        # den Satz aus der Sprachdatei; was genau zu schwach war, steht
        # ohnehin im Passwort, das noch im Feld steht.
        melde(0, $L{'FM.MELDUNG_ZU_SCHWACH'}, $ort);
        $tunnel_vorschlag = $pw;   # Eingabe nicht verwerfen, Partner darf nachbessern
    }
    else {
        my $abgelegt = eval {
            my $K = FM::TunnelPw::ableiten($pw, $cfg->{site});
            FM::TunnelPw::speichern($configdir, $K);
            1;
        };
        if ($abgelegt) {
            # Das Passwort wird auf dem LoxBerry abgelegt (0600) und in den Tresor-Korb
            # gereiht, damit es sich jederzeit erneut uebertragen laesst.
            # FM::Vault::tunnel_einreihen wirft nie und gibt nur einen Statuscode
            # zurueck - der Klartext landet in keiner Meldung und in keinem Zustand.
            my $tresor = FM::Vault::tunnel_einreihen($configdir, $pw);
            my $text = $L{'FM.MELDUNG_GESETZT'};
            $text .= ' ' . $L{'FM.NICHT_UEBERTRAGEN'} if $tresor eq 'nicht_uebertragen';
            $text .= ' ' . $L{'FM.TRESOR_WARTET'} if $tresor eq 'wartet';
            melde(1, $text, $ort);
            # Das Passwort BLEIBT IM FELD stehen - genau jetzt soll der
            # Betreiber es abschreiben. Es durch Sternchen zu ersetzen waere
            # in dem Moment, in dem die Meldung "schreiben Sie es auf" sagt,
            # das Gegenteil dessen, was sie verlangt.
            #
            # Beim naechsten Seitenaufbau (Reiter wechseln, neu laden) kommen
            # die Sternchen: Dann ist der Vorgang vorbei, und das Passwort hat
            # auf dem Bildschirm nichts mehr zu suchen.
            $tunnel_vorschlag = $pw;
        }
        else {
            melde(0, $L{'FM.MELDUNG_ABLEGEN_FEHLER'}, $ort);
        }
    }
}
# Ohne "$angemeldet ? ... : 0": Ob ein Tunnel-Passwort abgelegt ist, haengt an
# der Datei, nicht an der Anmeldung. Die alte Fassung meldete nach einem
# Abmelden faelschlich "kein Passwort gesetzt", obwohl tunnel.key noch dalag.
my $tunnel_gesetzt = (eval { defined FM::TunnelPw::laden($configdir) } ? 1 : 0);

# --- Support-Tunnel: der lokale Riegel (Spec 4.3, Stufe 1) -----------------
#
# tunnel_erlaubt fehlt in agent.json, bis der Kunde hier zum ersten Mal
# etwas anklickt - FM::Tunnel::riegel_offen() behandelt ein fehlendes Feld
# als GESCHLOSSEN (Task 5), hier kommt nur die Bedienoberflaeche dazu. Ohne
# diesen Riegel oeffnet selbst eine korrekte Passwort-Antwort keinen Tunnel.
if ($aktion eq 'tunnel_erlaubt_ein') {
    $stg->{tunnel_erlaubt} = 1;
    eval { FM::Settings::save($configdir, $stg); 1 }
        or melde(0, $L{'FM.MELDUNG_SPEICHERN_FEHLER'}, $ort);
}
elsif ($aktion eq 'tunnel_erlaubt_aus') {
    $stg->{tunnel_erlaubt} = 0;
    eval { FM::Settings::save($configdir, $stg); 1 }
        or melde(0, $L{'FM.MELDUNG_SPEICHERN_FEHLER'}, $ort);
}
# --- Passwort-Tresor: Zustimmung, Widerruf, Schluessel zuruecksetzen -------
#
# Lokale Entscheidungen dieses Geraets, wie der Riegel: nicht von der
# Anmeldung abhaengig, aber (wie jede Aktion) hinter der Freigabe. Haken und
# Textversion prueft FM::Vault::optin_aktion serverseitig - ein deaktivierter
# Knopf im Browser ist keine Sperre. Die Werte kommen aus param(), nicht aus
# $POST: Vars verbindet mehrfach gesendete Felder mit einem NUL-Byte.
if ($aktion =~ /\Avault_(?:optin|widerruf|pin_zuruecksetzen)\z/) {
    my $erg = FM::Vault::optin_aktion($configdir, $aktion,
                  scalar $cgi->param('vault_haken'),
                  scalar $cgi->param('vault_textversion'));
    my %TEXT = (
        vault_optin             => 'FM.VAULT_MELDUNG_OPTIN',
        vault_widerruf          => 'FM.VAULT_MELDUNG_WIDERRUF',
        vault_pin_zuruecksetzen => 'FM.VAULT_MELDUNG_PIN',
    );
    if ($erg eq 'ok') {
        my $text = $L{$TEXT{$aktion}};
        $text .= ' ' . $L{'FM.VAULT_MELDUNG_OPTIN_HINWEIS'} if $aktion eq 'vault_optin';
        melde(1, $text, $ort);
    }
    elsif ($erg eq 'haken_fehlt') { melde(0, $L{'FM.VAULT_MELDUNG_HAKEN'}, $ort); }
    else                          { melde(0, $L{'FM.VAULT_MELDUNG_FEHLER'}, $ort); }
}
# Ebenfalls unabhaengig von der Anmeldung: Der Riegel ist eine LOKALE
# Entscheidung des Betreibers und laesst sich schon vor der Anmeldung setzen -
# eine spaetere Anmeldung ruehrt ihn nicht an. Die alte Fassung zeigte den
# gesetzten Riegel vorher als "gesperrt" an, egal was in agent.json stand.
my $tunnel_erlaubt = $stg->{tunnel_erlaubt} ? 1 : 0;

# --- Support-Tunnel: Sichtbarkeit vor Ort (Spec 5.8) -----------------------
#
# Der Status kommt per Unterprozess von fm_tunnel.pl --status, nicht per
# direktem FM::Tunnel-Aufruf hier - dieselbe Aufgabenteilung wie beim
# Start/Stopp-Auftrag im Sync-Handler: fm_tunnel.pl bleibt die einzige
# Stelle, die den Pfad der PID-Datei kennt. Die URL selbst wird hier NICHT
# angezeigt - sie ist fuer den Partner bestimmt, nicht fuer die Person vor
# Ort. Die braucht nur die Tatsache, dass jemand drin ist, mit Zeitstempel
# und verbleibender Zeit.
my ($tunnel_offen, $tunnel_ablauf, $tunnel_seit);
if ($angemeldet) {
    my $tunnel_pl = File::Spec->catfile($lbpbindir, 'fm_tunnel.pl');
    if (open(my $sfh, '-|', $^X, $tunnel_pl, '--dir', $configdir, '--status')) {
        while (my $zeile = <$sfh>) {
            chomp $zeile;
            $tunnel_offen  = 1  if $zeile =~ /^url=/;
            $tunnel_ablauf = $1 if $zeile =~ /^ablauf=([0-9]+)\z/;
            $tunnel_seit   = $1 if $zeile =~ /^seit=([0-9]+)\z/;
        }
        close $sfh;
    }
}

# "Letzter Poll": state.json wird von fm_sync.pl bei JEDEM Lauf geschrieben -
# bei Erfolg UND bei jedem Fehlschlag (siehe dortige Kommentare zu
# FM::State::save). Die Aenderungszeit der Datei ist damit der Zeitpunkt des
# letzten VERSUCHS, nicht nur des letzten Erfolgs - die ehrlichere Angabe:
# ein Standort, der seit Stunden nur noch Fehlschlaege meldet, soll hier
# nicht als "gerade eben" erscheinen.
# Der vom Server geschickte Sollwert fuer das Sammelintervall - dieselbe
# Regel wie in fm_collect.pl, damit die Anzeige nicht etwas anderes behauptet
# als der Sammler tut.
my $server_interval = 300;
{
    my $state = FM::State::load($rt);
    my $d = ref($state->{desired}) eq 'HASH' ? $state->{desired} : {};
    my $t = ref($d->{telemetry}) eq 'HASH' ? $d->{telemetry} : {};
    $server_interval = $t->{interval} if $t->{interval} && $t->{interval} >= 60;
}

# WANN KAM ZULETZT EINER DURCH - nicht: wann lief zuletzt einer.
#
# Hier stand das Aenderungsdatum von state.json. Das ist kein Kontakt, sondern
# ein Versuch: Der Agent schreibt die Datei auch, wenn der Server mit 401
# antwortet. Die Seite zeigte dann "vor 43 Sekunden" und ein gruenes
# "Verbunden", waehrend seit Stunden nichts durchging.
#
# fm_sync.pl setzt sync_ok_at erst, wenn HTTP 200, Antwortsignatur und JSON
# stimmen. Aeltere Installationen haben das Feld noch nicht; dort bleibt die
# Anzeige leer statt falsch.
my $poll_alter;
my $sync_fehler;
{
    my $st = eval { FM::State::load($rt) } || {};
    $poll_alter  = $st->{sync_ok_at} ? ($now - $st->{sync_ok_at}) : undef;
    $sync_fehler = $st->{sync_fehler};
}

# Verbunden ist, wer eingerichtet ist UND zuletzt durchgekommen ist. Zehn
# Minuten Spielraum: Der Poll laeuft im Minutentakt, ein einzelner Ausfall
# soll das Schild nicht umwerfen.
my $verbunden = ($angemeldet && defined $poll_alter && $poll_alter <= 600) ? 1 : 0;

# "Letzte Sicherung": der Zeitpunkt, den fm_backup.pl nach einem Lauf mit
# Erfolg im Zustand ablegt (backup_ok). Seit dem Backup im Datenstrom gibt es
# auf dem LoxBerry keine Generationen mehr, aus denen er sich lesen liesse.
# Der Zustand liegt im RAM (FM::Paths) - nach einem Neustart ist der Wert
# leer, bis der naechste Lauf ihn setzt; die Seite sagt das ausdruecklich,
# statt "nie" zu behaupten.
my $backup_alter;
{
    my $st = eval { FM::State::load($rt) } || {};
    $backup_alter = $st->{backup_ok} ? ($now - $st->{backup_ok}) : undef;
}

# --- Ausgabe ---
#

# Die Reiter. Die Zahlen bestimmen die Reihenfolge, nicht die Reihenfolge im
# Quelltext - deshalb 10/20/30 statt 1/2/3: So laesst sich spaeter einer
# dazwischenschieben, ohne die anderen umzunummerieren.
# ---------------------------------------------------------------------------
# Post/Redirect/Get: ein echtes Browser-POST endet mit einer Umleitung
#
# Sonst steht ein POST in der Chronik, und ein Neuladen fragt "Formular
# erneut senden?" - im besten Fall laestig, im schlechteren fuehrt ein
# unbedachtes Ja dieselbe Aktion ein zweites Mal aus.
#
# Der Weg ueber fetch (das Ueblliche, solange JavaScript laeuft) braucht das
# nicht: Er aendert die Chronik gar nicht, und die Antwort wird direkt in die
# Seite eingesetzt. Er meldet sich mit einem eigenen Kopfzeilenfeld.
#
# Ohne JavaScript - oder wenn jemand klickt, bevor das Skript geladen ist -
# greift diese Umleitung. Die Meldung reist dabei als KURZER SCHLUESSEL in
# der Adresse mit, nicht als Text: Ein Text in der URL waere lang, muesste
# maskiert werden und liesse sich von aussen faelschen.
if (($ENV{REQUEST_METHOD} || '') eq 'POST'
    && !($ENV{HTTP_X_FM_FETCH} || '')
    && $aktion_kam
    # 'setzen' ausgenommen: Die Umleitung wuerde das gerade vergebene Passwort
    # verwerfen, und es in die Adresse zu schreiben kommt nicht in Frage - es
    # stuende in der Chronik des Browsers und im Zugriffsprotokoll des
    # Webservers. Der Preis ist, dass ein Neuladen NACH dieser einen Aktion
    # nachfragt; wer gerade sein Passwort abschreibt, laedt nicht neu.
    && $aktion_gemerkt ne 'setzen') {

    my $ziel = 'index.cgi?form=' . $form;
    if ($meldung) {
        $ziel .= '&mo=' . $meldung->{wo}
              .  '&mk=' . ($meldung->{ok} ? 1 : 0)
              .  '&ms=' . FM::B64::b64u_encode($meldung->{text});
    }
    print "Status: 303 See Other
";
    print "Location: $ziel

";
    exit 0;
}

# Derselbe Fall wie eben, aber ueber fetch (JavaScript laeuft) UND fuer eine
# Aktion, die settings.html per location.replace() ohnehin komplett neu laedt
# (enroll, abmelden - siehe dortiger Kommentar "AENDERN DIE GANZE SEITE").
#
# OHNE DIESEN ZWEIG GING DIE MELDUNG VERLOREN: Das Skript baute die Zieladresse
# bisher selbst, kannte aber $meldung nicht - es sitzt nur hier im Perl-
# Prozess. Weder ein Fehlschlag noch ein Erfolg der Kopplung kam beim Betreiber
# an, obwohl der Server ihn korrekt ermittelt hatte (Partner-Meldung: "es
# passiert nichts, keine Fehlermeldung" - der Fund war NICHT das leere Log,
# sondern dieser hier).
#
# Eine kurze JSON-Antwort statt der vollen Seite: Der Client wirft die Seite
# ohnehin weg und laedt per location.replace() neu - sie mitzuschicken waere
# verschwendet gewesen, und genau das tat der Code vorher (mit dem Ergebnis,
# dass die Meldung darin ungenutzt blieb).
if (($ENV{HTTP_X_FM_FETCH} || '') && $aktion_kam
    && ($aktion_gemerkt eq 'enroll' || $aktion_gemerkt eq 'abmelden')) {
    print "Content-Type: application/json; charset=utf-8\n";
    print "Cache-Control: no-store\n\n";
    print JSON::PP->new->encode({
        mo => ($meldung ? $meldung->{wo}                       : ''),
        mk => ($meldung ? ($meldung->{ok} ? 1 : 0)              : 0),
        ms => ($meldung ? FM::B64::b64u_encode($meldung->{text}) : ''),
    });
    exit 0;
}

our %navbar;
$navbar{10}{Name}   = $L{'FM.NAV_STATUS'};
$navbar{10}{URL}    = 'index.cgi';
$navbar{10}{active} = 1 if $form eq 'status';

$navbar{20}{Name}   = $L{'FM.NAV_SETTINGS'};
$navbar{20}{URL}    = 'index.cgi?form=settings';
$navbar{20}{active} = 1 if $form eq 'settings';

$navbar{30}{Name}   = $L{'FM.NAV_LOGS'};
$navbar{30}{URL}    = 'index.cgi?form=logs';
$navbar{30}{active} = 1 if $form eq 'logs';

$out->param(FORM => $form);

# Die Logliste holt LoxBerry::Web ueber den Log-Manager - nur auf der
# Logseite, denn dafuer geht ein HTTP-Aufruf an den eigenen Webserver raus.
# Scheitert er (kein Webserver, kein LWP), bleibt die Seite trotzdem stehen
# und sagt es: eine leere Seite waere ein Fehler ohne Meldung.
if ($form eq 'logs') {
    # KEIN EIGENER LOGLEVEL-WAEHLER MEHR. Hier stand einer, gebaut mit
    # loglevel_select_html() - zu einer Zeit, als das Log-Widget des Cores
    # keinen mitbrachte. Seit plugin.cfg CUSTOM_LOGLEVELS=true traegt, zeigt
    # loglist_html() unten selbst einen an, und die Seite hatte zwei
    # Waehler fuer dieselbe Einstellung untereinander.
    my $liste = eval { LoxBerry::Web::loglist_html(PACKAGE => $lbpplugindir) };
    $out->param(
        LOGLIST    => (defined $liste ? $liste : ''),
        LOGLIST_DA => ((defined $liste && $liste ne '') ? 1 : 0),
    );
}

$out->param(
    ANGEMELDET  => $angemeldet,
    # Das Template zeigt den PIN-Dialog statt der Einstellungen, solange dies
    # 0 ist - und bekommt die Werte gar nicht erst.
    FREIGEGEBEN => ($freigegeben ? 1 : 0),
    # Der Freigabeschein reist in jedem Formular mit - sonst verfiele die
    # Freigabe beim ersten Speichern, und der Betreiber muesste die PIN nach
    # jeder Aenderung erneut eingeben.
    SCHEIN      => ($freigegeben ? ($POST->{schein} || $cgi->param('schein') || '') : ''),
);

# Der Verbindungszustand als kleines Schild oben rechts. Er entscheidet ueber
# fast alles auf dieser Seite - wer sie oeffnet, soll ihn sehen, ohne zu
# suchen oder erst zu lesen.
$out->param(
    ZUSTAND_TEXT   => (!$angemeldet ? $L{'FM.TAG_GETRENNT'}
                     : $verbunden   ? $L{'FM.TAG_VERBUNDEN'}
                     :                $L{'FM.TAG_KEIN_KONTAKT'}),
    ZUSTAND_KLASSE => ($verbunden ? 'fm-tag-ok' : 'fm-tag-weg'),
    # Der Grund gehoert dazu: "Kein Kontakt" allein laesst den Betreiber
    # raten, ob es an seinem Netz liegt oder am Server.
    SYNC_FEHLER    => (defined $sync_fehler ? $sync_fehler : ''),
    SYNC_FEHLER_DA => (($angemeldet && !$verbunden && defined $sync_fehler) ? 1 : 0),
);

# Was ohne Verbindung nicht geht, wird ausgegraut statt abgewiesen. Ein Feld,
# das man ausfuellen kann und das beim Absenden "geht nicht" sagt, ist eine
# vermeidbare Enttaeuschung - ein sichtbar deaktiviertes sagt es vorher.
#
# Der Wert ist der fertige HTML-Schnipsel, nicht ein Ja/Nein: So steht im
# Template nur <TMPL_VAR GESPERRT>, und die Bedingung steht einmal hier statt
# sechsmal dort.
# Gesperrt wird genau das, was der Server auch abweisen wuerde - nicht mehr.
# Ein Feld auszugrauen, das funktionieren wuerde, ist so irrefuehrend wie
# eines, das bedienbar aussieht und dann nichts tut.
$out->param(NUR_MIT_SERVER => ($angemeldet ? '' : 'disabled'));

# Das Passwort haengt zusaetzlich am Riegel: Ist die Fernwartung gesperrt,
# gibt es nichts zu vergeben - ein bedienbares Feld daneben wuerde das
# Gegenteil suggerieren.
# Zwei Stufen, weil zwei verschiedene Dinge fehlen koennen:
#   NUR_MIT_TUNNEL   - der Riegel ist zu: dann gibt es nichts zu vergeben.
#   NUR_MIT_BEIDEM   - zusaetzlich fehlt die Verbindung: dann laesst sich ein
#                      Passwort zwar vorschlagen (reiner Zufall), aber nicht
#                      ableiten - dafuer ist die SiteId der Salt.
$out->param(
    NUR_MIT_TUNNEL => ($tunnel_erlaubt ? '' : 'disabled'),
    NUR_MIT_BEIDEM => (($angemeldet && $tunnel_erlaubt) ? '' : 'disabled'),
);

# ZWEI BLOECKE, UND DIE GRENZE DAZWISCHEN IST NICHT WILLKUERLICH.
#
# WAS DER STATUS-REITER ANZEIGT, GILT IMMER. Er ist nicht mit der SecurePIN
# gesperrt und war es nie - er zeigt Zustand, keine Einstellungen. Haengt er
# trotzdem an der Freigabe, faellt jeder dieser Werte auf seinen Vorgabewert
# zurueck, und das Ergebnis ist schlimmer als eine leere Anzeige: Der Status
# meldet dann "Passwort nicht gesetzt" und "Fernwartung gesperrt", obwohl
# beides falsch ist. Wer sich darauf verlaesst, haelt ein offenes Geraet fuer
# geschlossen. Genau so ist es passiert, nachdem die PIN-Sperre dazukam.
my $vault_zeit = FM::Vault::optin_zeit($configdir);
$out->param(
    VAULT_AKTIV     => (defined $vault_zeit ? 1 : 0),
    VAULT_SEIT      => (defined $vault_zeit ? zeitpunkt_text($vault_zeit) : ''),
    VAULT_TEXTVERSION => FM::Vault::TEXT_VERSION,
);
$out->param(
    TUNNEL_ERLAUBT => $tunnel_erlaubt,
    TUNNEL_GESETZT => $tunnel_gesetzt,
    SITE_NAME      => ($cfg->{name} || $cfg->{site} || ''),
    PARTNER_NAME   => ($cfg->{partner_name} || $cfg->{partner} || ''),
);

# DIE FORMULARWERTE DAGEGEN NUR MIT FREIGABE. Ohne sie stuenden
# Sicherungsordner und Passwortfeld im Quelltext der Seite, und der PIN-Dialog
# waere eine Verzierung.
#
# Dass Ja/Nein zur Fernwartung oben schon steht, gibt hier nichts preis: Es
# steht ohnehin im offenen Status-Reiter. Geschuetzt gehoert, was man aendern
# oder abschreiben kann - der Ablagepfad, das Passwortfeld -, nicht die
# Tatsache, dass es eine Fernwartung gibt.
#
# Innerhalb der Freigabe stehen die Werte immer bereit, auch ohne Verbindung
# zum Server: Ein sichtbares Feld ohne seinen gespeicherten Wert waere
# schlimmer als keines - der Betreiber ueberschriebe beim naechsten Speichern
# unbemerkt, was schon dastand.
# Miniserver-Auswahl: jede Zeile aus general.json mit ihrem Schalter. Auch
# Namen und Adressen gehoeren zu dem, was erst nach der Freigabe erscheint.
if ($freigegeben) {
    my %alle = LoxBerry::System::get_miniservers();
    my %weg = map { ("$_" => 1) } (ref($stg->{ms_weglassen}) eq 'ARRAY' ? @{ $stg->{ms_weglassen} } : ());
    my @ms_liste;
    for my $k (sort { $a <=> $b } keys %alle) {
        my $m = $alle{$k};
        my $lokal = FM::Miniserver::ist_lokal($m);
        push @ms_liste, {
            MS_NR      => $k,
            MS_NAME    => defined $m->{Name} ? $m->{Name} : '',
            MS_ADRESSE => defined $m->{IPAddress} ? $m->{IPAddress} : '',
            MS_AN      => ($lokal && !$weg{"$k"}) ? 1 : 0,
            MS_CLOUD   => $lokal ? 0 : 1,
        };
    }
    $out->param(MS_LISTE => \@ms_liste, MS_LEER => (@ms_liste ? 0 : 1));
}

$out->param(
    SERVER_INTERVAL  => $server_interval,
    # Sternchen, wenn ein Passwort gesetzt ist: Das echte kann hier gar nicht
    # stehen - gespeichert ist nur der abgeleitete Schluessel K, nie das
    # Passwort selbst (Spec 4.3). Ein leeres Feld sieht aber aus, als waere
    # keines vergeben. Ein Vorschlag hat Vorrang: Wer gerade einen erzeugt
    # hat, will ihn sehen und nicht Sternchen.
    PW_VORSCHLAG     => (defined $tunnel_vorschlag ? $tunnel_vorschlag
                        : ($tunnel_gesetzt ? '*********' : '')),
) if $freigegeben;

# Die Meldung erscheint IN DEM ABSCHNITT, aus dem der Klick kam. Das Template
# fragt je Abschnitt "MELDUNG_<ORT>_DA" ab - gesetzt wird nur einer.
# Eine Meldung aus der Umleitung oben wieder aufnehmen. Der Text ist
# base64url-kodiert, damit er keine Sonderzeichen in die Adresse traegt.
if (!$meldung && ($cgi->param('mo') || '')) {
    my $wo = $cgi->param('mo');
    # Nur bekannte Orte: "mo" kommt aus der Adresse, also von aussen. Ein
    # freier Wert daraus wuerde zu einem Template-Parameter, den es nicht
    # gibt - harmlos, aber die Regel gilt hier wie ueberall.
    my %ORTE = map { $_ => 1 } qw(verbindung fernwartung tresor passwort wiederherstellung messwerte miniserver testen trennen);
    if ($ORTE{$wo}) {
        my $text = eval { FM::B64::b64u_decode($cgi->param('ms') || '') };
        $meldung = {
            wo   => $wo,
            ok   => (($cgi->param('mk') || '') eq '1') ? 1 : 0,
            text => (defined $text && $text ne '' ? $text : ''),
        } if defined $text && $text ne '';
    }
}

if ($meldung) {
    my $gross = uc($meldung->{wo});
    $out->param(
        "MELDUNG_${gross}_DA"   => 1,
        "MELDUNG_${gross}_OK"   => $meldung->{ok},
        "MELDUNG_${gross}_TEXT" => $meldung->{text},
    );
}

# Nur die ANZEIGE des Status haengt an der Anmeldung - ohne Standort gibt es
# keinen Servernamen und keinen Poll-Zeitpunkt.
if ($angemeldet) {
    # Trailing Slash der Server-URL abschneiden - $cfg->{server} kommt
    # unveraendert aus dem Bereitstellungscode (siehe FM::Config::parse_code)
    # und koennte einen tragen.
    my $server = $cfg->{server};
    $server =~ s{/+\z}{};

    $out->param(
        SITE_NAME      => ($cfg->{name} || $cfg->{site}),
        PARTNER_NAME   => ($cfg->{partner_name} || $cfg->{partner} || ''),
        SERVER         => $cfg->{server},
        SERVER_URL     => $server . '/ui/index.php',
        HAT_ENROLLED   => ($cfg->{enrolled_at} ? 1 : 0),
        ENROLLED_AT    => zeitpunkt_text($cfg->{enrolled_at}),
        POLL_ALTER     => alter_text($poll_alter),
        BACKUP_ALTER   => defined $backup_alter ? alter_text($backup_alter) : $L{'FM.BACKUP_SEIT_NEUSTART'},
        TUNNEL_OFFEN   => ($tunnel_offen ? 1 : 0),
    );

    if ($tunnel_offen) {
        # ablauf=0: dauerhaft offen (Schalter im Popup der Partner-UI) - dann
        # gibt es keine Restzeit, nur den Start. seit= fehlt bei einer
        # Verbindung, die ein aelterer Agent geoeffnet hat; dann wie bisher
        # aus Ablauf minus Laufzeit.
        my $dauerhaft = defined $tunnel_ablauf && $tunnel_ablauf == 0;
        $out->param(TUNNEL_DAUERHAFT => ($dauerhaft ? 1 : 0));
        $out->param(TUNNEL_ABLAUF_BEKANNT => (defined $tunnel_ablauf ? 1 : 0));
        my $seit = defined $tunnel_seit ? $tunnel_seit
                 : (defined $tunnel_ablauf && !$dauerhaft) ? $tunnel_ablauf - FM::Tunnel::ABLAUF_SEK() : undef;
        $out->param(TUNNEL_SEIT => zeitpunkt_text($seit)) if defined $seit;
        if (defined $tunnel_ablauf && !$dauerhaft) {
            my $verbleibend = $tunnel_ablauf - $now;
            $verbleibend = 0 if $verbleibend < 0;
            $out->param(TUNNEL_VERBLEIBEND => int($verbleibend / 60 + 0.5));
        }
    }

}



# "nojqm" als vierter Parameter: jQuery Mobile wird nicht geladen, es gilt das
# LoxBerry Design System. Das ist erlaubt, weil LB_MINIMUM >= 4.0.0 ist - auf
# einem LoxBerry 3.x gaebe es design-tokens.css und components.css nicht, und
# die Seite erschiene als unformatiertes HTML.
LoxBerry::Web::lbheader($L{'FM.PLUGINTITLE'} . " V$version", 'https://wiki.loxberry.de', '', 'nojqm');
print $out->output();
LoxBerry::Web::lbfooter();

exit 0;
