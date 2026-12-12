package FM::Loxlog;
#
# Duenne Huelle um LoxBerry::Log - fuer Skripte, die AUCH ohne LoxBerry laufen
# muessen.
#
# WARUM UEBERHAUPT EINE HUELLE:
#
# LoxBerry::Log gibt es nur auf einem echten LoxBerry. Die Agent-Skripte
# laufen aber auch im Repo (Perl-Testlaeufer, Ende-zu-Ende-Durchstich) und auf
# einem Entwicklungsrechner - ein festes `use LoxBerry::Log` liesse dort schon
# `perl -c` scheitern. Jedes Skript koennte das mit einem eigenen eval-Block
# abfangen; dann staende dieselbe Fallunterscheidung fuenfmal da, und beim
# sechsten Skript vergisst sie jemand.
#
# OHNE LOXBERRY IST DAS HIER EIN NO-OP. Kein Rueckfall auf eine selbstgebaute
# Logdatei: Zwei verschiedene Logwege je nach Umgebung waeren schlimmer als
# einer, der manchmal nichts tut - beim Suchen eines Fehlers wuesste niemand,
# welchen er gerade vor sich hat. Auf dem Kundensystem, wo es zaehlt, ist
# LoxBerry immer da.
#
# WAS ES BRINGT: Die Logdatei landet im Log-Verzeichnis des Plugins, taucht im
# Log-Manager des LoxBerry auf (dafuer sorgt LOGSTART, das die Sitzung in der
# Log-Datenbank eintraegt) und laesst sich dort ansehen und loeschen, ohne dass
# jemand eine SSH-Sitzung braucht.
use strict;
use warnings;
use File::Spec;

# Wird beim ersten start() gesetzt: 1 = LoxBerry::Log ist da, 0 = nicht.
my $verfuegbar;

# Der eingestellte Loglevel, mit Vorgabe.
#
# pluginloglevel() liefert 0, wenn KEIN Wert eingetragen ist - dasselbe wie
# bei einem ausdruecklich abgeschalteten Log. Frisch installiert waere damit
# gar nichts protokolliert, und niemand wuesste warum. Deshalb wird hier
# unterschieden: Ist das Feld nicht gesetzt, gilt 6 (Information); eine
# ausdrueckliche 0 des Betreibers bleibt eine 0.
sub _loglevel {
    my $daten = eval { LoxBerry::System::plugindata($LoxBerry::System::lbpplugindir) };
    return 6 if !$daten || !defined $daten->{PLUGINDB_LOGLEVEL};
    my $stufe = $daten->{PLUGINDB_LOGLEVEL};
    return 6 if $stufe !~ /\A[0-7]\z/;   # unbekannter Wert: lieber melden als schweigen
    return $stufe + 0;
}

sub _laden {
    return $verfuegbar if defined $verfuegbar;
    $verfuegbar = eval {
        require LoxBerry::System;
        require LoxBerry::Log;
        # Die Funktionen einzeln nachweisen: `\&Paket::sub` scheitert NICHT
        # bei einer fehlenden Funktion - Perl legt dafuer eine leere
        # Vorwaertsdeklaration an, und der Fehler kaeme erst beim Aufruf,
        # ausserhalb dieses eval. Genau daran ist in diesem Projekt schon
        # einmal ein Skript gestorben.
        die "LoxBerry::Log->new fehlt\n" if !defined &LoxBerry::Log::new;
        1;
    } ? 1 : 0;
    return $verfuegbar;
}

# Beginnt eine Logsitzung.
#
#   $name     Name des Logs im Log-Manager, z.B. 'backup'
#   $ueber    erste Zeile - was dieser Lauf vorhat
#   %opts     force_debug => 1 erzwingt Stufe 7, unabhaengig vom im Log-Reiter
#             eingestellten Wert - fuer einen Lauf wie die Kopplung, der pro
#             Standort nur EINMAL stattfindet: Ein Fehlschlag dort auf die
#             normale Betriebsstufe (haeufig 3, "nur Fehler") zu begrenzen
#             hiesse, die einzige Chance auf brauchbare Diagnose zu verpassen,
#             denn ein zweiter Versuch startet mit einem neuen Bereitstellungs-
#             code und der alte Lauf laesst sich nicht wiederholen.
#
# Rueckgabe: das Logobjekt oder undef. Der Aufrufer muss das NICHT pruefen -
# alle Funktionen hier vertragen ein undef.
sub start {
    my ($name, $ueber, %opts) = @_;
    return undef if !_laden();

    # WARNUNGEN VON LoxBerry::Log DAEMPFEN, waehrend das Objekt entsteht.
    #
    # Log.pm schreibt bei jeder Unstimmigkeit im System (unlesbare
    # plugindatabase.json, fehlende Log-Datenbank) nach STDERR. Diese
    # Meldungen betreffen den LoxBerry, nicht den Agenten - wir koennen nichts
    # daran aendern, und sie wiederholen sich JEDE MINUTE, weil der Cron
    # dieses Skript im Minutentakt ruft. Das Cron-Log liegt auf einer
    # RAM-Disk; ein volles /run ist ein groesserer Schaden als der Hinweis,
    # den es meldet.
    #
    # Die Daempfung gilt NUR fuer diesen Block: Alles, was der Agent selbst zu
    # melden hat, geht weiterhin durch. local sorgt dafuer, dass Handler und
    # Umleitung danach wieder verschwinden, auch wenn dazwischen etwas wirft.
    #
    # ZWEI WEGE, denn Log.pm benutzt beide: warn() fuer die einen Meldungen
    # (etwa zur plugindatabase.json), ein direktes print STDERR fuer die
    # anderen (log_init_database). Ein Handler allein faengt nur die Haelfte -
    # gemessen, nicht vermutet.
    local $SIG{__WARN__} = sub { };

    my $stderr_alt;
    my $umgeleitet = open($stderr_alt, '>&', \*STDERR)
                     && open(STDERR, '>', File::Spec->devnull);

    my $log = eval {
        LoxBerry::Log->new(
            name    => $name,
            # Der Loglevel kommt aus der Plugindatenbank - der Betreiber
            # stellt ihn im Log-Reiter ein. Stufen: 0 aus, 3 Fehler,
            # 4 Warnung, 6 Information, 7 Debug.
            loglevel => $opts{force_debug} ? 7 : _loglevel(),
            # package leer lassen waere falsch: LoxBerry::Log raet den
            # Pluginordner sonst aus dem Aufrufpfad, und der ist bei einem
            # Unterprozess nicht immer der des Plugins.
            package => $LoxBerry::System::lbpplugindir,
            addtime => 1,
        );
    };

    # STDERR zurueck, BEVOR irgendetwas anderes geschieht - sonst verschwaende
    # ein spaeterer Fehler dieses Skripts spurlos nach /dev/null.
    if ($umgeleitet) {
        open(STDERR, '>&', $stderr_alt);
        close($stderr_alt);
    }

    return undef if !$log;

    # LOGSTART traegt die Sitzung in die LOG-DATENBANK ein - dadurch taucht
    # der Lauf im Log-Manager auf. Es steht in einem EIGENEN eval, und das
    # Ergebnis wird bewusst verworfen:
    #
    # Die Datenbank liegt unter log/system_tmpfs/ und braucht eine lesbare
    # general.json. Fehlt eines von beidem (ein beschaedigtes System, eine
    # nachgestellte Umgebung), wirft LOGSTART - das LOGOBJEKT ist davon aber
    # voellig unberuehrt, die Datei entsteht und laesst sich beschreiben.
    #
    # Zuerst umschloss ein gemeinsames eval beide Schritte. Das Ergebnis:
    # start() lieferte undef, obwohl die Logdatei bereits offen dalag - und
    # danach ging jede einzelne Meldung ins Leere, waehrend im Log ein
    # einsamer Kopf stand. Lieber ein Log ohne Eintrag im Manager als ein
    # Manager-Eintrag ohne Log.
    eval { $log->LOGSTART($ueber) } if defined $ueber;

    return $log;
}

# Die Ausgabefunktionen. Jede vertraegt ein undef als Logobjekt - so kann der
# Aufrufer sie bedingungslos rufen, ohne jedes Mal zu pruefen.
#
# DIE METHODEN HEISSEN INF/OK/WARN/ERR, NICHT LOGINF/LOGOK/...
#
# LOGINF und Geschwister sind EXPORTIERTE FUNKTIONEN, die auf einem globalen
# "mainobj" arbeiten - als Methode gerufen ($l->LOGINF($text)) landet das
# Logobjekt als erstes Argument im Text und die Zeile verschwindet spurlos.
# Genau das ist hier zuerst passiert: Der Logkopf stand da (LOGSTART GIBT es
# als Methode), aber keine einzige Meldung. Ein eval drumherum machte es
# unsichtbar.
#
# Deshalb steht hier KEIN eval mehr um den Aufruf. Ein Tippfehler im
# Methodennamen soll auffallen, nicht schweigen. Das eval sass ohnehin an der
# falschen Stelle: Ob LoxBerry::Log ueberhaupt da ist, entscheidet _laden(),
# und ohne das Modul ist $l schlicht undef.
#
# _b(): Texte mit echten Umlauten (FM::Meldung, use utf8) sind Zeichen,
# keine Bytes - LoxBerry::Log schreibt ohne Kodierungsschicht, ein "ü" kaeme
# sonst als einzelnes Latin-1-Byte in die Logdatei.
sub _b   { my ($t) = @_; $t = "$t" if ref $t; utf8::encode($t) if defined $t && utf8::is_utf8($t); return $t; }
sub inf  { my ($l, $t) = @_; $l->INF(_b($t))  if $l; return; }
sub ok   { my ($l, $t) = @_; $l->OK(_b($t))   if $l; return; }
sub warn { my ($l, $t) = @_; $l->WARN(_b($t)) if $l; return; }
sub err  { my ($l, $t) = @_; $l->ERR(_b($t))  if $l; return; }
# Debug (Stufe 7): Was beim normalen Betrieb nur Laerm waere, bei der
# Fehlersuche aber den Unterschied macht - Zwischenschritte, Zahlen, Pfade.
# Erscheint nur, wenn der Betreiber den Loglevel hochgestellt hat.
sub deb  { my ($l, $t) = @_; $l->DEB(_b($t))  if $l; return; }

# Beendet die Sitzung. LOGEND schreibt die Schlusszeile und markiert den Lauf
# in der Log-Datenbank als abgeschlossen - ohne das bleibt er dort als
# "laufend" stehen, auch wenn das Skript laengst beendet ist.
# Beendet die Sitzung.
#
# OHNE TEXT: LOGEND schreibt die Schlussmarke und markiert den Lauf in der
# Log-Datenbank als abgeschlossen - es ist keine Meldung. Ein Satz wie
# "Verbindung hergestellt" gehoert als eigene Zeile davor (ok/inf), sonst
# steht die einzige inhaltliche Aussage des Laufs in der Fusszeile und laesst
# sich weder filtern noch nach Stufe unterscheiden.
sub ende {
    my ($l) = @_;
    return if !$l;
    $l->LOGEND('');
    return;
}

1;
