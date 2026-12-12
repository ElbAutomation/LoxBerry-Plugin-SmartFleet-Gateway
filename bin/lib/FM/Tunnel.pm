package FM::Tunnel;

# Support-Tunnel: prueft die Challenge-Antwort und startet cloudflared -
# oder eben nicht (Spec 4.3, 5.8).
#
# Die Reihenfolge in oeffnen() ist bindend, jede Stufe billiger als die
# naechste, und es gibt keine Wirkung vor der letzten:
#
#   1. Lokaler Riegel   - ein Hash-Zugriff, keine Kryptografie
#   2. Zeitfenster       - reine Arithmetik
#   3. HMAC (konstant)   - die einzige teure Berechnung dieser drei Stufen
#   4. cloudflared        - Prozess starten, auf die Tunnel-URL warten
#
# Wer das HMAC zuerst prueft, verbrennt Rechenzeit an Anfragen, die der
# Riegel ohnehin abweist - deshalb die Reihenfolge, nicht Geschmack.
#
# Dieses Modul selbst laedt KEIN LoxBerry::System - $lbsbindir, get_localip()
# und lbwebserverport() sind Sache des Aufrufers (fm_tunnel.pl, weiches Laden
# wie in fm_collect.pl). So bleibt das Modul auch auf dem Entwicklungsrechner
# vollstaendig testbar.

use strict;
use warnings;
use Digest::SHA qw(hmac_sha256_hex);

use constant FENSTER_SEK => 300;      # Spec 4.3: aelter als 5 Minuten verworfen
use constant ZWECK       => 'tunnel_open';
use constant PIDFILE     => '/dev/shm/smartfleet-tunnel.pid';
use constant LOGFILE     => '/dev/shm/smartfleet-tunnel.log';
use constant WARTEZEIT   => 60;       # Sekunden bis zur URL, siehe start()
use constant ABLAUF_SEK  => 21600;    # 6 Stunden (Nutzerwunsch 2026-09-30, vorher 60 Minuten), auch ohne tunnel_close

# src-Werte fuer den Meldungskanal (FM::Events -> fm_event, Task 6). Fest und
# unterscheidbar, weil der Server danach entscheidet, wann die
# zwischengespeicherte URL wieder geloescht wird (Events::forgetTunnelUrl()) -
# ein Tippfehler hier waere eine URL, die nie geloescht wird.
use constant EVENT_SRC_URL    => 'tunnel_url';
use constant EVENT_SRC_CLOSED => 'tunnel_closed';
use constant EVENT_SRC_ERROR  => 'tunnel_error';

# --- Stufe 1: der lokale Riegel --------------------------------------------
#
# Eine REINE Funktion: Sie bekommt den fertigen Hash und liest keine Datei.
# Das Zusammenfuehren von plugin.json (Einstellung des Betreibers) und
# agent.json (Rueckfall fuer aeltere Installationen) geschieht beim Aufrufer,
# der das Konfigurationsverzeichnis ohnehin kennt - so bleibt diese
# Entscheidung ohne Dateisystem pruefbar.
#
# FEHLEND GILT ALS GESCHLOSSEN: ein Standort, der ohne Zutun des Betreibers
# ploetzlich Tunnel zulaesst, waere das Gegenteil eines Riegels.
sub riegel_offen {
    my ($cfg) = @_;
    return 0 if ref($cfg) ne 'HASH';
    return $cfg->{tunnel_erlaubt} ? 1 : 0;
}

# --- Stufe 2: das Zeitfenster ----------------------------------------------
#
# Nur "aelter als 5 Minuten" wird verworfen, keine symmetrische
# Zukunftsgrenze. Ein ts in der Zukunft schadet nicht: ts ist Teil der
# HMAC-Eingabe, und ohne K (Bedingung B, Spec 4.3) kann niemand ein
# passendes HMAC zu einem selbst gewaehlten ts faelschen. Was diese Stufe
# tatsaechlich verhindert, ist das erneute Einreichen einer echten,
# abgefangenen Antwort lange nach ihrer Erzeugung - und dafuer reicht der
# Blick nach hinten.
sub zeitfenster_ok {
    my ($ts, $jetzt) = @_;
    return 0 if !defined $ts || $ts !~ /\A[0-9]+\z/;
    $jetzt = time() if !defined $jetzt;
    my $alter = $jetzt - $ts;
    return 0 if $alter > FENSTER_SEK;
    return 1;
}

# --- Stufe 3: HMAC in konstanter Zeit --------------------------------------
#
# Perl hat kein hash_equals() (anders als PHP). Ein simples 'eq' bricht die
# Zeichenkettenpruefung an der ERSTEN abweichenden Stelle ab - die Laufzeit
# verraet damit, wie viele fuehrende Zeichen bereits stimmen, und macht aus
# einem 64-stelligen Hex-Vergleich ein Orakel, das sich Byte fuer Byte
# erraten laesst. _konstante_gleichheit() fasst deshalb IMMER alle Stellen
# bis zur laengeren der beiden Zeichenketten an, ohne fruehen Ruecksprung -
# das Ergebnis (ein einziges akkumuliertes ODER) haengt zwar noch vom Inhalt
# ab, der Kontrollfluss und die Zahl der Vergleiche aber nicht.
sub _konstante_gleichheit {
    my ($a, $b) = @_;
    return 0 if !defined $a || !defined $b;
    my $la = length($a);
    my $lb = length($b);
    my $n  = $la > $lb ? $la : $lb;
    my $diff = ($la == $lb) ? 0 : 1;
    for my $i (0 .. $n - 1) {
        my $ca = $i < $la ? ord(substr($a, $i, 1)) : 0;
        my $cb = $i < $lb ? ord(substr($b, $i, 1)) : 0;
        $diff |= ($ca ^ $cb);
    }
    return $diff == 0 ? 1 : 0;
}

# Antwort = HMAC-SHA256(K, nonce || LF || site_id || LF || zweck || LF || ts).
# Die Verkettung ist durch Task 3 (fm-tunnel.js) und die Fixture
# tests/fixtures/tunnel_hmac.json festgelegt, nicht hier neu erfunden.
sub antwort_stimmt {
    my ($K_hex, $nonce, $site_id, $zweck, $ts, $antwort) = @_;
    return 0 if !defined $K_hex || $K_hex !~ /\A[0-9a-fA-F]{64}\z/;
    return 0 if !defined $nonce   || $nonce eq '';
    return 0 if !defined $site_id || $site_id eq '';
    return 0 if !defined $zweck   || $zweck eq '';
    return 0 if !defined $ts      || "$ts" eq '';
    return 0 if !defined $antwort || $antwort eq '';

    my $K = pack('H*', $K_hex);
    my $nachricht = join("\n", $nonce, $site_id, $zweck, $ts);
    my $erwartet = hmac_sha256_hex($nachricht, $K);
    return _konstante_gleichheit(lc($erwartet), lc($antwort));
}

# --- Stufe 4: cloudflared ---------------------------------------------------

# Sucht die cloudflared-Binaerdatei in fester Reihenfolge, wie
# remoteconnect.pl::cloudflaredbin() im Core: erst die bekannten festen
# Pfade, dann etwaige Zusatzpfade des Aufrufers (auf der Box: $lbsbindir),
# zuletzt 'command -v' als Rueckfall fuer eine anders gebaute Installation.
sub cloudflared_suchen {
    my (@zusatzpfade) = @_;
    for my $bin ('/usr/bin/cloudflared', '/usr/local/bin/cloudflared', @zusatzpfade) {
        return $bin if defined $bin && $bin ne '' && -x $bin;
    }
    my $gefunden = `command -v cloudflared 2>/dev/null`;
    return undef if !defined $gefunden;
    $gefunden =~ s/[\r\n]+\z//;
    return ($gefunden ne '' && -x $gefunden) ? $gefunden : undef;
}

# Liest die Tunnel-URL aus dem cloudflared-Log per Regex, nicht per
# Spaltennummer (Task-Auftrag) - eine Formatanpassung der Box-Zeile
# uebersteht das, eine feste Spaltenzahl nicht.
sub url_aus_log {
    my ($logfile) = @_;
    # Bugfix Task 6: anders als pid_verfolgt()/ablauf_lesen() defaultete diese
    # Funktion ihr Argument bisher NICHT auf LOGFILE - ein Aufruf ohne
    # Argument (fm_tunnel.pl --status, index.cgi) lieferte deshalb IMMER
    # undef, obwohl ein Tunnel lief. Auf der Box mit einem echten Tunnel
    # gemessen (Task-6-Bericht), t_61 hatte es nicht bemerkt, weil dort immer
    # ein expliziter Pfad uebergeben wird.
    $logfile = LOGFILE if !defined $logfile;
    return undef if !-e $logfile;
    open my $fh, '<', $logfile or return undef;
    local $/;
    my $inhalt = <$fh>;
    close $fh;
    return undef if !defined $inhalt;
    return ($inhalt =~ m{(https://[a-z0-9-]+\.trycloudflare\.com)}) ? $1 : undef;
}

# Liefert die PID aus der PID-Datei, aber nur wenn sie noch wirklich zu
# einem cloudflared-Prozess gehoert (trackedpid() in remoteconnect.pl, nicht
# neu erfunden): eine PID-Datei allein genuegt nicht, nach einem Neustart
# kann dieselbe Nummer einem fremden Prozess gehoeren.
sub pid_verfolgt {
    my ($pidfile) = @_;
    $pidfile = PIDFILE if !defined $pidfile;
    return undef if !-e $pidfile;
    open my $fh, '<', $pidfile or return undef;
    my $pid = <$fh>;
    close $fh;
    return undef if !defined $pid;
    $pid =~ s/\s+//g;
    return undef if $pid !~ /\A[0-9]+\z/;
    return undef if !-d "/proc/$pid";
    my $exe = readlink("/proc/$pid/exe");
    return undef if !defined $exe || $exe !~ m{(^|/)cloudflared\z};
    return $pid;
}

# Liest den Ablaufzeitpunkt (Unix-Sekunden) aus der ZWEITEN Zeile der
# PID-Datei - er steht NEBEN der PID, nicht in einer zweiten Datei
# (Task-Auftrag): ein Neustart des Agents soll einen laufenden Tunnel nicht
# "unbegrenzt" machen, und dafuer muss die Information denselben Lebenszyklus
# wie die PID-Datei selbst teilen (/dev/shm, ueberlebt keinen Neustart). Eine
# fehlende, kaputte oder fehlende zweite Zeile liefert undef - durchsetzen()
# behandelt das als "abgelaufen", nicht als "unbegrenzt gueltig" (fail closed).
# Startzeitpunkt aus der dritten Zeile der PID-Datei, oder undef (PID-Datei
# eines aelteren Agents).
sub start_lesen {
    my ($pidfile) = @_;
    $pidfile = PIDFILE if !defined $pidfile;
    open my $fh, '<', $pidfile or return undef;
    my @zeilen = <$fh>;
    close $fh;
    return undef if @zeilen < 3 || !defined $zeilen[2];
    (my $t = $zeilen[2]) =~ s/\s+//g;
    return $t =~ /\A[0-9]+\z/ ? $t + 0 : undef;
}

# Zweite Zeile: Ablauf (Epoche), 0 = dauerhaft, undef = fehlt/kaputt.
sub ablauf_lesen {
    my ($pidfile) = @_;
    $pidfile = PIDFILE if !defined $pidfile;
    return undef if !-e $pidfile;
    open my $fh, '<', $pidfile or return undef;
    my @zeilen = <$fh>;
    close $fh;
    return undef if @zeilen < 2;
    my $ablauf = $zeilen[1];
    return undef if !defined $ablauf;
    $ablauf =~ s/\s+//g;
    return undef if $ablauf !~ /\A[0-9]+\z/;
    return $ablauf + 0;
}

# Beendet AUSSCHLIESSLICH die ueber die eigene PID-Datei verfolgte Instanz -
# nie per Prozessname (pkill cloudflared traefe sonst den Core-Tunnel,
# remoteconnect.pl, Spec 5.8). Erst SIGTERM, nach bis zu 3 s SIGKILL, wie im
# Core.
#
# Raeumt seit dem Task-7-Durchstich (Subsystem 5) AUCH das Logfile weg, nicht
# nur die PID-Datei: dort steht dieselbe trycloudflare-URL, die
# Events::forgetTunnelUrl() serverseitig extra loescht, weil "eine URL, die
# stehen bleibt, aussieht wie ein Zugang und keiner ist" (Events.php). Vorher
# blieb genau diese Datei nach einem manuellen tunnel_close bzw. nach dem
# automatischen Zeitlimit (durchsetzen()) unter /dev/shm liegen - gemessen im
# Durchstich, der eigene Aufraeum-Nachweis (pgrep + /dev/shm/smartfleet-
# tunnel.*) schlug deshalb fehl, bis diese Zeile dazukam.
sub stop {
    my ($pidfile, $logfile) = @_;
    $pidfile = PIDFILE if !defined $pidfile;
    $logfile = LOGFILE if !defined $logfile;
    my $pid = pid_verfolgt($pidfile);
    if ($pid) {
        kill('TERM', $pid);
        for (1 .. 6) {
            last if !-d "/proc/$pid";
            select(undef, undef, undef, 0.5);
        }
        kill('KILL', $pid) if -d "/proc/$pid";
    }
    unlink($pidfile);
    unlink($logfile);
    return 1;
}

# Startet cloudflared nach dem Muster des Cores: eine Shell schreibt ihre
# eigene PID in die Datei und execed DANACH in cloudflared hinein - ohne
# 'exec' stuende dort die PID der Shell, nicht die des Daemons, und ein
# spaeterer Stopp traefe den falschen Prozess (oder gar keinen).
#
# Eine etwaige eigene Vorinstanz wird zuerst beendet (wie &stopcfd im Core
# vor dessen eigenem Start) - sonst haetten zwei cloudflared-Prozesse
# dieselbe PID-Datei im Blick, und der zweite gewinnt nur zufaellig.
#
# Fehlschlaege kommen als Code (cloudflared_fehlt, kein_zielpunkt,
# start_fehlgeschlagen, keine_url) - der Server uebersetzt ihn fuer Popup und
# Systemstatus (FM\Fernwartung::fehlerText).
sub start {
    my (%arg) = @_;
    my $bin        = $arg{bin};
    my $ziel_url   = $arg{ziel_url};
    my $pidfile    = defined $arg{pidfile}    ? $arg{pidfile}    : PIDFILE;
    my $logfile    = defined $arg{logfile}    ? $arg{logfile}    : LOGFILE;
    my $wartezeit  = defined $arg{wartezeit}  ? $arg{wartezeit}  : WARTEZEIT;
    my $ablauf_sek = defined $arg{ablauf_sek} ? $arg{ablauf_sek} : ABLAUF_SEK;

    return (0, 'cloudflared_fehlt') if !defined $bin || !-x $bin;
    return (0, 'kein_zielpunkt') if !defined $ziel_url || $ziel_url eq '';

    stop($pidfile, $logfile);

    # Vor dem Start gemerkt, nicht danach: die Wartezeit auf die URL (bis zu
    # WARTEZEIT Sekunden) soll nicht vom Zeitlimit abgehen - das Fenster
    # beginnt, wenn der Auftrag angenommen wurde, nicht erst, wenn die URL da ist.
    my $start_zeit = time();

    my $kommando = sprintf(
        q{sh -c 'echo $$ > %s; exec %s --url %s > %s 2>&1' &},
        $pidfile, $bin, $ziel_url, $logfile
    );
    my $exitcode = system($kommando);
    if ($exitcode != 0) {
        stop($pidfile, $logfile);
        return (0, 'start_fehlgeschlagen');
    }

    # Die URL ist erst nach rund 6 Sekunden da (Task-Auftrag, auf der Box
    # gemessen) - eine Warteschleife ist deshalb keine Kosmetik, sondern
    # notwendig. Kommt nach $wartezeit Sekunden keine, gilt der Start als
    # gescheitert: Prozess beenden, nicht als offener Prozess ohne Nutzen
    # stehen lassen.
    my $url;
    for (1 .. $wartezeit) {
        $url = url_aus_log($logfile);
        last if $url;
        sleep(1);
    }
    if (!$url) {
        stop($pidfile, $logfile);
        return (0, 'keine_url');
    }

    # Ablaufzeitpunkt NEBEN die PID schreiben - zweite Zeile derselben Datei
    # (siehe ablauf_lesen()), dritte Zeile der Start. pid_verfolgt() liest
    # weiterhin nur die erste Zeile, ist also von beiden unberuehrt.
    #
    # ablauf_sek = 0 heisst "dauerhaft" (Schalter im Popup, nur fuer
    # Ausnahmefaelle): dann steht 0 in der zweiten Zeile, und durchsetzen()
    # schliesst nur noch bei tunnel_close, geschlossenem Riegel oder
    # verschwundenem Prozess.
    if (open my $efh, '>>', $pidfile) {
        my $ablauf = $ablauf_sek > 0 ? $start_zeit + $ablauf_sek : 0;
        print {$efh} "$ablauf\n$start_zeit\n";
        close $efh;
    }

    return (1, $url);
}

# --- Automatisches Zeitlimit (Spec 5.8, Task 6) -----------------------------
#
# Kein eigener Zeitgeber im Tunnel-Prozess - ein Daemon, der sterben kann,
# ist keine Zusicherung. Stattdessen prueft der ohnehin jede Minute laufende
# Sync-Poll diese Funktion (fm_sync.pl -> fm_tunnel.pl --enforce).
#
# Bewusst zustandslos: die Wahrheit steht ausschliesslich in der PID-Datei -
# existiert sie ueberhaupt? laeuft der Prozess noch (pid_verfolgt())? ist der
# Ablaufzeitpunkt in der zweiten Zeile ueberschritten? Damit werden die drei
# im Task-Auftrag genannten Schliessungswege zu EINEM einzigen Fall:
#   - tunnel_close (manuell, fm_tunnel.pl --stop)   loescht die PID-Datei
#   - Ablauf des Zeitlimits                          -> diese Funktion loescht sie
#   - ein Poll, der den Tunnel nicht mehr laufen sieht -> pid_verfolgt() liefert
#     nichts, diese Funktion raeumt die verwaiste Datei auf
# In allen drei Faellen meldet durchsetzen() 'geschlossen' GENAU EINMAL: beim
# naechsten Aufruf ist die PID-Datei bereits weg, und es gibt nichts mehr zu
# melden ('kein_tunnel'). Der Aufrufer (fm_tunnel.pl) braucht deshalb keinen
# eigenen Zustand, um eine doppelte Schliessungsmeldung zu vermeiden.
sub durchsetzen {
    my (%arg) = @_;
    my $pidfile = defined $arg{pidfile} ? $arg{pidfile} : PIDFILE;
    my $jetzt   = defined $arg{jetzt}   ? $arg{jetzt}   : time();
    # Riegel: fehlt die Angabe, gilt er als offen (Aufrufer ohne Config,
    # Tests). fm_tunnel.pl --enforce reicht ihn immer mit.
    my $riegel  = exists $arg{riegel} ? $arg{riegel} : 1;

    return { status => 'kein_tunnel' } if !-e $pidfile;

    # Schliesst der Betreiber vor Ort den Riegel, endet auch eine laufende
    # Fernwartung - spaetestens beim naechsten Minutenlauf. Seit 6 Stunden
    # und "dauerhaft" (2026-09-30) waere der Riegel sonst fuer eine offene
    # Verbindung wirkungslos.
    if (!$riegel) {
        stop($pidfile);
        return { status => 'geschlossen', grund => 'riegel_geschlossen' };
    }

    my $pid    = pid_verfolgt($pidfile);
    my $ablauf = ablauf_lesen($pidfile);

    # Fehlt der Zeitstempel (aeltere/beschaedigte PID-Datei) oder ist er
    # erreicht/ueberschritten, gilt der Tunnel als abgelaufen - fail closed,
    # nicht "unbegrenzt offen" (Task-Auftrag: "PID-Datei ohne oder mit
    # abgelaufenem Zeitstempel"). <= statt < : der Grenzfall (ablauf == jetzt)
    # zaehlt bereits als abgelaufen.
    if (!$pid || !defined($ablauf) || ($ablauf > 0 && $ablauf <= $jetzt)) {
        stop($pidfile);
        return {
            status => 'geschlossen',
            grund  => !$pid             ? 'nicht_mehr_aktiv'
                    : !defined($ablauf) ? 'kein_zeitstempel'
                    :                     'zeitlimit',
        };
    }

    return { status => 'offen', ablauf => $ablauf, verbleibend => ($ablauf > 0 ? $ablauf - $jetzt : undef) };
}

# --- Die vier Stufen zusammen ----------------------------------------------
#
# Erwartete benannte Argumente:
#   cfg      Konfiguration des Standorts (fuer riegel_offen() und site_id)
#   K        das lokale K (Hex), oder undef wenn nie ein Passwort vergeben wurde
#   nonce, ts, antwort   die drei Felder aus dem Auftrag (payload)
#   jetzt    Unix-Sekunden, Default time() - fuer Tests ueberschreibbar
#   bin, ziel_url, pidfile, logfile, wartezeit, zusatzpfade   siehe start()
#            bzw. cloudflared_suchen(); alle optional
#
# Rueckgabe: (1, $url) bei Erfolg, sonst (0, $grund) mit einem der festen
# Gruende 'riegel_geschlossen' / 'zeitfenster_abgelaufen' /
# 'kein_tunnelpasswort' / 'hmac_falsch' / 'cloudflared_fehlt' oder der
# Fehlermeldung aus start().
sub oeffnen {
    my (%arg) = @_;
    my $cfg     = $arg{cfg};
    my $jetzt   = defined $arg{jetzt} ? $arg{jetzt} : time();
    my $site_id = (ref($cfg) eq 'HASH') ? $cfg->{site} : undef;

    # 1. Lokaler Riegel.
    return (0, 'riegel_geschlossen') if !riegel_offen($cfg);

    # 2. Zeitfenster.
    return (0, 'zeitfenster_abgelaufen') if !zeitfenster_ok($arg{ts}, $jetzt);

    # 3. HMAC, konstante Zeit.
    return (0, 'kein_tunnelpasswort') if !defined $arg{K};
    return (0, 'hmac_falsch')
        if !defined $site_id || $site_id eq ''
        || !antwort_stimmt($arg{K}, $arg{nonce}, $site_id, ZWECK, $arg{ts}, $arg{antwort});

    # 4. Erst jetzt cloudflared: suchen, dann starten.
    my $bin = defined $arg{bin} ? $arg{bin} : cloudflared_suchen(@{ $arg{zusatzpfade} || [] });
    return (0, 'cloudflared_fehlt') if !defined $bin || !-x $bin;

    return start(
        bin        => $bin,
        ziel_url   => $arg{ziel_url},
        pidfile    => $arg{pidfile},
        logfile    => $arg{logfile},
        wartezeit  => $arg{wartezeit},
        ablauf_sek => ($arg{dauerhaft} ? 0 : undef),
    );
}

1;
