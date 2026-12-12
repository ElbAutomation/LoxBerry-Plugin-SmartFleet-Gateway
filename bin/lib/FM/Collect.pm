package FM::Collect;

# Die Logik des Sammlers, getrennt vom Skript - damit sie ohne Netz und ohne
# Miniserver pruefbar ist.

use strict;
use warnings;
use Time::HiRes ();
use FM::Miniserver;

# Sperrfrist nach einem GESCHEITERTEN Inventarabruf, in Sekunden.
#
# Ohne sie fuehrt jeder dauerhafte Fehlschlag in eine Endlosschleife: der
# Cache bleibt leer, identity_due() meldet fuer immer "faellig", und der Agent
# zieht alle fuenf Minuten erneut die 277 KB grosse Strukturdatei einer
# fremden Anlage. Eine Stunde ist reichlich - das Inventar aendert sich
# selten, und ein voruebergehend gestoerter Miniserver ist damit spaetestens
# nach einer Stunde wieder mit dabei.
use constant IDENT_RETRY => 3600;

# Ein Katalogwert, den der Miniserver nicht liefert (der Gen 1 hat keine
# Temperatur), wird so lange nicht mehr abgefragt, dann einmal neu geprueft
# (eine neue Firmware kann den Endpunkt nachliefern).
use constant FEHLT_PRUEFUNG => 86400;

# Diese Werte gibt es an jedem Miniserver. Fehlen sie, ist der Miniserver
# gerade gestoert oder ueberlastet - das wird NICHT als "gibt es hier nicht"
# gemerkt, sonst waere die CPU-Anzeige nach einem einzigen schlechten Abruf
# einen Tag lang weg.
my %NIE_MERKEN = map { $_ => 1 } qw(sys_cpu sys_heap_used sys_heap_total);

# Gen 1 (Miniserver und Miniserver Go der ersten Generation): der
# Geraetebaum (/data/status) kostet dort 0,4 bis 0,9 s Rechenzeit - 50- bis
# 80-mal so viel wie ein Kennzahlenabruf. Er wird hoechstens einmal je Stunde
# geholt.
use constant DEVTREE_GEN1_MIN => 3600;

# Ist ein Sammellauf faellig?
#
# Ohne gespeicherten Zeitpunkt: ja. Nach einem Neustart soll nicht erst ein
# volles Intervall verstreichen, bevor wieder Zahlen kommen.
#
# Liegt der gespeicherte Zeitpunkt unplausibel weit in der Zukunft, wurde die
# Uhr zurueckgestellt - dann wird er verworfen. Ohne diese Pruefung sammelte
# der Agent bis zum erreichten Zeitpunkt gar nichts mehr, unter Umstaenden
# monatelang.
sub due {
    my ($state, $now, $interval) = @_;
    $interval = 300 if !$interval || $interval < 1;
    my $next = $state->{collect_next};
    return 1 if !defined $next;
    return 1 if $next > $now + $interval * 5;
    return $next <= $now ? 1 : 0;
}

# Muss das Inventar neu geholt werden?
#
# Die Strukturdatei ist 277 KB gross; sie jede Minute zu ziehen waere
# Verschwendung. LoxAPPversion3 liefert einen Zeitstempel und kostet nichts -
# aendert er sich nicht, bleibt das gespeicherte Inventar gueltig.
#
# Fix-Runde 1 (Task 9): device_monitor_uuid fliesst bewusst NICHT mehr in
# diese Pruefung ein. Es ist ein optionales Feld - bislang an genau einer
# Anlage verifiziert (loxone-datenquellen.md), Verbreitung offen - und taugt
# nicht als Vollstaendigkeitsmerkmal. Ein Miniserver ohne deviceMonitor in
# msInfo haette sonst bei jedem Lauf erneut die 277 KB grosse Strukturdatei
# ausgeloest, dauerhaft, nur weil das Feld fuer immer fehlt.
#
# Fehlt $app_version (der Miniserver antwortet nicht einmal auf die winzige
# Versionsabfrage), ist er offenbar gerade nicht ansprechbar - dann faellig zu
# melden wuerde nur einen weiteren, ebenso erfolglosen Versuch nach der viel
# groesseren Strukturdatei ausloesen. Also: nicht faellig.
#
# Abschlussfund 5: dieselbe Falle eine Ebene hoeher. Ein GESCHEITERTER Abruf
# hinterliess frueher gar nichts im Zwischenspeicher - der naechste Lauf hielt
# das Inventar wieder fuer faellig, und das jede fuenf Minuten, dauerhaft.
# Deshalb vermerkt der Aufrufer den Fehlschlag mit einer Sperrfrist
# (ident_retry_at, siehe remember_identity), und die gilt hier vor allem
# anderen. Liegt sie unplausibel weit in der Zukunft, wurde die Uhr
# zurueckgestellt - dann verfaellt sie, genau wie in due().
# Der Zwischenspeicher der Identitaet gilt nur fuer die Kopplung, unter der er
# entstand ($state->{ms_ident_site}). Nach einer neuen Kopplung - etwa als
# weiteres Gateway an einem anderen Standort - muss ident wieder auf die
# Leitung: ohne Seriennummern legt der Server die Miniserver neu an, statt
# sie einem anderen Gateway zuzuordnen (mehrere Gateways je Standort).
sub ident_cache {
    my ($state, $site) = @_;
    return {} if ref($state) ne 'HASH' || ref($state->{ms_ident}) ne 'HASH';
    return {} if !defined $site || !defined $state->{ms_ident_site} || $state->{ms_ident_site} ne $site;
    return $state->{ms_ident};
}

sub identity_due {
    my ($cached, $app_version, $now) = @_;
    return 0 if !defined $app_version || $app_version eq '';
    if (defined $now && ref($cached) eq 'HASH'
        && defined $cached->{ident_retry_at}
        && $cached->{ident_retry_at} =~ /\A[0-9]+\z/) {
        my $bis = $cached->{ident_retry_at} + 0;
        return 0 if $now < $bis && $bis <= $now + IDENT_RETRY * 5;
    }
    return 1 if !$cached || ref($cached) ne 'HASH' || !%$cached;
    return 1 if !defined $cached->{app_version};
    # Einmalige Migration: ein Zwischenspeicher aus einer Fassung VOR einem
    # dieser Felder kennt den Schluessel gar nicht - nicht einmal als undef
    # (remember_identity() kopiert nur, was identity() liefert). Ohne diese
    # Zeile bekaeme ein bereits laufender Standort ein neu hinzugekommenes
    # Feld NIE nachgezogen, weil sich LoxAPPversion3 normalerweise nicht
    # aendert - genau das ist beim Einfuehren von message_center_uuid
    # passiert, beim spaeteren Hinzufuegen von rooms fast noch einmal (rooms
    # fehlte im Cache, obwohl message_center_uuid schon drinstand), und beim
    # Hinzufuegen von firmware (cbdfc7a) ein drittes Mal - dort ganz, ohne
    # Eintrag in dieser Liste: bereits laufende Standorte zogen die Firmware
    # nie nach (gefunden 2026-09-09 an testapp.smartfleetmanager.de).
    #
    # exists() statt defined(): ein Miniserver ohne MessageCenter liefert
    # message_center_uuid mit dem Wert undef zurueck (identity() setzt den
    # Schluessel immer) - das ist bereits die Antwort "gibt es hier nicht"
    # und darf NICHT bei jedem Lauf erneut als faellig gelten (dieselbe
    # Falle wie bei device_monitor_uuid oben). Nur das voellige FEHLEN des
    # Schluessels loest den einmaligen Nachzug aus; danach steht er
    # dauerhaft drin.
    #
    # Jedes neu hinzukommende, dauerhaft gecachte Feld aus identity()
    # gehoert in diese Liste - sonst wiederholt sich genau dieser Fund.
    for my $feld (qw(message_center_uuid rooms firmware)) {
        return 1 if !exists $cached->{$feld};
    }
    return $cached->{app_version} ne $app_version ? 1 : 0;
}

# Traegt das Ergebnis eines Inventarabrufs in den Zwischenspeicher ein.
# Liefert 1 bei Erfolg, 0 bei Fehlschlag.
#
# Erfolg heisst: der Abruf hat geklappt - NICHT, dass alle Felder da sind.
# Frueher wurde nur gespeichert, wenn 'serial' gesetzt war. Ein Miniserver
# ohne serialNr in msInfo landete damit nie im Zwischenspeicher, und der
# Agent holte die 277 KB grosse Strukturdatei bei jedem Sammellauf erneut.
#
# Fehlschlag heisst: Sperrfrist setzen, den bisherigen Inhalt aber BEHALTEN.
# Ein alter app_version-Wert ist wertvoll - aendert sich die Fassung waehrend
# der Sperrfrist, ist der Abruf danach sofort wieder faellig.
sub remember_identity {
    my ($cache, $msno, $ident, $now) = @_;
    if (ref($ident) eq 'HASH' && $ident->{ok}) {
        my %e = %$ident;
        # 'ok' ist die Auskunft ueber DIESEN Abruf, kein Inventarfeld - es
        # gehoert nicht in den Zwischenspeicher. Und ohne ident_retry_at,
        # weil eine etwaige Sperrfrist mit dem Erfolg erledigt ist.
        delete $e{ok};
        $cache->{$msno} = \%e;
        return 1;
    }
    my $e = ref($cache->{$msno}) eq 'HASH' ? $cache->{$msno} : {};
    $e->{ident_retry_at} = int($now) + IDENT_RETRY;
    $cache->{$msno} = $e;
    return 0;
}

# Ist der Geraetebaum (/data/status) faellig? Eigener Zeitpunkt
# (devtree_next) im selben Zwischenspeicher wie die Identitaet, aber
# UNABHAENGIG von ident_retry_at/app_version - die beiden Abrufe haben
# nichts miteinander zu tun ausser derselben Netzwerkverbindung. $interval
# kommt vom Server (Hauptsammeltakt), $every ist der Drosselfaktor (Vorgabe
# 3) - beide zusammen ergeben den tatsaechlichen Takt, exakt wie bei due()
# oben fuer den Sammellauf insgesamt.
sub devicetree_due {
    my ($cached, $now, $interval, $every) = @_;
    $interval = 300 if !$interval || $interval < 1;
    $every    = 3   if !$every    || $every < 1;
    my $next = ref($cached) eq 'HASH' ? $cached->{devtree_next} : undef;
    return 1 if !defined $next;
    return 1 if $next > $now + $interval * $every * 5;
    return $next <= $now ? 1 : 0;
}

# Traegt den naechsten Faelligkeitszeitpunkt ein - IMMER, unabhaengig davon,
# ob der Abruf gelang (dieselbe einfache Wiederholung wie beim Hauptintervall
# in due()/fm_collect.pl: ein Fehlschlag verzoegert den naechsten Versuch um
# ein volles Fenster, kein eigener Retry-Mechanismus fuer eine Tabelle, die
# nur der Uebersicht dient, keinem Alarm).
sub remember_devicetree {
    my ($cache, $msno, $now, $interval, $every) = @_;
    $interval = 300 if !$interval || $interval < 1;
    $every    = 3   if !$every    || $every < 1;
    my $e = ref($cache->{$msno}) eq 'HASH' ? $cache->{$msno} : {};
    $e->{devtree_next} = int($now) + $interval * $every;
    $cache->{$msno} = $e;
    return;
}

# Eine Miniserver-Runde: Metriken holen, Inventar bei Bedarf nachziehen,
# Datensatz bauen. Liefert (\%record, \@missing).
#
# Steht hier und nicht im Sammelskript, damit sie ohne Netz pruefbar bleibt -
# FM::Miniserver::collect/get/identity lassen sich im Test ersetzen.
#
# ZWEI PUNKTE, die den Aufbau bestimmen:
#
# 1. rt_ms misst NUR die Metrikabrufe (Abschlussfund 2). Der Server fuehrt
#    den Wert als ms_rt_ms in Metrics::HIST_KEYS und nennt ihn "die gemessene
#    Antwortzeit eines Miniservers". Lag der Inventarabruf mit im Fenster,
#    stand bei jedem Inventarwechsel ein um Groessenordnungen ueberhoehter
#    Ausreisser dauerhaft im vmax des Stundeneimers.
#
# 2. @missing geht NICHT in den Datensatz (Abschlussfund 7). Der Server liest
#    die Liste nirgends aus; sie mitzusenden waere Ballast, der so aussieht,
#    als wuerde er ausgewertet. Der Aufrufer protokolliert sie lokal - genau
#    wie die fehlenden LoxBerry-Metriken, die noch nie gesendet wurden.
sub miniserver_record {
    my ($ms, $msno, $metrics, $cache, $now, %opt) = @_;
    my $will_inventar = exists $opt{inventory} ? ($opt{inventory} ? 1 : 0) : 1;
    my $sagen = $opt{sagen} || sub { };
    $cache = {} if ref($cache) ne 'HASH';

    my $cached = ref($cache->{$msno}) eq 'HASH' ? $cache->{$msno} : {};
    my %rec = (msno => $msno + 0, v => {});
    my @missing;
    my $reachable;

    # fehlt: Zwischenspeicher der Werte, die dieser Miniserver nicht liefert
    # (msno => { schluessel => naechste_pruefung }). Der Aufrufer haelt ihn im
    # Zustand; fehlt er, wird nichts gemerkt.
    my $fehlt_alle = ref($opt{fehlt}) eq 'HASH' ? $opt{fehlt} : undef;
    my $fehlt = $fehlt_alle && ref($fehlt_alle->{$msno}) eq 'HASH' ? $fehlt_alle->{$msno} : {};
    my %skip = map { $_ => 1 } grep { $fehlt->{$_} > $now } keys %$fehlt;

    if ($metrics && @$metrics) {
        my $t0 = Time::HiRes::time();
        my ($values, $miss, $ok, $neu) = FM::Miniserver::collect(
            $ms, $metrics, device_monitor_uuid => $cached->{device_monitor_uuid},
            skip => \%skip, sagen => $sagen);
        $rec{rt_ms} = int((Time::HiRes::time() - $t0) * 1000);
        $rec{v}     = $values;
        @missing    = @$miss;
        $reachable  = $ok;

        if ($fehlt_alle) {
            my %neu = map { $_ => 1 } grep { !$NIE_MERKEN{$_} } @{ $neu || [] };
            for my $k (keys %$values) { delete $fehlt->{$k}; }
            for my $k (keys %neu)     { $fehlt->{$k} = int($now) + FEHLT_PRUEFUNG; }
            # Abgelaufene Eintraege, die nicht erneut fehlten, gehen raus.
            for my $k (keys %$fehlt)  { delete $fehlt->{$k} if $fehlt->{$k} <= $now && !$neu{$k}; }
            if (%$fehlt) { $fehlt_alle->{$msno} = $fehlt; }
            else         { delete $fehlt_alle->{$msno}; }
        }
    }

    if ($will_inventar) {
        # Die Strukturdatei ist 277 KB gross - sie wird nur geholt, wenn
        # LoxAPPversion3 sich geaendert hat. Diese Abfrage selbst kostet
        # nichts.
        my ($vok, $vbody) = FM::Miniserver::get(
            FM::Miniserver::base_url($ms), $ms->{Credentials_RAW},
            '/jdev/sps/LoxAPPversion3', $sagen);
        my $app_version = $vok ? FM::Miniserver::ll_value($vbody) : undef;
        $reachable = ($vok ? 1 : 0) if !defined $reachable;

        if (identity_due($cached, $app_version, $now)) {
            my $ident = FM::Miniserver::identity($ms, $app_version, $sagen);
            remember_identity($cache, $msno, $ident, $now);
            $cached = ref($cache->{$msno}) eq 'HASH' ? $cache->{$msno} : {};
        }
    }

    my $will_devtree = $opt{devicetree} ? 1 : 0;
    my $devtree_every = $opt{devicetree_every};
    if (FM::Miniserver::ist_gen1($cached->{mstype})) {
        my $iv = ($opt{devicetree_interval} && $opt{devicetree_interval} >= 1) ? $opt{devicetree_interval} : 300;
        my $min_every = int((DEVTREE_GEN1_MIN + $iv - 1) / $iv);
        $devtree_every = $min_every if !$devtree_every || $devtree_every < $min_every;
    }
    if ($will_devtree && devicetree_due($cached, $now, $opt{devicetree_interval}, $devtree_every)) {
        my $baum = FM::Miniserver::devicetree($ms, $sagen);
        remember_devicetree($cache, $msno, $now, $opt{devicetree_interval}, $devtree_every);
        if ($baum && $baum->{ok}) {
            $rec{devtree} = { tag => $baum->{tag}, attrs => $baum->{attrs}, children => $baum->{children} };
        }
    }

    $rec{reachable} = defined $reachable ? $reachable : 0;
    $rec{ident} = {
        name      => $cached->{name},
        serial    => $cached->{serial},
        mstype    => $cached->{mstype},
        firmware  => $cached->{firmware},
        project   => $cached->{project},
        controls  => $cached->{controls},
        location  => $cached->{location},
        latitude  => $cached->{latitude},
        longitude => $cached->{longitude},
    };
    return (\%rec, \@missing);
}

# Schwere-Zuordnung des MessageCenter, offiziell dokumentiert (LoxBerry-Wiki
# zum message-center-Plugin): 1 = Info, 2 = Warnung, >=3 = Fehler. Alles
# darunter (0, undef, kein Zahlenwert) gilt vorsichtshalber ebenfalls als
# 'info' - die Dokumentation kennt keinen Wert unter 1, ein unbekannter Wert
# soll nicht staerker wirken als noetig.
sub ms_message_sev {
    my ($severity) = @_;
    my $n = (defined $severity && $severity =~ /\A-?[0-9]+\z/) ? $severity + 0 : 0;
    return 'error' if $n >= 3;
    return 'warn'  if $n == 2;
    return 'info';
}

# Kurztext einer Systemmeldung fuer fm_event.msg (Events::add() kuerzt selbst
# auf 190 Zeichen, siehe dort - hier nur eine sinnvolle Reihenfolge). title
# ist die kurze Fehlerbezeichnung, affectedName das betroffene Geraet -
# beides zusammen ist die kompakteste, noch eindeutige Fassung. desc ist der
# ausfuehrliche Fliesstext (fuer TTS gedacht laut Plugin-Dokumentation) und
# dient nur als Rueckfall, wenn title fehlt.
sub ms_message_text {
    my ($entry) = @_;
    my $title    = $entry->{title};
    my $affected = $entry->{affectedName};
    if (defined $title && $title ne '') {
        return (defined $affected && $affected ne '') ? "$title: $affected" : $title;
    }
    my $desc = $entry->{desc};
    return (defined $desc && $desc ne '') ? $desc : 'Systemmeldung ohne Titel';
}

# Baut aus den rohen MessageCenter-Eintraegen eines Miniservers (siehe
# FM::Miniserver::messages()) die zu meldenden Ereignisse UND erkennt
# Erholung: ein entryUuid, der beim letzten Lauf noch da war und jetzt
# fehlt, ist vom Betreiber behoben worden (Nutzerwunsch, analog zum
# server-seitigen AlarmEvents-Muster).
#
# Reine Funktion, kein Netz - $entries kommt vom Aufrufer,
# $seen ist der gespeicherte Zustand fuer GENAU diesen Miniserver
# (entryUuid => {titel => '...'}) aus einem vorherigen Aufruf. $rooms ist
# die Raumnamen-Zuordnung aus FM::Miniserver::identity() (roomUuid => Name).
#
# @return (\@events, \%neuer_seen) - jedes Event ist {src=>SRC_NOK|SRC_OK,
# sev=>'error'|'warn'|'info', msg=>'...', room=>'...'|undef,
# detail=>'...'|undef}, in der Reihenfolge erst alle aktiven, dann alle
# behobenen.
#
# Aktiv (nok) und behoben (ok) unterscheidet ein FESTES Kennzeichen, die
# Quelle: SRC_NOK fuer eine aktive Meldung, SRC_OK fuer ihr Verschwinden.
# Die Erholung traegt unveraendert den zuletzt bekannten Titel - der Server
# ordnet sie darueber der Meldung zu, unabhaengig von der Sprache des
# Miniservers und ohne einen Textanhang auswerten zu muessen. Sie traegt
# bewusst kein room/detail - das Geraet ist aus der aktiven Liste
# verschwunden.
use constant SRC_NOK => 'ms_message';
use constant SRC_OK  => 'ms_message_ok';

sub ms_message_events {
    my ($entries, $seen, $rooms) = @_;
    $entries = [] if ref($entries) ne 'ARRAY';
    $seen    = {}  if ref($seen)    ne 'HASH';
    $rooms   = {}  if ref($rooms)  ne 'HASH';

    my @events;
    my %neu;
    for my $e (@$entries) {
        next if ref($e) ne 'HASH';
        my $uuid = $e->{entryUuid};
        next if !defined $uuid || $uuid eq '';
        my $titel = ms_message_text($e);
        $neu{$uuid} = { titel => $titel };
        my $room_uuid = $e->{roomUuid};
        my $room = (defined $room_uuid && exists $rooms->{$room_uuid}) ? $rooms->{$room_uuid} : undef;
        my $detail = (defined $e->{desc} && $e->{desc} ne '') ? $e->{desc} : undef;
        push @events, { src => SRC_NOK, sev => ms_message_sev($e->{severity}), msg => $titel,
                         room => $room, detail => $detail };
    }

    for my $uuid (sort keys %$seen) {
        next if exists $neu{$uuid};
        my $titel = (ref($seen->{$uuid}) eq 'HASH') ? $seen->{$uuid}{titel} : undef;
        # Ohne gespeicherten Titel (Zustand aus einer frueheren Fassung)
        # derselbe Rueckfall wie ms_message_text() - so passt die Erholung
        # zur Meldung, die unter diesem Text gemeldet wurde.
        my $msg = (defined $titel && $titel ne '') ? $titel : ms_message_text({});
        push @events, { src => SRC_OK, sev => 'info', msg => $msg, room => undef, detail => undef };
    }

    return (\@events, \%neu);
}

sub build_record {
    my ($now, $lb, $ms, $lb_name, $lb_version, $lb_id) = @_;
    my %rec = (
        ts => $now + 0,
        lb => ($lb && ref($lb) eq 'HASH' ? $lb : {}),
    );
    # "ms" ist die vollstaendige Liste der Miniserver dieses Gateways - der
    # Server liest daraus, welche es fuehrt (mehrere Gateways je Standort).
    # Ohne Liste (Sammeln abgeschaltet, $ms undef) fehlt der Schluessel, statt
    # als leere Liste "fuehrt keinen" zu behaupten.
    $rec{ms} = $ms if ref($ms) eq 'ARRAY';
    # lb_name/lb_version/lb_id gehen NICHT in %lb (die Metrik-Werte, alle
    # numerisch und ueber Metrics::ingest() in fm_metric_live/hist
    # verdichtet) - das sind Identitaetsfelder, keine Kennzahlen, und
    # brauchen keine Historie. Bewusst OHNE Zwischenspeicher (anders als die
    # Miniserver-Identitaet, siehe identity_due()): das Lesen ist ein blosser
    # Dateizugriff (general.json bzw. loxberryid.cfg), kein Netzwerk-
    # Roundtrip zu einem Miniserver - eine Aenderung soll beim naechsten
    # Sammellauf ankommen, nicht erst nach einer eigenen Pruefung auf
    # Aenderung.
    $rec{lb_name}    = $lb_name    if defined $lb_name    && $lb_name    ne '';
    $rec{lb_version} = $lb_version if defined $lb_version && $lb_version ne '';
    # Die LoxBerry-ID gilt beim Server nur mit 12 Zeichen - eindeutig genug,
    # und die volle ID aus loxberryid.cfg ist zu lang fuer jede Tabelle.
    $rec{lb_id}      = substr($lb_id, 0, 12) if defined $lb_id && $lb_id ne '';
    return \%rec;
}

1;
