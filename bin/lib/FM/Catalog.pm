package FM::Catalog;

# Was gesammelt wird - und wie die Antwort zu lesen ist.
#
# Bewusst reine Datenstruktur: kein Netz, kein Dateisystem, kein Zustand. Die
# Auswahl kommt spaeter vom Server im Sollzustand, und dann muss sich pruefen
# lassen, dass genau die gewuenschten Metriken herauskommen.
#
# Felder je Eintrag:
#   key      Name in der Datenbank. Ohne Host und ohne Miniservernummer - die
#            sind Tags, keine Namensbestandteile.
#   path     Miniserver: der HTTP-Endpunkt. LoxBerry: der Pfad in der
#            Linfo-Struktur als Arrayref.
#   pick     wie die Antwort zu lesen ist, siehe FM::Miniserver bzw. FM::Linfo
#   group    nur fuer die Anzeige
#   hist     1 = geht zusaetzlich in die Historie, 0 = nur Live-Stand
#   default  1 = wird ohne ausdrueckliche Auswahl gesammelt
#
# Die Historie-Auswahl folgt der Spec: CPU, Heap, Temperatur, RAM, Disk,
# Bus-Fehler. Die LAN-Zaehler sind reine Betriebszahlen, die niemand ueber
# Monate zurueckverfolgt - sie bleiben live.
#
# WICHTIG: Das Feld 'hist' ist Dokumentation, keine Steuerung. Welche Metriken
# tatsaechlich in die Historie geschrieben werden, entscheidet der Server ueber
# Metrics::HIST_KEYS. Das ist Sicherheit: Sonst wuerde ein aelterer oder
# manipulierter Agent ueber seinen eigenen Speicherbedarf in der Datenbank
# entscheiden.
#
# Dokumentation heisst aber nicht "darf falsch sein": 'hist' hier und
# Metrics::HIST_KEYS dort werden deckungsgleich gehalten, sonst begruendet der
# Katalog eine Verdichtung, die nie stattfindet. Eine Ausnahme gibt es, und
# nur eine: 'ms_rt_ms' steht in HIST_KEYS, hat hier aber bewusst KEINEN
# Eintrag - es wird nicht abgerufen, sondern vom Sammler selbst gemessen
# (rt_ms je Miniserver) und ist deshalb keine Katalogmetrik.

use strict;
use warnings;

my @MINISERVER = (
    # SYSTEM
    { key => 'sys_cpu',          path => '/jdev/sys/cpu',         pick => 'number',    group => 'SYSTEM', hist => 1, default => 1 },
    # Hiess bis 2026-09-09 'sys_heap_free' mit pick 'heapfree' - Gemessen an
    # einem echten Gen-2-Miniserver (siehe FM::Miniserver::parse_value): die
    # erste Zahl in "belegt/gesamt" ist der BELEGTE Anteil, nicht der freie.
    # Die alte Bezeichnung drehte die Speicher-Prozent-Kachel der Uebersicht
    # um (100 % minus dem tatsaechlichen Wert). Historische Werte unter dem
    # alten Schluessel 'sys_heap_free' waren dadurch ohnehin falsch beschriftet
    # und werden nicht migriert - derselbe Umgang wie bei ms_rt_ms.
    { key => 'sys_heap_used',    path => '/jdev/sys/heap',        pick => 'heapused',  group => 'SYSTEM', hist => 1, default => 1 },
    # Vorgabe seit 2026-09-09 (vorher Opt-in ohne Oberflaeche, siehe
    # sys_temperature oben): ohne ihn bliebe die Speicher-Prozent-Kachel der
    # Uebersicht (Nutzerwunsch) leer, weil sys_heap_used allein keinen
    # Prozentwert ergibt. hist => 0 bleibt bewusst so: der Live-Wert reicht
    # fuer die Kachel, eine eigene Historie fuer den rohen Gesamtwert
    # (der sich praktisch nie aendert) waere reiner Platzverbrauch.
    { key => 'sys_heap_total',   path => '/jdev/sys/heap',        pick => 'heaptotal', group => 'SYSTEM', hist => 0, default => 1 },
    # Seit 2026-09-28 default => 0, ebenso sps_*, bus_packets*, lan_* und
    # device_monitor unten: die WebUI zeigt diese Werte nirgends an (weder als
    # Live-Wert noch im Chart), jeder Abruf kostet den Miniserver aber
    # Rechenzeit - der Gen 1 (400-MHz-ARM926, 64 MiB) steht ohnehin im Mittel
    # bei 65 % Auslastung. Wer einen Wert braucht, nimmt ihn mit einer
    # Anzeige wieder auf (default => 1) oder waehlt ihn ueber
    # telemetry.miniserver aus.
    { key => 'sys_numtasks',     path => '/jdev/sys/numtasks',    pick => 'number',    group => 'SYSTEM', hist => 0, default => 0 },
    # Dieser Endpunkt war bei der Messung am 2026-08-25 nicht dabei, sein
    # Verhalten ist also unverifiziert. Nur auf ausdruckswunsch.
    { key => 'sys_check',        path => '/jdev/sys/check',       pick => 'number',    group => 'SYSTEM', hist => 0, default => 0 },
    # Gemessen 2026-09-09 an einem echten Gen-2-Miniserver: der Endpunkt
    # antwortet, nur nicht im ueblichen LL-JSON (siehe FM::Miniserver-
    # Modulkommentar und dessen parse_value()). Die fruehere Annahme "auf
    # Gen 2 antwortet er nicht" war falsch verallgemeinert - deshalb jetzt
    # Vorgabe statt Opt-in, sonst bliebe die Uebersicht-Kachel fuer die
    # Temperatur (Nutzerwunsch) bei praktisch jedem Standort leer.
    { key => 'sys_temperature',  path => '/jdev/sys/temperature', pick => 'tempcpu',   group => 'SYSTEM', hist => 1, default => 1 },
    # Die Spec nennt fuer die Historie "Temperatur" - die STM32-Temperatur
    # gehoert genauso dazu wie die der CPU. Beide stehen im selben Rohtext,
    # kosten also keinen zusaetzlichen Abruf - nur eine zweite Kennzahl in
    # fm_metric_hist. Fuer die Uebersicht-Kachel gilt trotzdem: sys_temperature
    # (Haupt-CPU) hat Vorrang, sys_temperature_stm32 ist der Rueckfall, wenn
    # ein Geraet nur diese meldet (site.php/miniserver.php entscheiden das).
    { key => 'sys_temperature_stm32', path => '/jdev/sys/temperature', pick => 'tempstm32', group => 'SYSTEM', hist => 1, default => 1 },

    # SPS
    # sps_frequency zeigt am Gen 1 auch bei 100 % CPU "Running 100/sec" - als
    # Ueberlastanzeige taugt der Wert nicht (gemessen 2026-09-28).
    { key => 'sps_state',        path => '/jdev/sps/state',       pick => 'number',    group => 'SPS',    hist => 0, default => 0 },
    { key => 'sps_frequency',    path => '/jdev/sps/status',      pick => 'spsfreq',   group => 'SPS',    hist => 0, default => 0 },

    # BUS - die Fehlerzaehler sind das Fruehwarnsystem der Anlage
    { key => 'bus_packetssent',     path => '/jdev/bus/packetssent',     pick => 'number', group => 'BUS', hist => 0, default => 0 },
    { key => 'bus_packetsreceived', path => '/jdev/bus/packetsreceived', pick => 'number', group => 'BUS', hist => 0, default => 0 },
    { key => 'bus_receiveerrors',   path => '/jdev/bus/receiveerrors',   pick => 'number', group => 'BUS', hist => 1, default => 1 },
    { key => 'bus_frameerrors',     path => '/jdev/bus/frameerrors',     pick => 'number', group => 'BUS', hist => 1, default => 1 },
    { key => 'bus_overruns',        path => '/jdev/bus/overruns',        pick => 'number', group => 'BUS', hist => 1, default => 1 },
    { key => 'bus_parityerrors',    path => '/jdev/bus/parityerrors',    pick => 'number', group => 'BUS', hist => 1, default => 1 },

    # LAN - nur live
    { key => 'lan_txp', path => '/jdev/lan/txp', pick => 'number', group => 'LAN', hist => 0, default => 0 },
    { key => 'lan_txe', path => '/jdev/lan/txe', pick => 'number', group => 'LAN', hist => 0, default => 0 },
    { key => 'lan_txc', path => '/jdev/lan/txc', pick => 'number', group => 'LAN', hist => 0, default => 0 },
    { key => 'lan_exh', path => '/jdev/lan/exh', pick => 'number', group => 'LAN', hist => 0, default => 0 },
    { key => 'lan_txu', path => '/jdev/lan/txu', pick => 'number', group => 'LAN', hist => 0, default => 0 },
    { key => 'lan_rxp', path => '/jdev/lan/rxp', pick => 'number', group => 'LAN', hist => 0, default => 0 },
    { key => 'lan_eof', path => '/jdev/lan/eof', pick => 'number', group => 'LAN', hist => 0, default => 0 },
    { key => 'lan_rxo', path => '/jdev/lan/rxo', pick => 'number', group => 'LAN', hist => 0, default => 0 },
    { key => 'lan_nob', path => '/jdev/lan/nob', pick => 'number', group => 'LAN', hist => 0, default => 0 },

    # Geraeteueberwachung: die UUID steht in msInfo.deviceMonitor, der Wert
    # wird ueber /jdev/sps/io/<uuid>/all geholt. Der Sammler setzt den Pfad
    # deshalb zur Laufzeit ein - hier steht nur der Platzhalter.
    # Seit 2026-09-28 default => 0: die WebUI zeigt den Wert nirgends an, der
    # Geraetestatus kommt aus dem Geraetebaum (/data/status).
    { key => 'device_monitor', path => 'DEVICEMONITOR', pick => 'number', group => 'SYSTEM', hist => 1, default => 0 },
);

my @LOXBERRY = (
    { key => 'lb_load_1',            path => ['Load', 'now'],                              pick => 'number',  group => 'SYSTEM', hist => 1, default => 1 },
    { key => 'lb_load_5',            path => ['Load', '5min'],                             pick => 'number',  group => 'SYSTEM', hist => 0, default => 1 },
    { key => 'lb_load_15',           path => ['Load', '15min'],                            pick => 'number',  group => 'SYSTEM', hist => 0, default => 1 },
    { key => 'lb_cpu_usage',         path => ['cpuUsage'],                                 pick => 'number',  group => 'SYSTEM', hist => 1, default => 1 },
    # 'UpTime' ist bei der Messung am 2026-08-26 ein Hash
    # ({bootedTimestamp, text}), keine Zahl - der Eintrag zeigt deshalb NICHT
    # auf 'UpTime' selbst, sondern auf 'UpTime.bootedTimestamp'. Das ist ein
    # Boot-Zeitstempel, keine Laufzeit - deshalb 'lb_booted', nicht
    # 'lb_uptime'. Der Zeitstempel ist auch der stabilere Wert: er bleibt
    # zwischen zwei Neustarts KONSTANT, waehrend eine mitlaufende Uptime bei
    # jeder Messung eine andere Zahl liefert. Eine Aenderung ist genau das
    # Ereignis, das man sehen will - "die Maschine wurde neu gestartet".
    #
    # hist => 0, weil der Server ihn nicht in Metrics::HIST_KEYS fuehrt: der
    # Live-Stand zeigt den Neustart ohnehin, und ein Min/Max/Summe-Eimer ueber
    # einem Zeitstempel hat keine sinnvolle Aussage. Frueher stand hier
    # hist => 1 mit einer Begruendung, warum sich der Wert "praechtig
    # verdichtet" - verdichtet wurde er nie.
    { key => 'lb_booted',            path => ['UpTime', 'bootedTimestamp'],                pick => 'number',  group => 'SYSTEM', hist => 0, default => 1 },
    { key => 'lb_ram_total',         path => ['RAM', 'total'],                             pick => 'number',  group => 'RAM',    hist => 0, default => 0 },
    { key => 'lb_ram_free',          path => ['RAM', 'free'],                              pick => 'number',  group => 'RAM',    hist => 1, default => 1 },
    { key => 'lb_ram_used_percent',  path => ['RAM'],                                      pick => 'usedpct', group => 'RAM',    hist => 1, default => 1 },
    { key => 'lb_swap_used_percent', path => ['RAM'],                                      pick => 'swappct', group => 'RAM',    hist => 1, default => 1 },
    { key => 'lb_proc_total',        path => ['processStats', 'proc_total'],               pick => 'number',  group => 'PROC',   hist => 0, default => 1 },
    { key => 'lb_proc_zombie',       path => ['processStats', 'totals', 'zombie'],         pick => 'number',  group => 'PROC',   hist => 1, default => 1 },
    { key => 'lb_disk_root_percent', path => ['/'],                                        pick => 'mountpct',group => 'DISK',   hist => 1, default => 1 },
    # Nur auf einem Raspberry/Einplatinenrechner mit Board-Sensor vorhanden
    # (Linfo-Einstellung 'thermal_zone', in dessen config.inc.php per
    # Vorgabe an) - auf einer VM liefert FM::Linfo::parse_value() hierfuer
    # verlaesslich undef (leere 'Temps'-Liste), siehe dortigen Kommentar zu
    # 'firsttemp'. Gemessen an zwei echten Geraeten 2026-09-18: VM (leer)
    # und Raspberry Pi (ein Eintrag "cpu-thermal").
    { key => 'lb_temp_cpu',          path => ['Temps'],                                    pick => 'firsttemp', group => 'SYSTEM', hist => 1, default => 1 },
);

sub miniserver_all { return map { { %$_ } } @MINISERVER; }
sub loxberry_all {
    return map {
        my %e = %$_;
        # Der Pfad ist ein Arrayref. Eine flache Kopie wuerde ihn TEILEN -
        # eine Aenderung am Rueckgabewert beschaedigte dann den Katalog fuer
        # jeden spaeteren Aufruf im selben Prozess.
        $e{path} = [ @{ $_->{path} } ] if ref($_->{path}) eq 'ARRAY';
        \%e;
    } @LOXBERRY;
}

# NICHT GESETZT ist etwas anderes als AUSDRUECKLICH LEER.
#
#   undef / kein Arrayref  ->  die Vorgabemetriken (der Standort hat nichts
#                              zu dieser Kategorie gesagt)
#   []                     ->  NICHTS (der Standort hat die Kategorie
#                              ausdruecklich abgeschaltet)
#
# Das ist genau die Konvention, die der Server in Metrics::histKeysFor()
# schon verwendet: eine leere Liste ist dort eine gueltige, bewusste Angabe
# und schaltet die Historie ab. Zwei entgegengesetzte Konventionen fuer
# dieselbe Sache in einem Subsystem waeren eine Falle.
#
# Erst damit ist Spec 5.3 "vier Kategorien, jede einzeln abschaltbar"
# tatsaechlich gebaut: telemetry.loxberry = [] schaltet die
# LoxBerry-Telemetrie ab, telemetry.miniserver = [] die Miniserver-Telemetrie
# (und mit ihr die Geraeteueberwachung, die als Metrik 'device_monitor'
# darin steckt; sie laesst sich auch einzeln weglassen, indem der Schluessel
# in der Liste fehlt). Das Anlagen-Inventar haengt an telemetry.inventory,
# siehe fm_collect.pl.
#
# Unbekannte Schluessel werden stillschweigend verworfen: der Server kann
# eine neuere Fassung des Katalogs meinen als der Agent kennt, und daran soll
# der Sammler nicht scheitern.
sub select {
    my ($all, $wanted) = @_;
    if (!defined $wanted || ref($wanted) ne 'ARRAY') {
        return [ grep { $_->{default} } @$all ];
    }
    return [] if !@$wanted;
    my %want = map { defined $_ ? ($_ => 1) : () } @$wanted;
    return [ grep { $want{ $_->{key} } } @$all ];
}

1;
