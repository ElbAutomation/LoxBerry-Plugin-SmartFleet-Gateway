package FM::Backup::Catalog;

# Welche Dateien eines Miniservers gehoeren in ein Backup?
#
# Die Regeln sind am 2026-08-26 an einem echten Abzug von Loxone Config
# abgeglichen worden, nicht geraten: alle 128 Dateien der "Systemdaten"
# liegen pfadgleich auf dem Geraet. Ausgeschlossen wird genau das
# Geraetegenerische - was bei Loxone erneut zu bekommen und ueber alle
# Miniserver derselben Fassung identisch ist.
#
# Gemessene Groessen desselben Geraets:
#   Systemdaten   10,59 MB   128 Dateien   (immer)
#   Statistiken  129,96 MB  4216 Dateien   (waehlbar)
#   Logdateien    28,95 MB   137 Dateien   (waehlbar)
#
# Die Statistiken sind BAUSTEINSTATISTIKEN - Verlaufsdaten der
# Loxone-Bausteine und damit echte Kundendaten. Sie haben mit der
# Systemtelemetrie aus Subsystem 2 (CPU, Heap, Bus-Fehler) nichts zu tun;
# das eine ersetzt das andere nicht.

use strict;
use warnings;

use constant DEFAULT_SCOPE => { system => 1, stats => 0, logs => 0 };

# Systemdaten sind nicht abwaehlbar. Ein Umfang, der nichts enthaelt, ist
# ein Konfigurationsirrtum - und ein leeres Backup zu erzeugen waere die
# schlechteste Antwort darauf.
sub scope_dirs {
    my ($scope) = @_;
    $scope = {} if !$scope || ref($scope) ne 'HASH';

    my @dirs = ('/prog', '/sys', '/user', '/web');
    push @dirs, '/stats' if $scope->{stats};
    push @dirs, '/log'   if $scope->{logs};

    my @sortiert = sort @dirs;
    return \@sortiert;
}

# Gehoert dieser Pfad NICHT ins Backup?
#
# Ein VERZEICHNIS, das ganz ausgeschlossen ist, wird mit (?:/|$) erfasst -
# also samt seinem eigenen Eintrag, nicht nur seinen Kindern. walk() prueft
# den Verzeichniseintrag, bevor es hineinsteigt; ohne das $-Ende betritt es
# ein Verzeichnis, dessen Inhalt es anschliessend restlos verwirft.
#
# Das ist nicht nur ein ueberfluessiger Abruf: Laesst sich so ein
# Verzeichnis auf einer anderen Anlage nicht auflisten - andere Firmware,
# andere Rechte -, bricht walk() den GANZEN Rundlauf ab und das Backup
# enthaelt einen Bruchteil der Dateien. Genau so ist es bei /sys/internal
# passiert. Was wir ohnehin nicht wollen, betreten wir gar nicht erst.
#
# Ausnahme mit Absicht: /sys/addonData wird betreten, dessen Inhalt gehoert
# ins Backup. Das Muster ^/sys/addons(?:/|$) trifft es nicht - nach
# "addons" folgt dort ein "D".
sub excluded {
    my ($pfad) = @_;
    return 1 if !defined $pfad || $pfad eq '';

    # Programmvorlagen - bei jedem Miniserver dieselben.
    return 1 if $pfad =~ m{^/prog/Default[^/]*\.Loxone$};

    # ACHTUNG: /sys/addons sind die Binaerdateien der Erweiterungen (87 MB
    # auf der Messanlage) und fliegen raus. /sys/addonData ist deren
    # KONFIGURATION samt kvStore und bleibt drin. Ein Filter auf
    # "^/sys/addons" erwischt beides und verliert still die
    # Addon-Einstellungen der Anlage - das faellt erst beim Restore auf.
    return 1 if $pfad =~ m{^/sys/addons(?:/|$)};

    # /sys/rem sind LAUFZEITDATEN, keine Konfiguration: 197 umlaufende
    # Dateien, die staendig neu geschrieben werden. Gemessen am 2026-08-26:
    # rem1098.xml schrumpfte binnen einer Stunde von 20369 auf 18797 Byte.
    #
    # Sie mitzusichern kostet nicht nur 8,4 MB je Generation - es macht
    # ausserdem die Aenderungserkennung wertlos: der Fingerabdruck aendert
    # sich bei JEDEM Lauf, "nur bei Aenderung uebertragen" traefe nie zu,
    # und jedes planmaessige Backup luede das volle Paket erneut hoch.
    #
    # Loxone Config sichert drei davon (rem16, rem116, rem1098) - bei
    # rotierenden Dateien ist eine Kopie ohnehin sofort veraltet.
    return 1 if $pfad =~ m{^/sys/rem(?:/|$)};

    # /sys/remoteconnect enthaelt den privaten SSH-Schluessel fuer Loxone
    # Remote Connect. Loxone Config sichert ihn NICHT - anders als
    # tokens.xml, das es mitnimmt. Diesem Urteil folgen wir: der Schluessel
    # hat in einer Zweitkopie auf fremdem Webspace nichts zu suchen.
    return 1 if $pfad =~ m{^/sys/remoteconnect(?:/|$)};

    # Ebenfalls von Loxone nicht gesichert: ein Geheimnis, das seinen
    # Inhalt im Namen traegt, und die mit der Firmware ausgelieferten
    # Kataloge (Addon-Verzeichnis, Bedienoberflaechen-Beschreibungen).
    return 1 if $pfad eq '/sys/Secret.txt';
    return 1 if $pfad eq '/sys/Sizes.bin';
    return 1 if $pfad eq '/sys/UpdateInfo.xml';
    return 1 if $pfad eq '/sys/addons.json';
    return 1 if $pfad eq '/sys/links.txt';
    return 1 if $pfad eq '/sys/monitor.json';
    return 1 if $pfad =~ m{^/sys/ap_(control|sections)[^/]*\.json$};

    # /sys/internal laesst sich am Geraet gar nicht auflisten - fuenf von
    # fuenf Versuchen mit HTTP::Tiny liefern ok=0. Es stand deshalb schon in
    # der urspruenglichen Ausschlussliste der Spec, ist aber beim Ableiten
    # der Regeln aus einem echten Geraeteabzug verlorengegangen: das
    # Erkundungsskript nutzte curl, und "curl -s" meldet Exitcode 0 auch bei
    # HTTP 404 - der leere Rumpf sah wie ein leeres Verzeichnis aus. Ein
    # Verzeichnis, das man nicht lesen kann, ist fuer eine rein beobachtende
    # Ableitung unsichtbar.
    #
    # ANDERS ALS /sys/rem und /sys/remoteconnect oben: jene SIND listbar,
    # walk() steigt dort erfolgreich ein und filtert die Kindpfade ueber das
    # abschliessende "/". /sys/internal dagegen ist selbst nicht listbar -
    # deshalb muss schon der Verzeichniseintrag OHNE Schraegstrich (also
    # "/sys/internal" selbst) hier ausgeschlossen werden, sonst versucht
    # walk() trotzdem hineinzusteigen und bricht am fehlgeschlagenen
    # Auflisten ab.
    return 1 if $pfad =~ m{^/sys/internal(?:/|$)};

    # /sys/tokens.xml liefert der Miniserver ueber fsget NICHT: gemessen am
    # 2026-08-26 antwortet /dev/fsget/sys/tokens.xml mit HTTP 403, waehrend
    # fslist die Datei mit 222871 Byte auffuehrt. Alle uebrigen 124 Dateien
    # kommen mit 200.
    #
    # Das ist keine Entscheidung von uns, sondern eine Sperre des Geraets.
    # Loxone Config hat die Datei in seinem Backup - es kommt also auf einem
    # anderen Weg an sie heran als ueber fslist/fsget. Genau deshalb schliesst
    # miniserverbackup-ng sie seit jeher aus; die Liste dort war richtig, und
    # sie ohne Pruefung zu "korrigieren" war der Fehler.
    #
    # Ohne diesen Ausschluss scheitert JEDES Backup: der Laeufer bricht bei
    # einer nicht holbaren Datei ab, statt ein unvollstaendiges Paket zu
    # erzeugen.
    #
    # /sys/cert/recovery.key kommt dagegen mit 200 und bleibt drin.
    return 1 if $pfad eq '/sys/tokens.xml';

    return 1 if $pfad =~ m{^/sys/sys_[^/]*\.zip$};        # Sprachpakete
    return 1 if $pfad =~ m{^/sys/licenses[^/]*\.txt$};    # Lizenztexte
    return 1 if $pfad eq '/sys/timezones.txt';
    return 1 if $pfad eq '/sys/times.bin';
    return 1 if $pfad eq '/sys/trusts/trusts.json';

    # Weboberflaeche und statische Beigaben.
    return 1 if $pfad eq '/web/commonv2.agz';
    return 1 if $pfad eq '/web/robots.txt';
    return 1 if $pfad eq '/web/data/weatheru.bin';
    return 1 if $pfad =~ m{^/web/stats(?:/|$)};

    return 0;
}

1;
