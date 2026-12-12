#!/usr/bin/env bash
# Sichert die Konfiguration des Standorts vor einem Plugin-Upgrade.
#
# purge_installation() loescht config/plugins/<folder>/ bei JEDEM Upgrade
# vollstaendig. Was hier nicht gerettet wird, ist danach weg.
#
# Der Tempordner ueberlebt purge_installation() - verifiziert an
# sbin/plugininstall.pl:857. Zurueckgespielt wird in postupgrade.sh.
#
# Aufruf durch plugininstall.pl:
#   $1=Tempdatei $2=Pluginname $3=Pluginordner $4=Version
#   $5=LoxBerry-Basis $6=Tempordner
#
# ALLES RETTEN, NICHT EINE NAMENSLISTE PFLEGEN.
#
# Hier stand einmal eine Positivliste: site.key, tunnel.key, agent.json. Als
# plugin.json dazukam - die Einstellungen des Betreibers - hat niemand die
# Liste nachgezogen. Ein Upgrade hat daraufhin die freigeschaltete Fernwartung
# stillschweigend abgeschaltet: Das Passwort war noch da (tunnel.key stand auf
# der Liste), die Freigabe nicht. Wer nicht nachsieht, haelt sein Geraet fuer
# erreichbar und es ist zu.
#
# Eine Liste, die bei jeder neuen Datei erweitert werden muss, wird irgendwann
# vergessen - und der Verlust faellt erst Wochen spaeter auf. Deshalb jetzt
# umgekehrt: Alles wandert mit, ausser dem, was ausdruecklich nicht soll.
#
# NICHT gerettet werden nur:
#   *.lock         Sperrdateien; sie sind leer und entstehen neu. Eine
#                  mitgereiste Sperre aus einem abgebrochenen Lauf wuerde den
#                  naechsten blockieren.
#   pin.session    Der Freigabeschein der SecurePIN. Er ist an eine Sitzung
#                  gebunden und soll ein Upgrade nicht ueberdauern.
#
# Alles andere kommt mit - auch spool.jsonl mit den gesammelten, noch nicht
# uebertragenen Messwerten, und auch Dateien, die es heute noch nicht gibt.
#
# Bei einer Erstinstallation gibt es das Verzeichnis noch nicht. Kein
# Fehlerfall, deshalb 2>/dev/null und Exitcode 0. Nur eine Kopie, die nicht
# stimmt, ist ein Fehler - dann Exitcode 2 (siehe unten).

pfolder="$3"
lbhomedir="$5"
tempfolder="$6"

quelle="$lbhomedir/config/plugins/$pfolder"

# EIN EIGENES UNTERVERZEICHNIS, NICHT DER TEMPORDNER SELBST. Der Tempordner
# ist das entpackte Archiv - dort liegen plugin.cfg, bin/, templates/ und
# diese Skripte. Wer die Sicherung dort ablegt und in postupgrade.sh alles
# zurueckspielt, kopiert das halbe Archiv in das Konfigurationsverzeichnis.
sicherung="$tempfolder/.fm-config"
mkdir -p "$sicherung" 2>/dev/null

if [ -d "$quelle" ]; then
    for datei in "$quelle"/* "$quelle"/.[!.]*; do
        [ -f "$datei" ] || continue
        name=$(basename "$datei")
        case "$name" in
            *.lock|pin.session) continue ;;
        esac
        # -p erhaelt Rechte und Zeitstempel. Ohne das bekaeme site.key die
        # umask des Installers und laege danach fuer alle lesbar da.
        cp -p "$datei" "$sicherung/" 2>/dev/null
        # DIE KOPIE MUSS STIMMEN, SONST GEHT DAS UPGRADE NICHT WEITER.
        #
        # Auf einer vollen Platte legt cp die Zieldatei leer an und meldet den
        # Fehler nur an das (hier weggeworfene) stderr. Der Installer loescht
        # danach das Original - Standortschluessel und Anmeldung waeren
        # unwiederbringlich weg, und das Plugin meldete sich einfach nicht mehr
        # (2026-09-19 auf der Testmaschine so passiert, "No space left on
        # device"). Exitcode 2 bricht plugininstall.pl VOR dem Loeschen der
        # alten Installation ab - dort verlaeuft nur Exitcode 1 weiter.
        if ! cmp -s "$datei" "$sicherung/$name"; then
            echo "SmartFleet: Sicherung von $name fehlgeschlagen (Platte voll?) - Upgrade abgebrochen, die bestehende Installation bleibt unangetastet." >&2
            exit 2
        fi
    done
fi

exit 0
