#!/usr/bin/env bash
# Spielt zurueck, was preupgrade.sh gesichert hat.
#
# Aufruf durch plugininstall.pl:
#   $1=Tempdatei $2=Pluginname $3=Pluginordner $4=Version
#   $5=LoxBerry-Basis $6=Tempordner
#
# WAS AUS DEM TEMPORDNER KOMMT, GEWINNT. Es ist die Konfiguration dieser
# Installation; eine gleichnamige Datei aus dem neuen Archiv waere eine
# Vorgabe, die den eingestellten Zustand ueberschriebe. Das Archiv bringt
# heute keine solche Datei mit - falls doch einmal, ist der bestehende Stand
# der richtige.
#
# Gesichert wurde alles ausser Sperrdateien und dem PIN-Freigabeschein; die
# Begruendung steht in preupgrade.sh.
#
# Wurde nichts gesichert (Erstinstallation), liegt im Tempordner nichts -
# kein Fehlerfall, deshalb 2>/dev/null und ein Exitcode von 0 in jedem Fall.

pfolder="$3"
lbhomedir="$5"
tempfolder="$6"

ziel="$lbhomedir/config/plugins/$pfolder"

# Das Zielverzeichnis legt der Installer normalerweise schon in der Stufe
# "Dateien kopieren" an (make_path in plugininstall.pl, vor postupgrade.sh).
# Das mkdir -p hier ist die defensive Zweitsicherung.
mkdir -p "$ziel" 2>/dev/null

# Rechte ausdruecklich, nicht der umask ueberlassen. Gemessen auf der Box:
# mkdir erzeugt bei umask 0022 ein 755, bei 0002 ein 775, bei 0000 aber ein
# 777 - ein weltschreibbares Verzeichnis. Die Schluesseldateien darin liegen
# zwar mit 600, aber das schuetzt nur ihren INHALT: In einem 777-Verzeichnis
# kann ein fremder Nutzer sie loeschen und durch eigene ersetzen.
chmod 0775 "$ziel" 2>/dev/null

# Nur aus dem eigenen Unterverzeichnis, nie aus dem Tempordner selbst:
# Der ist das entpackte Archiv.
sicherung="$tempfolder/.fm-config"

if [ -d "$sicherung" ]; then
    for datei in "$sicherung"/* "$sicherung"/.[!.]*; do
        [ -f "$datei" ] || continue
        # -p erhaelt Rechte und Zeitstempel: site.key und tunnel.key liegen
        # mit 0600 und muessen so bleiben.
        cp -p "$datei" "$ziel/" 2>/dev/null
    done
fi

exit 0
