package FM::Restore;

# Ein LoxBerry-Eigenbackup wieder einspielen (siehe FM::Backup::Pack fuer
# die Erzeugung in fm_backup.pl).
#
# ERST PRUEFEN, DANN AENDERN: Bis zur erfolgreichen Manifest-Pruefung wird
# am Zielsystem NICHTS angefasst - ein fremdes oder kaputtes Archiv darf das
# bestehende Konfigurationsverzeichnis nicht antasten.
#
# Kein automatisches Vorher-Backup (Nutzerentscheidung) und keine
# Signaturpruefung des Archivs - Restore ist ein lokaler, SecurePIN-
# geschuetzter Vorgang auf dem Geraet selbst, keine Fernoperation.

use strict;
use warnings;
use File::Spec;
use File::Temp qw(tempdir);
use JSON::PP;
use FM::Backup::Pack;

# $passwort ist seit 2026-09-18 Teil des Aufrufs: Das LoxBerry-Eigenbackup
# ist seither verschluesselt (fm_backup.pl, msno=0). Der Betreiber tippt es
# im Reiter "Wiederherstellung" von Hand ein - es wird NICHT vorbelegt: Wer
# ein Backup auf ein ERSATZGERAET einspielt (genau das Hauptszenario), hat
# dort kein Miniserver-Passwort zum Vorbelegen, und eine Vorbelegung auf dem
# Originalgeraet waere eine Anzeige des Miniserver-Passworts im Klartext.
#
# Undef gilt als leerer String. Ein leeres -p ist beim ENTPACKEN harmlos,
# auch auf einem unverschluesselten Archiv (gemessen: rc 0, Inhalt da) - der
# Aufruf unten kann das Passwort deshalb bedingungslos mitgeben, ohne vorher
# zu wissen, ob das Archiv verschluesselt ist.
sub einspielen {
    my ($configdir, $rt, $archiv_pfad, $passwort) = @_;
    $passwort = '' if !defined $passwort;

    return { ok => 0, grund => 'kein_7z' } if !FM::Backup::Pack::have_7z();
    return { ok => 0, grund => 'keine_datei' }
        if !defined $archiv_pfad || !-f $archiv_pfad;

    my $auspack = eval { tempdir(CLEANUP => 1) };
    return { ok => 0, grund => 'temp_fehlgeschlagen' } if !$auspack;

    # STDIN MUSS von /dev/null kommen. Gemessen: Ohne Passwort (oder mit
    # einem falschen) gegen ein verschluesseltes Archiv fragt "7z x"
    # INTERAKTIV nach einem Passwort. In einem CGI-Aufruf gibt es kein
    # Terminal - dann haengt der Aufruf, bis ihn jemand von aussen abschiesst,
    # und der Webserver liefert nie eine Antwort. Ein blockierter Webserver
    # ist ein schlimmerer Fehler als ein abgelehntes Archiv.
    #
    # Untergeschobene Werte gehen als POSITIONSPARAMETER an die Shell
    # ($1/$2/$3), nie in den Skripttext hinein: Ein Passwort mit
    # Anfuehrungszeichen, Dollarzeichen oder Semikolon ist damit harmlos.
    # Belegt mit einem Passwort, das $ und " enthaelt.
    my $rc = system('sh', '-c',
        'exec 7z x -o"$1" -p"$2" "$3" -bso0 -bsp0 -y < /dev/null',
        'sh', $auspack, $passwort, $archiv_pfad);
    # Ein falsches Passwort und eine echt kaputte Datei liefern BEIDE
    # Exitcode 2 - unterscheidbar waeren sie nur ueber den Text auf stderr.
    # Bewusst nicht versucht: Fuer den Betreiber ist die Handlung dieselbe
    # (Passwort pruefen, Datei pruefen), und eine Textauswertung von
    # 7z-Meldungen bricht bei der naechsten Version oder in einer anderen
    # Sprache.
    return { ok => 0, grund => 'entpacken_fehlgeschlagen' } if $rc != 0;

    my $manifest_pfad = File::Spec->catfile($auspack, 'manifest.json');
    return { ok => 0, grund => 'kein_manifest' } if !-f $manifest_pfad;

    my $manifest = eval {
        open my $fh, '<', $manifest_pfad or die;
        local $/;
        my $m = JSON::PP->new->decode(scalar <$fh>);
        die "manifest.json ist kein Objekt\n" if ref($m) ne 'HASH';
        return $m;
    };
    return { ok => 0, grund => 'kein_manifest' } if !$manifest;
    return { ok => 0, grund => 'falscher_typ' }
        if !defined $manifest->{typ} || $manifest->{typ} ne FM::Backup::Pack::MANIFEST_TYP();

    # MINDESTINHALT. Ein Archiv, in dem NUR manifest.json steckt, ist kein
    # Backup - es traegt das richtige Kennwort im Manifest und wuerde damit
    # jede Pruefung oben bestehen, loeschte dann aber das gesamte
    # Konfigurationsverzeichnis und legte nichts an seine Stelle. Der
    # Betreiber haette einen leeren Standort und keinen Hinweis warum.
    #
    # Gemeldet wird es als 'kein_manifest': fuer den Betreiber ist die
    # Aussage dieselbe ("das ist kein Eigenbackup dieses Plugins"), und ein
    # eigener Grund brauchte einen eigenen Text, der nichts Neues sagt.
    my $nutzlast = 0;
    if (opendir(my $ph, $auspack)) {
        for my $name (readdir $ph) {
            next if $name eq '.' || $name eq '..' || $name eq 'manifest.json';
            $nutzlast++ if -f File::Spec->catfile($auspack, $name);
        }
        closedir $ph;
    }
    return { ok => 0, grund => 'kein_manifest' } if !$nutzlast;

    # AB HIER wird das Konfigurationsverzeichnis tatsaechlich veraendert.
    # Vollstaendiger Ersatz, nicht additiv: auch Dateien, die seit dem
    # Backup neu dazukamen, sollen verschwinden.
    if (opendir(my $dh, $configdir)) {
        for my $name (readdir $dh) {
            next if $name eq '.' || $name eq '..';
            next if $name =~ /\.lock\z/ || $name eq 'pin.session';
            my $pfad = File::Spec->catfile($configdir, $name);
            unlink $pfad if -f $pfad;
        }
        closedir $dh;
    }

    # Der Rueckgabewert JEDES cp wird ausgewertet. Vorher wurde er
    # verworfen: Eine Kopie, die etwa an einer vollen Partition oder an
    # fehlenden Rechten scheiterte, blieb unsichtbar - der Betreiber bekam
    # "eingespielt" gemeldet und hatte ein halb geleertes
    # Konfigurationsverzeichnis. Das Loeschen ist zu diesem Zeitpunkt
    # bereits passiert; genau deshalb MUSS es auffallen.
    my @kopierfehler;
    if (opendir(my $qh, $auspack)) {
        for my $name (readdir $qh) {
            next if $name eq '.' || $name eq '..';
            next if $name eq 'manifest.json';
            next if $name =~ /\.lock\z/ || $name eq 'pin.session';
            my $quelle = File::Spec->catfile($auspack, $name);
            next if !-f $quelle;
            # cp -p: Rechte und Zeitstempel erhalten - site.key und
            # tunnel.key muessen mit 0600 ankommen, dasselbe Muster wie
            # preupgrade.sh/postupgrade.sh beim Plugin-Upgrade.
            my $crc = system('cp', '-p', $quelle, File::Spec->catfile($configdir, $name));
            push @kopierfehler, $name if $crc != 0;
        }
        closedir $qh;
    }
    # Nach dem Punkt ohne Umkehr gemeldet - das ist unvermeidlich und der
    # ganze Sinn: Der Zustand ist jetzt ein Mischzustand, und die Meldung
    # dazu muss das sagen, nicht "hat nicht geklappt, nochmal versuchen".
    # Der Laufzeitzustand wird trotzdem noch verworfen (unten): ein alter
    # state.json neben halb ersetzter Konfiguration waere die schlechtere
    # der beiden Lagen.
    if (@kopierfehler) {
        for my $datei (qw(state.json spool.jsonl events.jsonl)) {
            unlink File::Spec->catfile($rt, $datei);
        }
        return { ok => 0, grund => 'kopieren_fehlgeschlagen' };
    }

    # Laufzeitzustand verwerfen: die wiederhergestellte Identitaet kann von
    # einem anderen Zeitpunkt oder sogar einem anderen Geraet stammen (z.B.
    # Restore auf eine Ersatz-SD-Karte) - ein zwischengespeicherter
    # 'desired'-Zustand, ein backup_last-Zeitanker oder ein alter Spool
    # gehoeren nicht mehr dazu.
    for my $datei (qw(state.json spool.jsonl events.jsonl)) {
        unlink File::Spec->catfile($rt, $datei);
    }

    return { ok => 1 };
}

1;
