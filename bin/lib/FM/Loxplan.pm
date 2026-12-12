package FM::Loxplan;

# Das Loxone-Config-Projekt aus dem Miniserver extrahieren.
#
# /prog/sps_<zeitstempel>.zip (oder direkt .loxcc) enthaelt entweder eine
# fertige sps0.Loxone-Datei oder eine komprimierte sps0.LoxCC-Datei. LoxCC
# ist ein von Loxone selbst erfundenes Containerformat (Magic 0xaabbccee,
# ein einfacher LZ77-artiger Entpacker) - Quelle: Sarnaus Reverse-Engineering
# (github.com/sarnau/Inside-The-Loxone-Miniserver). Stats4Lox setzt denselben
# Algorithmus bereits unabhaengig als unpack_loxcc.pl ein - diese Datei ist
# ein eigener, reiner Perl-Port desselben Verfahrens.

use strict;
use warnings;
use Compress::Zlib qw(crc32);
use File::Spec;
use FM::Backup::Pack;

use constant MAGIC => 0xaabbccee;

# Loxones eigene Epoche fuer DateS im .Loxone-Kopf: Sekunden seit
# 2009-01-01 00:00:00 UTC. Gemessen und gegengeprueft an zwei echten
# Werten (2026-09-12): DateS="558454110" + diese Konstante ergibt exakt
# den UTC-Zeitpunkt, der zusammen mit Timezone="Europe/Berlin" (+2h im
# September) das textuelle Date="2026-09-12 16:08:30" ergibt.
use constant LOXONE_EPOCH => 1230768000;

# Entpackt einen LoxCC-Container. Liefert (1, undef) bei Erfolg,
# (0, $fehlermeldung) sonst - ein beschaedigter Container ist ein
# erwartbarer Fehlerfall, kein Programmierfehler, deshalb kein die().
sub unpack_loxcc {
    my ($quelldatei, $zieldatei) = @_;

    open my $in, '<:raw', $quelldatei or return (0, "Quelle nicht lesbar: $!");
    local $/;
    my $raw = <$in>;
    close $in;

    return (0, 'Datei zu kurz fuer einen LoxCC-Kopf') if length($raw) < 16;

    my ($header, $compressedSize, $uncompressedSize, $checksum) =
        unpack('V4', substr($raw, 0, 16));
    return (0, 'falsches Format (Magic-Wort stimmt nicht)') if $header != MAGIC;

    my $data  = substr($raw, 16, $compressedSize);
    my $len   = length($data);
    my $index = 0;
    my $result = '';

    while ($index < $len) {
        my $byte = ord(substr($data, $index, 1));
        $index++;

        # Obere vier Bit: Anzahl der Literalbytes. Eine 15 heisst "mehr
        # folgen" - jedes weitere Byte zaehlt dazu, bis eines ungleich 0xff
        # ist.
        my $copyBytes = $byte >> 4;
        $byte &= 0xf;
        if ($copyBytes == 15) {
            while (1) {
                return (0, 'Datenstrom endet mitten in einer Laengenangabe') if $index >= $len;
                my $addByte = ord(substr($data, $index, 1));
                $copyBytes += $addByte;
                $index++;
                last if $addByte != 0xff;
            }
        }
        if ($copyBytes > 0) {
            $result .= substr($data, $index, $copyBytes);
            $index += $copyBytes;
        }
        last if $index >= $len;

        # Rueckreferenz: bytesBack ist der Abstand vom Ende des bisherigen
        # Ergebnisses, bytesBackCopied die Anzahl zu kopierender Bytes -
        # mindestens 4 plus die untere Haelfte des Kopfbytes, mit derselben
        # Escape-Regel wie oben bei einer 15.
        my $bytesBack = unpack('v', substr($data, $index, 2));
        $index += 2;

        my $bytesBackCopied = 4 + $byte;
        if ($byte == 15) {
            while (1) {
                return (0, 'Datenstrom endet mitten in einer Laengenangabe') if $index >= $len;
                my $val = ord(substr($data, $index, 1));
                $bytesBackCopied += $val;
                $index++;
                last if $val != 0xff;
            }
        }

        # Der referenzierte Bereich kann sich mit dem ueberlappen, was gerade
        # erst entsteht - deshalb byteweise, nicht als ein einziger substr().
        while ($bytesBackCopied > 0) {
            if (-$bytesBack + 1 == 0) {
                $result .= substr($result, -$bytesBack);
            } else {
                $result .= substr($result, -$bytesBack, 1);
            }
            $bytesBackCopied--;
        }
    }

    my $crc = crc32($result);
    return (0, sprintf('Pruefsumme falsch (%u statt %u)', $crc, $checksum))
        if $crc != $checksum;
    return (0, sprintf('Groesse falsch (%d statt %d Byte)', length($result), $uncompressedSize))
        if length($result) != $uncompressedSize;

    open my $out, '>:raw', $zieldatei or return (0, "Ziel nicht schreibbar: $!");
    print {$out} $result;
    close $out;
    return (1, undef);
}

# Waehlt aus einer fslist-Antwort (FM::Backup::Fetch::parse_list()) die
# neueste Programmdatei. "sps_old*" sind Loxone Configs eigene
# Sicherungskopien der VORHERIGEN Version, keine Kandidaten. Absteigend nach
# Namen sortiert gewinnt die neueste, weil der Dateiname den Zeitstempel
# traegt (sps_<seriennummer>_<zeitstempel>.<ext>).
sub waehle_projektdatei {
    my ($dateien) = @_;
    return undef if ref($dateien) ne 'ARRAY';

    my @kandidaten = grep {
        ref($_) eq 'HASH' && !$_->{dir}
            && defined $_->{name}
            && $_->{name} =~ /\Asps_/i
            && $_->{name} !~ /\Asps_old/i
            && $_->{name} =~ /\.(?:zip|loxcc)\z/i
    } @$dateien;
    return undef if !@kandidaten;

    my @sortiert = sort { lc($b->{name}) cmp lc($a->{name}) } @kandidaten;
    return $sortiert[0]{name};
}

# Hat sich der LoxAPPversion3-Wert gegenueber dem zuletzt bekannten
# geaendert? Ein fehlender bekannter Wert (frisch gekoppelter Standort, oder
# der letzte Versuch scheiterte) gilt immer als Aenderung.
sub app_version_geaendert {
    my ($bekannt, $neu) = @_;
    return 1 if !defined $bekannt || $bekannt eq '';
    return (!defined $neu || $bekannt ne $neu) ? 1 : 0;
}

# Entpackt eine vom Miniserver geladene Programmdatei (ZIP oder bare
# .loxcc) zu einer fertigen programm.Loxone in $arbeitsverzeichnis. Liefert
# (1, $pfad) bei Erfolg, (0, $fehlermeldung) sonst.
sub entpacke {
    my ($rohdatei, $arbeitsverzeichnis) = @_;
    my $ziel = File::Spec->catfile($arbeitsverzeichnis, 'programm.Loxone');

    my ($ext) = $rohdatei =~ /\.([^.\/\\]+)\z/;
    $ext = defined $ext ? lc($ext) : '';

    if ($ext eq 'loxcc') {
        my ($ok, $fehler) = unpack_loxcc($rohdatei, $ziel);
        return $ok ? (1, $ziel) : (0, $fehler);
    }

    if ($ext ne 'zip') {
        return (0, "unbekannte Dateiendung: $rohdatei");
    }

    return (0, '7z fehlt') if !FM::Backup::Pack::have_7z();

    my $entpackt = File::Spec->catdir($arbeitsverzeichnis, 'entpackt');
    require File::Path;
    File::Path::make_path($entpackt);
    my $rc = system('7z', 'x', '-y', "-o$entpackt", $rohdatei, '-bso0', '-bsp0');
    return (0, "7z meldete $rc") if $rc != 0;

    my $roh_loxone = File::Spec->catfile($entpackt, 'sps0.Loxone');
    if (-f $roh_loxone) {
        # Verschieben statt kopieren: das Arbeitsverzeichnis liegt im RAM,
        # eine Kopie verdoppelte dort eine bis zu 64 MB grosse Datei.
        require File::Copy;
        return (0, "konnte $roh_loxone nicht uebernehmen")
            if !File::Copy::move($roh_loxone, $ziel);
        return (1, $ziel);
    }

    my $roh_loxcc = File::Spec->catfile($entpackt, 'sps0.LoxCC');
    if (-f $roh_loxcc) {
        my ($ok, $fehler) = unpack_loxcc($roh_loxcc, $ziel);
        return $ok ? (1, $ziel) : (0, $fehler);
    }

    return (0, 'weder sps0.Loxone noch sps0.LoxCC im Archiv gefunden');
}

# Liest ein paar Zusatzangaben aus dem Kopf der fertigen .Loxone-Datei -
# Nutzerwunsch 2026-09-12: Firmware-Kompatibilitaet (ConfigVersion),
# Ersteller/Kunde (Creator/Cust) im Projekt-Reiter anzeigen, sowie der
# echte Zeitpunkt der Programmversion (DateS) fuer aktualisiert_at. Kein
# vollstaendiger XML-Parser fuer eine mehrere MB grosse Datei: das
# <C Type="Document" ...>-Element steht immer ganz am Dateianfang, ein
# Praefix von 8 KB reicht mit deutlichem Puffer.
#
# DateS statt des textuellen Date+Timezone: DateS ist bereits ein
# absoluter UTC-Zeitstempel (Loxone-Epoche, siehe LOXONE_EPOCH), Date ist
# nur dessen lokale Wiedergabe in der ebenfalls im Kopf stehenden
# Timezone. Am echten Geraet nachgewiesen (2026-09-12, zwei
# Reboot-/Aenderungstests): LoxAPPversion3 aendert sich auch bei rein
# App-seitigen Aenderungen OHNE neue Projektversion, taugt also nicht
# als Datumsquelle - DateS aendert sich nur bei einer echten neuen
# Speicherung/Uebertragung des Projekts.
#
# Liefert immer einen Hashref, auch bei einem Fehlschlag (leer) - ein
# unlesbares oder unerwartet geformtes Element darf die Programmsicherung
# nicht scheitern lassen, diese Angaben sind eine Zugabe, kein Pflichtfeld.
sub metadaten {
    my ($pfad) = @_;
    my %leer = (config_version => undef, creator => undef, cust => undef, config_ts => undef);

    open my $fh, '<:raw', $pfad or return { %leer };
    my $praefix = '';
    read $fh, $praefix, 8192;
    close $fh;

    return { %leer } if $praefix !~ /<C\s+Type="Document"([^>]*)>/;
    my $attrs = $1;

    my %werte;
    while ($attrs =~ /(\w+)="([^"]*)"/g) {
        $werte{$1} = _xml_entdekodieren($2);
    }

    my $config_ts;
    if (defined $werte{DateS} && $werte{DateS} =~ /\A\d+\z/) {
        $config_ts = LOXONE_EPOCH + $werte{DateS};
    }

    return {
        config_version => _firmware_formatieren($werte{ConfigVersion}),
        creator        => $werte{Creator},
        cust           => $werte{Cust},
        config_ts      => $config_ts,
    };
}

# ConfigVersion steht im Kopf als Ziffernblock ohne Trenner (am echten
# Geraet gemessen: "17010703" fuer Firmware 17.1.7.3) - vier Teile zu je
# zwei Ziffern, fuehrende Null je Teil weg. Nutzerwunsch 2026-09-12: in
# Punktnotation anzeigen, wie es auch fm_miniserver.firmware schon tut.
# Nur bei genau diesem erwarteten Format (acht Ziffern) umgewandelt - ein
# unerwarteter Wert wird unveraendert durchgereicht, damit eine kuenftige
# oder aeltere Firmware mit einem anderen Format nicht verstuemmelt wird.
sub _firmware_formatieren {
    my ($s) = @_;
    return $s if !defined $s || $s !~ /\A\d{8}\z/;
    return join('.', map { $_ + 0 } $s =~ /(\d{2})/g);
}

# Die fuenf eingebauten XML-Entitaeten aufloesen - die Attributwerte kommen
# roh aus der Datei, ohne einen echten Parser dazwischen. &amp; zuletzt,
# sonst wuerde ein bereits aufgeloestes &lt; aus einem &amp;lt; erneut
# zerlegt.
sub _xml_entdekodieren {
    my ($s) = @_;
    return $s if !defined $s || $s eq '';
    $s =~ s/&lt;/</g;
    $s =~ s/&gt;/>/g;
    $s =~ s/&quot;/"/g;
    $s =~ s/&apos;/'/g;
    $s =~ s/&amp;/&/g;
    return $s;
}

use constant PROJEKT_NEU_MAX_ALTER => 3600;

# Auftrag projekt_neu: Entscheidung, welche Miniserver ein erzwungener Abruf
# trifft. $mtime ist die Aenderungszeit des Markers (undef = kein Marker),
# $cfg_ok ob Standort und Server bekannt sind (sonst laesst sich nichts
# hochladen), $msnos die lokalen Miniserver, $erledigt { msno => Marker-mtime
# des zuletzt erfolgreich erzwungenen Abrufs }. Rueckgabe: ({ msno => 1 } der
# zu erzwingenden, $verwerfen). Ein Miniserver, der schon zu diesem Marker
# erfolgreich war, wird nicht noch einmal geholt - ein ausgefallener haelt die
# anderen so nicht auf.
sub projekt_neu_plan {
    my ($mtime, $now, $cfg_ok, $msnos, $erledigt) = @_;
    return ({}, 0) if !defined $mtime;
    return ({}, 1) if !$cfg_ok || !@$msnos || $now - $mtime > PROJEKT_NEU_MAX_ALTER;
    my %ez;
    for my $m (@$msnos) {
        my $ts = $erledigt->{$m};
        $ez{$m} = 1 if !defined $ts || $ts < $mtime;
    }
    return (\%ez, 0);
}

# Ist der Marker erledigt (alle lokalen Miniserver zu seinem Stand erfolgreich)?
sub projekt_neu_erledigt {
    my ($mtime, $msnos, $erledigt) = @_;
    return 0 if !defined $mtime;
    for my $m (@$msnos) {
        my $ts = $erledigt->{$m};
        return 0 if !defined $ts || $ts < $mtime;
    }
    return 1;
}

1;
