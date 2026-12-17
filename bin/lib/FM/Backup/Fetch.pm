package FM::Backup::Fetch;

# Dateien vom Miniserver holen: erst auflisten, dann einzeln ziehen.
#
# /dev/fslist liefert KEIN XML, sondern eine ls-l-artige Liste mit CRLF:
#   d      0 Aug 22 06:50 sys
#   -   1234 Aug 22 06:50 datei.xml
# Typ, Groesse, Monat, Tag, Uhrzeit, Name - der Name kann Leerzeichen
# enthalten, also bis Zeilenende greifen. Ein XML-Parser laeuft hier ins
# Leere; genau das ist beim Vermessen zuerst passiert.

use strict;
use warnings;
use MIME::Base64 qw(encode_base64);
use FM::Meldung;
use HTTP::Tiny;
use Time::HiRes ();
use FM::Backup::Catalog;
use FM::Miniserver;

use constant MAX_TIEFE => 8;

my $UA;
sub _ua {
    return $UA if $UA;
    # verify_SSL aus: Miniserver tragen selbstsignierte Zertifikate.
    $UA = HTTP::Tiny->new(agent => 'fm-agent/1.0', timeout => 30,
                          verify_SSL => 0);
    return $UA;
}

# Eigene Huelle statt FM::Miniserver::get, damit der Test sie stubben kann,
# ohne den Telemetrie-Sammler mitzuveraendern.
#
# $sagen (optional) bekommt die ROHE Anfrage/Antwort - Nutzerwunsch
# 2026-09-07: "ich moechte sehen, ob er sich mit den Credentials aus
# general.json erfolgreich einloggen kann". Das Passwort selbst steht NIE
# im Log, nur OB Basic-Auth mitgeschickt wurde - der Antwortstatus (200 vs.
# 401/403) sagt bereits, ob der Login gelang.
sub _get {
    my ($base, $cred, $pfad, $sagen) = @_;
    $sagen ||= sub { };
    my %h;
    $h{Authorization} = 'Basic ' . encode_base64($cred, '')
        if defined $cred && $cred ne '';
    $sagen->('-> GET ' . $base . $pfad . ($h{Authorization} ? ' (Basic-Auth)' : ''));
    my $t0 = Time::HiRes::time();
    my $r = _ua()->get($base . $pfad, { headers => \%h });
    $sagen->(FM::Miniserver::antwort_zeile($r, Time::HiRes::time() - $t0));
    return (0, undef, $r->{status}, $r->{headers}{'retry-after'}) if !$r->{success};
    return (1, $r->{content}, $r->{status});
}

sub parse_list {
    my ($text) = @_;
    my @out;
    return \@out if !defined $text || $text eq '';

    for my $z (split /\r?\n/, $text) {
        $z =~ s/\s+$//;
        next if $z !~ /\S/;
        my ($typ, $size, $datum, $name) =
            $z =~ /^(\S+)\s+(\d+)\s+(\w{3}\s+\d+\s+[\d:]+)\s+(.+)$/;
        next if !defined $name;
        # Das Datum geht in den Listen-Fingerabdruck (FM::Backup::Strom::
        # list_fp) - mit einfachen Leerzeichen wie im Gateway: "Oct 6 15:13".
        $datum =~ s/\s+/ /g;
        next if $name eq '.' || $name eq '..';
        push @out, { name => $name, size => $size + 0, datum => $datum,
                     dir => ($typ eq 'd' ? 1 : 0) };
    }
    return \@out;
}

# Begeht die angegebenen obersten Verzeichnisse und liefert die Dateien,
# die laut Katalog ins Backup gehoeren.
#
# $grenze ist die Gesamtgroesse in Byte, ab der abgebrochen wird. Ohne sie
# koennte ein unerwartet grosses Verzeichnis die Ramdisk fuellen - und der
# Agent laeuft unbeaufsichtigt auf einer fremden Anlage.
#
# EIN NICHT AUFLISTBARES VERZEICHNIS BRICHT DEN GESAMTEN RUNDLAUF AB, statt
# es zu uebergehen und mit dem Rest weiterzumachen. Das ist Absicht, keine
# Nachlaessigkeit: ein unvollstaendiges Backup, das aussieht wie ein
# vollstaendiges, ist gefaehrlicher als gar keins, weil man sich beim Restore
# darauf verlaesst. Lieber laut scheitern und keine Generation anlegen, als
# still ein Fuenftel der Dateien zu verlieren. Wer das zu einem stillen
# Ueberspringen "reparieren" moechte: nicht tun. Ein Backup, dem
# unbemerkt Dateien fehlen, faellt erst beim Wiederherstellen auf - also
# genau dann, wenn es zu spaet ist.
#
# $fw (optional, FM::Firewall): sperrt die Application Firewall des
# Miniservers diese IP (HTTP 429), wird gewartet und derselbe Ordner erneut
# abgefragt. Reicht das nicht, endet der Rundlauf: 429 gilt fuer die ganze IP,
# jede weitere Anfrage bekaeme dieselbe Antwort.
sub walk {
    my ($base, $cred, $dirs, $grenze, $sagen, $fw) = @_;
    $grenze = 512 * 1024 * 1024 if !$grenze || $grenze < 1;
    # Optional: ruft $sagen->($text) fuer jedes besuchte Verzeichnis auf -
    # der Aufrufer entscheidet, ob/wie das geloggt wird (fm_backup.pl nutzt
    # das fuer Debug-Ausgaben, Nutzerwunsch 2026-09-07: der eigentliche
    # Ablauf beim Holen der Dateien soll nachvollziehbar sein). Kein
    # Aufrufer noetig, damit bestehende Aufrufe/Tests unveraendert bleiben.
    $sagen ||= sub { };

    my (@dateien, @fehler);
    my $summe = 0;
    my $voll_abbruch = 0;

    my $rein;
    $rein = sub {
        my ($pfad, $tiefe) = @_;
        return if $tiefe > MAX_TIEFE;
        return if $voll_abbruch;

        $sagen->("Verzeichnis $pfad");
        my ($ok, $body, $status, $retry);
        do {
            ($ok, $body, $status, $retry) = _get($base, $cred, "/dev/fslist$pfad", $sagen);
        } while (!$ok && ($status // 0) == 429 && $fw && $fw->warten($retry));
        if (!$ok && ($status // 0) == 429) {
            push @fehler, FM::Meldung->new('grund_firewall');
            $voll_abbruch = 1;
            return;
        }
        if (!$ok) {
            # Ein einzelnes nicht auflistbares Verzeichnis merken und
            # WEITERMACHEN. Frueher brach hier der ganze Rundlauf ab, mit der
            # Begruendung, ein unvollstaendiges Backup sei gefaehrlicher als
            # gar keins. Das kennt nur zwei Moeglichkeiten - still uebergehen
            # oder alles verwerfen - und uebersieht die dritte: weitermachen
            # UND melden. Der Aufrufer traegt die Fehlerliste in meta.json
            # ein, setzt complete auf 0 und schickt ein warn-Event an den
            # Server (Spec 5.5). Damit sieht das unvollstaendige Backup auch
            # nicht mehr wie ein vollstaendiges aus.
            #
            # Der Abbruch hat sich sofort geraecht: /dev/fsget/sys/tokens.xml
            # antwortet mit 403, und auf jeder Anlage waere JEDES Backup
            # gescheitert.
            push @fehler, $status && $status != 599
                ? FM::Meldung->new('fw_auflisten_http', $pfad, $status)
                : FM::Meldung->new('grund_auflisten', $pfad);
            return;
        }

        for my $e (@{ parse_list($body) }) {
            my $voll = $pfad . '/' . $e->{name};
            next if FM::Backup::Catalog::excluded($voll);

            if ($e->{dir}) {
                $rein->($voll, $tiefe + 1);
                return if $voll_abbruch;
            } else {
                $summe += $e->{size};
                if ($summe > $grenze) {
                    # Die Groessengrenze ist etwas anderes als ein einzelner
                    # Fehler: sie schuetzt die Ramdisk des LoxBerry. Hier wird
                    # sehr wohl alles abgebrochen - weiterzusammeln wuerde
                    # genau den Schaden anrichten, den die Grenze verhindert.
                    push @fehler, FM::Meldung->new('grund_groesse', $summe, $grenze);
                    $voll_abbruch = 1;
                    return;
                }
                push @dateien, { path => $voll, size => $e->{size}, datum => $e->{datum} };
            }
        }
    };

    $rein->($_, 0) for @$dirs;
    return (\@dateien, \@fehler);
}

# Holt eine Datei und schreibt sie direkt weg. Nicht ueber _get, damit auch
# eine grosse Datei nicht als Ganzes im Speicher liegt.
#
# $sagen (optional) bekommt NUR die Anfragezeile und den Antwortstatus -
# NIE den Inhalt: das hier sind die eigentlichen Backup-Bytes, und die
# gehoeren explizit NICHT ins Log (Nutzerwunsch 2026-09-07: "keine binary
# daten"). fm_backup.pl meldet Groesse/Erfolg je Datei bereits selbst
# (siehe dortige Schleife) - hier geht es nur um die rohe HTTP-Ebene.
#
# $fw (optional, FM::Firewall): wie bei walk(). Endet die Sperre nicht
# rechtzeitig, kommt der Status 429 zurueck - der Aufrufer bricht den Lauf ab.
sub get_to_file {
    my ($base, $cred, $pfad, $ziel, $sagen, $fw) = @_;
    while (1) {
        my ($ok, $bytes, $status, $retry) = _hole_datei($base, $cred, $pfad, $ziel, $sagen);
        return (1, $bytes) if $ok;
        next if ($status // 0) == 429 && $fw && $fw->warten($retry);
        return (0, 0, $status);
    }
}

sub _hole_datei {
    my ($base, $cred, $pfad, $ziel, $sagen) = @_;
    $sagen ||= sub { };
    my %h;
    $h{Authorization} = 'Basic ' . encode_base64($cred, '')
        if defined $cred && $cred ne '';

    $sagen->('-> GET ' . $base . '/dev/fsget' . $pfad . ($h{Authorization} ? ' (Basic-Auth)' : ''));
    open my $fh, '>:raw', $ziel or return (0, 0);
    my $bytes = 0;
    my $t0 = Time::HiRes::time();
    my $r = _ua()->request('GET', $base . '/dev/fsget' . $pfad, {
        headers   => \%h,
        data_callback => sub {
            my ($stueck) = @_;
            print {$fh} $stueck;
            $bytes += length $stueck;
        },
    });
    close $fh;
    $sagen->(FM::Miniserver::antwort_zeile($r, Time::HiRes::time() - $t0, "$bytes Byte, nicht protokolliert"));

    if (!$r->{success}) {
        unlink $ziel;
        # Dritter Wert: HTTP-Status fuer die Meldung (FM::Backup::Fehlliste);
        # 599 ist HTTP::Tinys eigener Code fuer keine Antwort.
        return (0, 0, $r->{status} // 0, $r->{headers}{'retry-after'});
    }
    return (1, $bytes);
}

1;
