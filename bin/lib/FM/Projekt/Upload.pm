package FM::Projekt::Upload;

# Den aktuellen Programmstand in Stuecken hochladen. Der Aufrufer
# (fm_projekt.pl) hat die fertige Datei im Wegwerfverzeichnis unter /dev/shm
# vor sich und ruft hochladen() genau einmal dafuer auf.

use strict;
use warnings;
use JSON::PP;
use MIME::Base64 qw(encode_base64);
use FM::Sig;
use FM::Http;
use FM::Meldung;

use constant CHUNK => 1048576;

sub chunk_count {
    my ($size) = @_;
    return 0 if !$size || $size < 1;
    return int(($size + CHUNK() - 1) / CHUNK());
}

sub read_chunk {
    my ($datei, $n) = @_;
    my $sz = -s $datei;
    return undef if !$sz;
    my $off = $n * CHUNK();
    return undef if $off >= $sz;
    open my $fh, '<:raw', $datei or return undef;
    seek $fh, $off, 0;
    my $buf = '';
    read $fh, $buf, CHUNK();
    close $fh;
    return $buf;
}

sub _post {
    my ($cfg, $keyfile, $pfad, $daten, $roh) = @_;
    $roh ||= sub { };
    # ->utf8: seit Creator/Cust (Nutzerwunsch 2026-09-12) traegt dieser
    # Rumpf echten Freitext aus der Projektdatei, nicht nur ASCII-sichere
    # Hashes/Zeitstempel wie bisher - ohne den Schalter zerlegt JSON::PP
    # jedes Mehrbytezeichen (Umlaute im Namen) in einzelne Latin1-Zeichen,
    # dieselbe Fehlerklasse wie in FM::Miniserver::identity() (siehe dort).
    my $body = JSON::PP->new->canonical->utf8->encode($daten);
    my $sig_path = ($cfg->{path_prefix} || '') . $pfad;
    my $headers  = FM::Sig::headers($keyfile, $cfg->{site}, 'POST', $sig_path, $body);

    my $vorschau = $daten;
    if ($pfad =~ m{/chunk\.php\z} && ref($daten) eq 'HASH' && exists $daten->{data}) {
        $vorschau = { %$vorschau, data => '<' . length($daten->{data}) . ' Byte Base64, nicht protokolliert>' };
    }
    if (ref($daten) eq 'HASH' && exists $daten->{loxapp3}) {
        $vorschau = { %$vorschau, loxapp3 => '<' . length($daten->{loxapp3}) . ' Byte Base64, nicht protokolliert>' };
    }
    $roh->('-> POST ' . $cfg->{server} . $pfad . "\n" . JSON::PP->new->canonical->encode($vorschau));

    my ($st, $resp) = FM::Http::post_json("$cfg->{server}$pfad", $body, $headers);
    $roh->("<- $st" . (defined $resp && $resp ne '' ? "\n$resp" : ''));

    my $ans = eval { JSON::PP->new->decode($resp) };
    return ($st, ref($ans) eq 'HASH' ? $ans : {});
}

# Laedt $dateipfad vollstaendig hoch. Rueckgabe: ('done'|'retry'|'error', $meldung).
#
# $dateipfad darf undef sein (Schnellpfad, Nutzerwunsch 2026-09-13): kennt
# der Aufrufer bereits Groesse/sha256 der aktuellen Version aus einem
# frueheren Durchlauf (derselbe Dateiname am Miniserver wie zuletzt), kann
# er das Herunterladen/Entpacken ganz sparen und nur diese Werte schicken -
# der Server antwortet dann mit "known" (siehe Projekt::init()), ohne dass
# je eine echte Datei noetig war. Weicht der Server davon ab (die
# gespeicherte Version wurde z.B. server-seitig geloescht) und braucht doch
# eine vollstaendige Uebertragung, kommt 'retry' zurueck statt eines
# Absturzversuchs mit einem nicht vorhandenen Dateipfad - der Aufrufer muss
# dann WIRKLICH herunterladen und hochladen() erneut mit einem echten
# $dateipfad aufrufen.
#
# $metadaten (optional, Hashref von FM::Loxplan::metadaten()) traegt
# config_version/creator/cust/config_ts aus dem Kopf der Projektdatei -
# fehlende oder leere Felder werden gar nicht erst mitgeschickt, statt
# eines leeren Strings, den der Server ohnehin verwerfen wuerde (dasselbe
# Muster wie loxname bei FM::Backup::Strom). Im Schnellpfad bleibt
# $metadaten leer - die bereits gespeicherten Werte sind ja unveraendert.
#
# $loxapp3 (optional) ist der rohe Inhalt von /data/LoxAPP3.json - wird MIT
# JEDEM init()-Aufruf mitgeschickt, nicht erst bei complete() (Nutzerwunsch
# 2026-09-12, am echten Geraet nachgewiesen: LoxAPPversion3/lastModified
# aendert sich auch bei rein App-seitigen Aenderungen ohne neue
# Projektversion - init() kann also mit "known" antworten, OHNE dass
# complete() je laeuft, und trotzdem ist LoxAPP3.json neuer als die
# gespeicherte). Reine Ablage fuer spaeter, keine Verarbeitung hier.
sub hochladen {
    my ($cfg, $keyfile, $msno, $quelle_ts, $groesse, $sha256, $dateipfad, $metadaten, $loxapp3, $sagen, $roh) = @_;
    $sagen ||= sub { };
    $roh   ||= sub { };
    $metadaten = {} if ref($metadaten) ne 'HASH';

    my $initDaten = { msno => $msno, quelle_ts => $quelle_ts, sha256 => $sha256, size => $groesse };
    for my $feld (qw(config_version creator cust config_ts)) {
        $initDaten->{$feld} = $metadaten->{$feld}
            if defined $metadaten->{$feld} && $metadaten->{$feld} ne '';
    }
    if (defined $loxapp3 && $loxapp3 ne '') {
        $initDaten->{loxapp3} = encode_base64($loxapp3, '');
    }

    my ($st, $ans) = _post($cfg, $keyfile, '/api/projekt/init.php', $initDaten, $roh);
    # Ein anderes Gateway uebertraegt den Miniserver (mehrere Gateways je
    # Standort): keine Wiederholung, bis sich die Programmdatei aendert.
    return ('abgelehnt', FM::Meldung->new('grund_anderes_gateway'))
        if $st == 409 && defined $ans->{error} && $ans->{error} eq 'ms_konflikt';
    return ('error', "init: HTTP $st") if $st != 200;
    return ('done', 'schon bekannt') if $ans->{known};

    if (!defined $dateipfad) {
        return ('retry', FM::Meldung->new('grund_version_unbekannt'));
    }

    my $n      = defined $ans->{next} ? $ans->{next} + 0 : 0;
    my $gesamt = chunk_count($groesse);

    while ($n < $gesamt) {
        my $stueck = read_chunk($dateipfad, $n);
        return ('error', FM::Meldung->new('grund_stueck_nicht_lesbar', $n)) if !defined $stueck;

        my $srv_chunk = defined $ans->{chunk} && $ans->{chunk} =~ /\A[0-9]+\z/
                      ? $ans->{chunk} + 0 : undef;
        if (defined $srv_chunk && $srv_chunk > 0 && $srv_chunk < length($stueck)) {
            $stueck = substr($stueck, 0, $srv_chunk);
        }

        my ($ps, $pa) = _post($cfg, $keyfile, '/api/projekt/chunk.php', {
            upload => $ans->{upload}, n => $n, data => encode_base64($stueck, ''),
        }, $roh);

        if ($ps == 409 && defined $pa->{next}) {
            $sagen->("Stueck $n war schon da - der Server steht bei $pa->{next}");
            $n = $pa->{next} + 0;
            next;
        }
        return ('error', "chunk $n: HTTP $ps") if $ps != 200;

        $sagen->(sprintf('Miniserver %d: Stueck %d von %d', $msno, $n + 1, $gesamt));
        $n++;
    }

    my ($cs, undef) = _post($cfg, $keyfile, '/api/projekt/complete.php', { upload => $ans->{upload} }, $roh);
    return ('error', "complete: HTTP $cs") if $cs != 200;
    return ('done', 'vollstaendig');
}

1;
