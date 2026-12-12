package FM::Backup::Sfx1;
#
# Spricht mit bin/fm_sfx1.php (Spec 2026-10-21-backup-tresor, 4.1): der
# Helfer erzeugt den Dateischluessel K, verschluesselt das Backup Segment fuer
# Segment im Format SFX1 und versiegelt K fuer den Passwort Tresor. K kennt
# nur der Helfer - dieses Modul sieht Kopf, Segmente und Siegel.
#
# Anfrage und Antwort wechseln sich strikt ab (siehe Kopf von fm_sfx1.php):
# der Helfer antwortet erst, wenn die Anfrage vollstaendig gelesen ist, und
# liest erst danach die naechste. So kann keine Seite blockieren, weil die
# andere ihre Pipe nicht leert.
use strict;
use warnings;
use IPC::Open2 ();

# Gibt es php mit sodium und openssl, und den Helfer? Wirft nie.
sub verfuegbar {
    my ($helfer) = @_;
    return 0 if !defined $helfer || !-r $helfer;
    my $ok = eval {
        my $pid = fork();
        die "fork\n" if !defined $pid;
        if (!$pid) {
            open STDOUT, '>', '/dev/null';
            open STDERR, '>', '/dev/null';
            exec 'php', $helfer, '--pruefen';
            exit 127;
        }
        waitpid($pid, 0);
        $? == 0;
    };
    return $ok ? 1 : 0;
}

sub new {
    my ($class, $helfer, $segment) = @_;
    my ($aus, $ein);
    my $pid = eval { IPC::Open2::open2($aus, $ein, 'php', $helfer) };
    die "FM::Backup::Sfx1: Helfer nicht startbar\n" if !$pid;
    binmode $aus;
    binmode $ein;
    my $z = bless { pid => $pid, aus => $aus, ein => $ein, segment => $segment }, $class;
    $z->_schreiben(pack('N', $segment));
    $z->{kopf} = $z->_antwort;
    die "FM::Backup::Sfx1: Kopf ungueltig\n" if length($z->{kopf}) != 25 || substr($z->{kopf}, 0, 5) ne "SFX1\x01";
    return $z;
}

sub _schreiben {
    my ($z, $d) = @_;
    local $SIG{PIPE} = 'IGNORE';
    my $o = 0;
    while ($o < length $d) {
        my $w = syswrite($z->{ein}, $d, length($d) - $o, $o);
        die "FM::Backup::Sfx1: Helfer nimmt nichts an ($!)\n" if !defined $w || $w == 0;
        $o += $w;
    }
}

sub _genau {
    my ($z, $n) = @_;
    my $s = '';
    while (length($s) < $n) {
        my $r = sysread($z->{aus}, my $b, $n - length $s);
        die "FM::Backup::Sfx1: Helfer abgebrochen\n" if !$r;
        $s .= $b;
    }
    return $s;
}

sub _antwort {
    my ($z) = @_;
    my $n = unpack('N', $z->_genau(4));
    die "FM::Backup::Sfx1: Antwort zu lang\n" if $n > $z->{segment} + 1024;
    return $z->_genau($n);
}

sub _anfrage {
    my ($z, $typ, $daten) = @_;
    $z->_schreiben($typ . pack('N', length $daten) . $daten);
    return $z->_antwort;
}

# Der SFX1-Kopf (25 Byte), der vor den Segmenten steht.
sub kopf { return $_[0]{kopf} }

sub segment {
    my ($z, $klar, $ende) = @_;
    return $z->_anfrage($ende ? 'E' : 'S', $klar);
}

# Der 7z-Startkopf, mit K verschluesselt und an diesen SFX1-Kopf gebunden.
sub startkopf {
    my ($z, $k32) = @_;
    die "FM::Backup::Sfx1: Startkopf nicht 32 Byte\n" if length($k32) != 32;
    return $z->_anfrage('K', $k32);
}

# K, versiegelt fuer enc_pub (32 Byte roh); base64url.
sub siegel {
    my ($z, $pub) = @_;
    return $z->_anfrage('V', $pub);
}

sub ende {
    my ($z) = @_;
    return 1 if !$z->{pid};
    close $z->{ein};
    close $z->{aus};
    waitpid($z->{pid}, 0);
    my $ok = $? == 0;
    $z->{pid} = 0;
    return $ok ? 1 : 0;
}

sub DESTROY {
    my ($z) = @_;
    local $?;
    $z->ende if $z->{pid};
}

1;
