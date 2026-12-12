package FM::Backup::Strom7z;
#
# 7z im Datenstrom - nach fm_7z.c des SmartFleet-Gateways (Spec
# 2026-10-06-esp32-p2-backup, Abschnitt 5; fuers Plugin Spec
# 2026-10-08-plugin-backup-datenstrom).
#
# EIN solider Strom LZMA2 -> 7zAES, der Kopf am Ende (kEncodedHeader,
# selbst LZMA2 -> 7zAES). Die 32 Byte Startkopf am Dateianfang kennt man
# erst nach dem letzten Byte; der Writer gibt dort zunaechst Nullen aus, den
# echten Startkopf liefert ende(). Der Server setzt ihn bei backup/complete
# an Offset 0 ein. So entsteht das Archiv, ohne dass es irgendwo ganz
# vorliegt - weder auf der Speicherkarte noch im RAM.
#
# LZMA2, NICHT DEFLATE WIE DAS GATEWAY. Gemessen 2026-10-08 an der
# Testmaschine, Miniserver mit Statistiken und Logs (172 MB roh): LZMA (wie
# vorher die 7z-Kommandozeile) 42 MB, Deflate Stufe 6 74 MB - ueber der
# Grenze des Servers (64 MB). Das Gateway hat fuer LZMA nicht den Speicher,
# ein LoxBerry schon: Woerterbuch 8 MB, rund 100 MB RAM beim Packen.
#
# Das Format ist gegen 7-Zip nachgewiesen (P0 des Gateways, tests/perl
# t_96): leere Dateien als kEmptyStream/kEmptyFile, AES-Props 0x53 0x0F plus
# 16 Byte IV, kein Salt, Schluessel per SHA-256 ueber 2^19 Runden.
#
# AES kommt aus CryptX (Debian-Paket libcryptx-perl), LZMA2 aus liblzma
# (libcompress-raw-lzma-perl), beide in dpkg/apt: Der Perl-Kern hat beides
# nicht, und Kryptografie wird nicht selbst gebaut.
use strict;
use warnings;
use Digest::SHA ();
use Compress::Raw::Zlib ();     # nur crc32
use Encode ();

use constant PUFFER => 65536;   # Klartext vor AES, volle Bloecke gehen hinaus
use constant RUNDEN => 1 << 19;
use constant WOERTERBUCH => 8 << 20;
use constant WB_PROP     => 22; # LZMA2-Eigenschaft: (2 | (22 & 1)) << (22 / 2 + 11) = 8 MB

# Ob Packen und Verschluesseln hier moeglich sind. Ohne die Pakete wird
# NICHT unverschluesselt gesichert - der Aufrufer meldet einen Fehler.
sub verfuegbar {
    return eval { require Crypt::Mode::CBC; require Compress::Raw::Lzma; 1 } ? 1 : 0;
}

sub _zufall {
    my ($n) = @_;
    if (open my $fh, '<:raw', '/dev/urandom') {
        my $b = '';
        read($fh, $b, $n);
        close $fh;
        return $b if length($b) == $n;
    }
    die "FM::Backup::Strom7z: kein Zufall verfuegbar\n";
}

# 7zAES-Schluessel: EIN SHA-256 ueber 2^19-mal passwort(UTF-16LE) ||
# zaehler(8 Byte LE), leeres Salt.
sub schluessel {
    my ($pw) = @_;
    return undef if !defined $pw || $pw eq '';
    my $t = utf8::is_utf8($pw) ? $pw : Encode::decode('UTF-8', $pw, sub { chr $_[0] });
    my $b = Encode::encode('UTF-16LE', $t);
    my $sha = Digest::SHA->new(256);
    $sha->add($b . pack('VV', $_, 0)) for 0 .. RUNDEN - 1;
    return $sha->digest;
}

# 7z-Zahl (COutArchive::WriteNumber): Praefixbits im ersten Byte, Rest LE.
sub _zahl {
    my ($v) = @_;
    my ($first, $mask, $i) = (0, 0x80, 0);
    for ($i = 0; $i < 8; $i++) {
        if ($v < 2 ** (7 * ($i + 1))) {
            $first |= int($v / 2 ** (8 * $i)) & 0xFF;
            last;
        }
        $first |= $mask;
        $mask >>= 1;
    }
    my $s = chr($first);
    $s .= chr(int($v / 2 ** (8 * $_)) & 0xFF) for 0 .. $i - 1;
    return $s;
}

sub _u64 { my ($v) = @_; return pack('VV', $v % 4294967296, int($v / 4294967296)); }

# $aus: Rueckruf fuer die verschluesselten Bytes, stirbt bei einem Fehler.
# Gibt sofort 32 Nullbytes aus (Platz fuer den Startkopf).
# $key undef: ohne 7zAES (Spec 2026-10-21-backup-tresor) - das Archiv
# verschluesselt danach FM::Backup::Sfx1 fuer den Passwort Tresor. Dann nur
# LZMA2, der Kopf am Ende unverschluesselt und ungepackt.
sub new {
    my ($class, $key, $aus) = @_;
    die "FM::Backup::Strom7z: Schluessel muss 32 Byte haben\n" if defined $key && length($key) != 32;
    require Crypt::Mode::CBC if defined $key;
    require Compress::Raw::Lzma;
    my $z = bless { key => $key, aus => $aus, d => [], offen => 0, strom => 0 }, $class;
    $aus->("\0" x 32);
    return $z;
}

sub _an_aes {
    my ($z, $p) = @_;
    return if $p eq '';
    $z->{gepackt} += length $p;
    if (!defined $z->{key}) {
        $z->{chiffre} += length $p;
        $z->{aus}->($p);
        return;
    }
    $z->{puf} .= $p;
    if (length($z->{puf}) >= PUFFER) {
        my $n = length($z->{puf}) - length($z->{puf}) % 16;
        my $c = $z->{cbc}->add(substr($z->{puf}, 0, $n, ''));
        $z->{chiffre} += length $c;
        $z->{aus}->($c);
    }
}

sub _strom_beginn {
    my ($z) = @_;
    if (defined $z->{key}) {
        $z->{iv0} = _zufall(16);
        $z->{cbc} = Crypt::Mode::CBC->new('AES', 0);
        $z->{cbc}->start_encrypt($z->{key}, $z->{iv0});
    }
    ($z->{roh}, $z->{gepackt}, $z->{chiffre}, $z->{puf}) = (0, 0, 0, '');
    my ($lz, $st) = Compress::Raw::Lzma::RawEncoder->new(
        Filter => [ Lzma::Filter::Lzma2(DictSize => WOERTERBUCH) ], AppendOutput => 0);
    die "FM::Backup::Strom7z: LZMA2 nicht startbar ($st)\n" if !$lz;
    $z->{lz} = $lz;
    $z->{strom} = 1;
}

sub _strom_daten {
    my ($z, $p) = @_;
    $z->{roh} += length $p;
    my $out;
    my $st = $z->{lz}->code($p, $out);
    die "FM::Backup::Strom7z: LZMA2 ($st)\n" if $st != Compress::Raw::Lzma::LZMA_OK();
    $z->_an_aes($out) if defined $out;
}

sub _strom_ende {
    my ($z) = @_;
    my $out;
    my $st = $z->{lz}->flush($out);
    die "FM::Backup::Strom7z: LZMA2 ($st)\n" if $st != Compress::Raw::Lzma::LZMA_STREAM_END();
    $z->_an_aes($out) if defined $out;
    if (defined $z->{key}) {
        # 7zAES fuellt mit Nullen auf, die Entpackgroesse schneidet ab.
        my $rest = length($z->{puf}) % 16;
        $z->{puf} .= "\0" x (16 - $rest) if $rest;
        if ($z->{puf} ne '') {
            my $c = $z->{cbc}->add($z->{puf});
            $z->{puf} = '';
            $z->{chiffre} += length $c;
            $z->{aus}->($c);
        }
        $z->{cbc}->finish;
    }
    delete $z->{lz};
    $z->{strom} = 0;
}

# Folder: Coder 0 LZMA2 (ID 0x21, ein Byte Eigenschaft), Coder 1 7zAES;
# In 0 <- Out 1
sub _ordner {
    my ($iv) = @_;
    return _zahl(2)
         . "\x21\x21\x01" . chr(WB_PROP)
         . "\x24\x06\xF1\x07\x01" . _zahl(18)
         . "\x53\x0F" . $iv          # 2^19 Runden, IV vorhanden, kein Salt
         . _zahl(0) . _zahl(1);
}

# PackInfo + UnPackInfo (endet mit kEnd der UnPackInfo)
# $iv undef: Ordner nur mit LZMA2, eine Entpackgroesse.
sub _strom_info {
    my ($packpos, $packsize, $iv, $roh, $gepackt, $crc) = @_;
    return "\x06" . _zahl($packpos) . _zahl(1) . "\x09" . _zahl($packsize) . "\x00"
         . "\x07\x0B" . _zahl(1) . "\x00"
         . (defined $iv ? _ordner($iv) : _zahl(1) . "\x21\x21\x01" . chr(WB_PROP))
         . "\x0C" . _zahl($roh) . (defined $iv ? _zahl($gepackt) : '')
         . (defined $crc ? "\x0A\x01" . pack('V', $crc) : '')
         . "\x00";
}

# Name ohne fuehrenden '/', UTF-8-Bytes oder Zeichenkette. $modus (optional,
# z. B. 0600) landet als Unix-Rechte im Archiv wie bei der 7z-Kommandozeile -
# das Eigenbackup braucht das: FM::Restore spielt mit "cp -p" ein, und ohne
# Rechte im Archiv kaeme site.key mit der umask zurueck, fuer alle lesbar.
sub datei {
    my ($z, $name, $modus) = @_;
    die "FM::Backup::Strom7z: Datei noch offen\n" if $z->{offen};
    my $t = utf8::is_utf8($name) ? $name : Encode::decode('UTF-8', $name, sub { chr $_[0] });
    die "FM::Backup::Strom7z: leerer Name\n" if $t eq '';
    # FILE_ATTRIBUTE_ARCHIVE | FILE_ATTRIBUTE_UNIX_EXTENSION | st_mode << 16
    my $attr = defined $modus ? (0x20 | 0x8000 | ((0100000 | ($modus & 07777)) << 16)) : undef;
    push @{ $z->{d} }, { name16 => Encode::encode('UTF-16LE', $t) . "\0\0", groesse => 0, crc => 0, attr => $attr };
    $z->{offen} = 1;
    $z->{dgr} = 0;
    $z->{crc} = 0;
    $z->{sha} = Digest::SHA->new(256);
}

sub daten {
    my ($z, $p) = @_;
    die "FM::Backup::Strom7z: keine Datei offen\n" if !$z->{offen};
    return if !defined $p || $p eq '';
    $z->_strom_beginn if !$z->{strom};
    $z->{crc} = Compress::Raw::Zlib::crc32($p, $z->{crc});
    $z->{sha}->add($p);
    $z->{dgr} += length $p;
    $z->_strom_daten($p);
}

# Liefert (sha256_hex, groesse) der Datei.
sub datei_ende {
    my ($z) = @_;
    die "FM::Backup::Strom7z: keine Datei offen\n" if !$z->{offen};
    my $e = $z->{d}[-1];
    $e->{groesse} = $z->{dgr};
    $e->{crc} = $z->{crc};
    $z->{offen} = 0;
    return ($z->{sha}->hexdigest, $z->{dgr});
}

# Offene Datei zuruecknehmen - nur solange noch kein Byte von ihr kam.
sub datei_weg {
    my ($z) = @_;
    return 0 if !$z->{offen} || $z->{dgr};
    pop @{ $z->{d} };
    $z->{offen} = 0;
    return 1;
}

sub _bits {
    my (@b) = @_;
    my ($s, $c, $mask) = ('', 0, 0x80);
    for my $x (@b) {
        $c |= $mask if $x;
        $mask >>= 1;
        if (!$mask) { $s .= chr $c; ($c, $mask) = (0, 0x80); }
    }
    $s .= chr $c if $mask != 0x80;
    return $s;
}

# Kopf ausgeben. Liefert (startkopf_32_byte, gesamtgroesse). Stirbt ohne ein
# einziges Datenbyte - ein Archiv nur aus leeren Dateien gibt es hier nicht.
sub ende {
    my ($z) = @_;
    die "FM::Backup::Strom7z: Datei noch offen\n" if $z->{offen};
    die "FM::Backup::Strom7z: keine Daten\n" if !$z->{strom};
    $z->_strom_ende;
    my ($h_roh, $h_gep, $h_pack, $h_iv) = @$z{qw(roh gepackt chiffre iv0)};
    my @d = @{ $z->{d} };
    my @voll = grep { $_->{groesse} } @d;
    my $leer = @d - @voll;

    my $h = "\x01\x04" . _strom_info(0, $h_pack, $h_iv, $h_roh, $h_gep, undef);
    $h .= "\x08\x0D" . _zahl(scalar @voll);
    if (@voll > 1) {
        $h .= "\x09";
        $h .= _zahl($voll[$_]{groesse}) for 0 .. $#voll - 1;
    }
    $h .= "\x0A\x01" . join('', map { pack('V', $_->{crc}) } @voll);
    $h .= "\x00\x00";
    $h .= "\x05" . _zahl(scalar @d);
    if ($leer) {
        my $v = _bits(map { $_->{groesse} ? 0 : 1 } @d);
        my $f = _bits((1) x $leer);
        $h .= "\x0E" . _zahl(length $v) . $v . "\x0F" . _zahl(length $f) . $f;
    }
    my $namen = join('', map { $_->{name16} } @d);
    $h .= "\x11" . _zahl(length($namen) + 1) . "\x00" . $namen;
    my @attr = grep { defined $_->{attr} } @d;
    if (@attr) {
        my $a = (@attr == @d ? "\x01" : "\x00" . _bits(map { defined $_->{attr} ? 1 : 0 } @d))
              . "\x00" . join('', map { pack('V', $_->{attr}) } @attr);
        $h .= "\x15" . _zahl(length $a) . $a;   # kAttributes, nicht extern
    }
    $h .= "\x00\x00";

    # Kopf durch dieselbe Kette, eigener IV
    if (!defined $z->{key}) {
        $z->{aus}->($h);
        my $rest = _u64($h_pack) . _u64(length $h) . pack('V', Compress::Raw::Zlib::crc32($h));
        my $kopf = "7z\xBC\xAF\x27\x1C\x00\x04" . pack('V', Compress::Raw::Zlib::crc32($rest)) . $rest;
        return ($kopf, 32 + $h_pack + length $h);
    }
    my $h_crc = Compress::Raw::Zlib::crc32($h);
    $z->_strom_beginn;
    $z->_strom_daten($h);
    $z->_strom_ende;
    my $e = "\x17" . _strom_info($h_pack, $z->{chiffre}, $z->{iv0}, length($h), $z->{gepackt}, $h_crc) . "\x00";
    $z->{aus}->($e);

    my $off = $h_pack + $z->{chiffre};
    my $rest = _u64($off) . _u64(length $e) . pack('V', Compress::Raw::Zlib::crc32($e));
    my $kopf = "7z\xBC\xAF\x27\x1C\x00\x04" . pack('V', Compress::Raw::Zlib::crc32($rest)) . $rest;
    $z->{key} = "\0" x 32;
    return ($kopf, 32 + $off + length $e);
}

1;
