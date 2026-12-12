package FM::TunnelPw;

# Tunnel-Passwort: erzeugen, pruefen, zu K ableiten, K ablegen.
#
# Spec 4.3: Der Server sieht das Passwort NIE. Er reicht nur eine
# HMAC-Antwort durch, die der Agent gegen sein lokales K prueft. Dieses
# Modul stellt das Fundament: Vergabe und Ableitung des Passworts auf dem
# LoxBerry. Gespeichert wird ausschliesslich K, nie das Passwort selbst -
# wer die Ablage liest, kann einen Tunnel oeffnen, das Passwort aber
# nirgends sonst ausprobieren.
#
# Die Pruefung ist eine von drei unabhaengigen Sicherheitsbedingungen
# (Spec 4.3, Bedingung B) - sie wird erzwungen, nicht angemahnt. Fehlt das
# Modul Data::Password::zxcvbn, gilt das Passwort als abgelehnt, nicht als
# angenommen. Umgekehrtes Vorzeichen zur QR-Code-Erzeugung am Server:
# dort ist ein fehlender QR-Code Bequemlichkeit, hier ist eine fehlende
# Pruefung eine ausgefallene Sicherheitsbedingung.

use strict;
use warnings;
use File::Basename qw(dirname);
use File::Spec;
use File::Temp;

use constant SCHWELLE_BIT => 45;   # Spec 4.3: unter 45 Bit wird abgelehnt

my @WORTLISTE;

sub _moduldir {
    return dirname(__FILE__);
}

# Wortliste fuer erzeugen(): 2048 kurze deutsche Woerter ohne Umlaute, exakt
# gezaehlt (nicht "rund 2048") - log2(2048) = 11 Bit je Wort, sechs Woerter
# also 66 Bit. Herkunft: gefiltert aus der freien Diceware-Wortliste
# https://github.com/dys2p/wordlists-de (Unlicense/CC0/BSD-3), nicht aus
# dem Debian-Paket wngerman. wngerman ist ein Rechtschreibwoerterbuch mit
# 356010 Eintraegen (gemessen, Fassung 20161207-15) - nach dem gleichen
# Filter (^[a-z]{4,8}$, Kleinbuchstaben, keine Umlaute) bleiben 25190
# Kandidaten, aber unkuratiert: Flexionsformen, Abkuerzungen und seltene
# Fachbegriffe sind darunter, und das Paket waere ein zusaetzlicher
# Debian-Abhaengigkeit von 693 KB nur fuer ein paar tausend Woerter. Die
# Diceware-Liste ist dagegen eigens fuer Passphrasen kuratiert (eindeutig,
# gut zu tippen, keine Verwechslungspaare) und kommt als eine einzige
# ~16-KB-Datei ohne neues Paket aus.
sub _wortliste {
    return @WORTLISTE if @WORTLISTE;
    my $datei = File::Spec->catfile(_moduldir(), 'wortliste.txt');
    open my $fh, '<:raw', $datei
        or die "FM::TunnelPw: Wortliste nicht lesbar: $datei ($!)\n";
    while (my $zeile = <$fh>) {
        $zeile =~ s/[\r\n]+\z//;
        push @WORTLISTE, $zeile if length $zeile;
    }
    close $fh;
    die "FM::TunnelPw: Wortliste ist leer\n" if !@WORTLISTE;
    return @WORTLISTE;
}

# Zufaelliger Index 0..($n-1), unverzerrt - vorausgesetzt $n ist eine
# Zweierpotenz. Zwei Zufallsbyte (16 Bit) werden per Und-Maske auf log2($n)
# Bit gekuerzt: da 65536 ein Vielfaches von $n ist, entsteht keine
# Modulo-Verzerrung. Quelle ist /dev/urandom, wie FM::Sig::new_nonce; der
# Rueckfall auf rand() deckt Windows-Entwicklungsrechner ab.
sub _zufallsindex {
    my ($n) = @_;
    die "FM::TunnelPw: n muss eine Zweierpotenz > 0 sein\n"
        if $n <= 0 || ($n & ($n - 1)) != 0;
    my $bytes;
    if (open my $fh, '<:raw', '/dev/urandom') {
        read $fh, $bytes, 2;
        close $fh;
    }
    if (!defined $bytes || length($bytes) != 2) {
        # Auf einem Linux-System ist ein fehlendes /dev/urandom ein kaputtes
        # System, kein Sonderfall - dort wird STERBEN statt auf rand()
        # auszuweichen. rand() ist vorhersagbar, und dieses Passwort ist
        # Bedingung B aus Spec 4.3: Ein still schwaecher erzeugtes Passwort
        # faellt niemandem auf, weil das Ergebnis genauso aussieht.
        #
        # Der Rueckfall bleibt nur fuer den Windows-Entwicklungsrechner, wo
        # /dev/urandom schlicht nicht existiert und ohnehin kein echtes
        # Passwort vergeben wird.
        die "FM::TunnelPw: /dev/urandom nicht lesbar - kein sicheres Passwort erzeugbar\n"
            if $^O !~ /MSWin32|msys|cygwin/;
        $bytes = pack('n', int(rand(65536)));
    }
    my $val = unpack('n', $bytes);
    return $val % $n;
}

sub erzeugen {
    my @liste = _wortliste();
    my $n = scalar @liste;
    my @gewaehlt = map { $liste[_zufallsindex($n)] } (1 .. 6);
    return join('-', @gewaehlt);
}

# Liefert { ok, bits, meldung }. ok=0 heisst: ablehnen, nicht nur bemaengeln.
#
# zxcvbn liefert guesses_log10 (Zehnerlogarithmus der geschaetzten
# Rateversuche). Umrechnung in Bit: bits = guesses_log10 * log2(10), denn
# log2(guesses) = log10(guesses) * log2(10). Verglichen wird direkt gegen
# die 45-Bit-Schwelle aus Spec 4.3 - das ist die exakte Grenze, keine
# gerundete Ersatzschwelle in guesses_log10.
sub pruefen {
    my ($pw) = @_;
    $pw = '' if !defined $pw;

    my $r = eval {
        require Data::Password::zxcvbn;
        Data::Password::zxcvbn::password_strength($pw);
    };
    if (!defined $r || ref($r) ne 'HASH' || !defined $r->{guesses_log10}) {
        return {
            ok      => 0,
            bits    => undef,
            meldung => 'Passwortpruefung nicht verfuegbar (Data::Password::zxcvbn fehlt) - Passwort abgelehnt',
        };
    }

    my $bits = $r->{guesses_log10} * (log(10) / log(2));
    my $ok = ($bits >= SCHWELLE_BIT) ? 1 : 0;
    return {
        ok      => $ok,
        bits    => $bits,
        meldung => $ok
            ? sprintf('Passwort angenommen (%.1f Bit)', $bits)
            : sprintf('Passwort zu schwach (%.1f von %d Bit noetig)', $bits, SCHWELLE_BIT),
    };
}

sub _slurp_raw {
    my ($path) = @_;
    open my $fh, '<:raw', $path or die "FM::TunnelPw: $path nicht lesbar: $!\n";
    local $/;
    my $data = <$fh>;
    close $fh;
    return defined $data ? $data : '';
}

# K = PBKDF2-HMAC-SHA256(Passwort, Salt=SiteId, 600000 Runden, 32 Byte).
# Ueber die openssl-CLI, wie Ed25519 in FM::Keys - kein CPAN-Modul dafuer.
#
# -binary liefert die rohen 32 Byte auf stdout (ueber -out in eine Datei
# umgelenkt); ohne -binary gaebe openssl Hex MIT Doppelpunkten aus, die
# vor einem Vergleich erst entfernt werden muessten. Die rohen Byte werden
# hier selbst in verlustfreies Hex ohne Trenner umgewandelt - das ist das
# Format, das Task 3 (WebCrypto im Browser) und Task 5 (Pruefung im Agent)
# ebenfalls erwarten.
sub ableiten {
    my ($pw, $site_id) = @_;
    die "FM::TunnelPw: Passwort fehlt\n" if !defined $pw || $pw eq '';
    die "FM::TunnelPw: SiteId fehlt\n" if !defined $site_id || $site_id eq '';

    my $otmp = File::Temp->new();
    my $ofile = $otmp->filename;
    close $otmp;

    my $ok = system(
        'openssl', 'kdf', '-keylen', '32',
        '-kdfopt', "digest:SHA256",
        '-kdfopt', "pass:$pw",
        '-kdfopt', "salt:$site_id",
        '-kdfopt', 'iter:600000',
        '-binary', '-out', $ofile,
        'PBKDF2',
    ) == 0;
    die "FM::TunnelPw: openssl kdf fehlgeschlagen\n" if !$ok;

    my $raw = _slurp_raw($ofile);
    die "FM::TunnelPw: K hat " . length($raw) . " statt 32 Byte\n" if length($raw) != 32;
    return unpack('H*', $raw);
}

# Ablage: nur K, nie das Passwort. Datei 0600, damit nur der Besitzer
# (loxberry) sie lesen kann.
sub speichern {
    my ($dir, $K) = @_;
    die "FM::TunnelPw: Verzeichnis fehlt\n" if !defined $dir || $dir eq '';
    die "FM::TunnelPw: K muss 64-stelliges Hex sein\n" if !defined $K || $K !~ /^[0-9a-fA-F]{64}\z/;

    my $datei = File::Spec->catfile($dir, 'tunnel.key');

    # umask VOR dem open, nicht nur chmod danach. Zwischen open und chmod
    # laege die Datei sonst mit den Rechten der geltenden umask offen - auf
    # der Testmaschine gemessen: 0664, also gruppen- und weltlesbar. Auf einem
    # LoxBerry laeuft der Webserver unter einem anderen Nutzer; dieses Fenster
    # ist ein echter Lesezugriff auf den Tunnelschluessel, kein bloss
    # theoretisches Wettrennen.
    #
    # Das chmod bleibt trotzdem stehen: Existiert die Datei schon (zweite
    # Passwortvergabe), aendert open ihre Rechte nicht.
    my $altumask = umask(0077);
    my $ok = eval {
        open my $fh, '>', $datei or die "FM::TunnelPw: $datei nicht schreibbar: $!\n";
        print {$fh} $K;
        close $fh or die "FM::TunnelPw: $datei nicht geschlossen: $!\n";
        1;
    };
    my $fehler = $@;
    umask($altumask);           # auch im Fehlerfall zurueckstellen
    die $fehler if !$ok;

    chmod(0600, $datei) == 1
        or die "FM::TunnelPw: Rechte 0600 an $datei konnten nicht gesetzt werden\n";
    return 1;
}

# Liefert K (Hex) oder undef, wenn noch kein Passwort vergeben wurde.
sub laden {
    my ($dir) = @_;
    die "FM::TunnelPw: Verzeichnis fehlt\n" if !defined $dir || $dir eq '';
    my $datei = File::Spec->catfile($dir, 'tunnel.key');
    return undef if !-e $datei;
    open my $fh, '<', $datei or die "FM::TunnelPw: $datei nicht lesbar: $!\n";
    my $K = <$fh>;
    close $fh;
    return undef if !defined $K;
    $K =~ s/[\r\n]+\z//;
    return undef if $K !~ /^[0-9a-fA-F]{64}\z/;
    return $K;
}

1;
