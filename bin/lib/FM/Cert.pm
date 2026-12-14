package FM::Cert;

# Mini-Zertifikat: signiertes JSON in JWS-Kompaktform.
#
#   b64u(payload-json) "." b64u(signatur)
#
# Kein X.509 und damit kein ASN.1-Parser - dort sammeln sich historisch die
# Schwachstellen, im Encoding, nicht in der Kryptografie.
#
# Signiert wird IMMER die uebertragene Bytefolge b64u(payload-json), niemals
# ein neu serialisiertes Objekt. Damit gibt es kein Kanonisierungsproblem:
# beide Seiten pruefen dieselben Bytes, unabhaengig davon, wie ihr
# JSON-Kodierer Reihenfolge und Leerzeichen handhabt.

use strict;
use warnings;
use JSON::PP;
use FM::B64 qw(b64u_encode b64u_decode);
use FM::Keys;
use Digest::SHA ();

my @REQUIRED = qw(v typ sub pub iss nbf exp);
my %VALID_TYP = map { $_ => 1 } qw(ca srv site);
my @STRING_FIELDS = qw(typ sub pub iss);
my @NUMBER_FIELDS = qw(v nbf exp);

sub _json { return JSON::PP->new->canonical(1)->utf8(1)->allow_nonref(0); }

# Strukturpruefung, kein echter JSON-Typtest: JSON::PP unterscheidet intern
# zwischen dekodierten Zahlen und Strings, aber ohne Zusatzmodul (insbesondere
# ohne B::svref_2object) ist das nicht zuverlaessig abfragbar. Der Regex
# prueft nur, ob der Wert - stringifiziert - wie eine ganze Zahl aussieht.
# Das laesst eine als String kodierte Zahl ("1787000000") als Zahl durch,
# deshalb schreibt encode() v/nbf/exp immer als echte Zahlen (+= 0). Und weil
# dieselbe Pruefung fuer die Stringfelder genau umgekehrt genutzt wird, faellt
# umgekehrt jeder rein numerisch aussehende String-Wert in einem Stringfeld
# durch - im Zertifikatsformat sind typ/sub/pub/iss aber ohnehin nie rein
# numerisch (Praefixe wie "site:", Enum-Werte, Base64u), deshalb ist das in
# der Praxis folgenlos.
sub _is_json_number {
    my ($v) = @_;
    return 0 if ref($v) ne '';
    return 0 if JSON::PP::is_bool($v);
    return $v =~ /\A-?[0-9]+\z/ ? 1 : 0;
}

sub _is_json_string {
    my ($v) = @_;
    return 0 if ref($v) ne '';
    return 0 if JSON::PP::is_bool($v);
    return _is_json_number($v) ? 0 : 1;
}

sub encode {
    my ($payload, $signer_keyfile) = @_;
    die "FM::Cert: Payload muss ein Hashref sein\n" if ref($payload) ne 'HASH';
    for my $f (@REQUIRED) {
        die "FM::Cert: Pflichtfeld fehlt: $f\n" if !defined $payload->{$f};
    }
    die "FM::Cert: unbekannter typ: $payload->{typ}\n" if !$VALID_TYP{ $payload->{typ} };
    die "FM::Cert: nur Formatversion 1\n" if $payload->{v} != 1;

    # nbf und exp muessen Zahlen bleiben, nicht Strings werden - JSON::PP
    # entscheidet das anhand der letzten Verwendung des Skalars.
    $payload->{$_} += 0 for qw(v nbf exp);

    my $b64payload = b64u_encode(_json()->encode($payload));
    my $sig        = FM::Keys::sign($signer_keyfile, $b64payload);
    return $b64payload . '.' . b64u_encode($sig);
}

sub decode {
    my ($cert) = @_;
    die "FM::Cert: leeres Zertifikat\n" if !defined $cert || $cert eq '';
    my @parts = split /\./, $cert, -1;
    die "FM::Cert: erwartet genau zwei durch Punkt getrennte Teile\n" if @parts != 2;
    my $payload = eval { _json()->decode(b64u_decode($parts[0])) };
    die "FM::Cert: Payload nicht lesbar: $@" if !$payload;
    die "FM::Cert: Payload ist kein Objekt\n" if ref($payload) ne 'HASH';
    for my $f (@REQUIRED) {
        die "FM::Cert: Pflichtfeld fehlt: $f\n" if !defined $payload->{$f};
    }
    for my $f (@STRING_FIELDS) {
        die "FM::Cert: Feld '$f' muss ein String sein\n" if !_is_json_string($payload->{$f});
    }
    for my $f (@NUMBER_FIELDS) {
        die "FM::Cert: Feld '$f' muss eine Zahl sein\n" if !_is_json_number($payload->{$f});
    }
    if (defined $payload->{tier}) {
        die "FM::Cert: Feld 'tier' muss ein String sein\n" if !_is_json_string($payload->{tier});
    }
    if (defined $payload->{max_standorte}) {
        die "FM::Cert: Feld 'max_standorte' muss eine Zahl sein\n"
            if !_is_json_number($payload->{max_standorte});
    }
    if (defined $payload->{upd}) {
        die "FM::Cert: Feld 'upd' muss eine Zahl sein\n"
            if !_is_json_number($payload->{upd});
    }
    die "FM::Cert: unbekannter typ\n"   if !$VALID_TYP{ $payload->{typ} };
    die "FM::Cert: nur Formatversion 1\n" if $payload->{v} != 1;
    return $payload;
}

sub verify_one {
    my ($cert, $issuer_pub32) = @_;
    return 0 if !defined $cert || !defined $issuer_pub32;
    my @parts = split /\./, $cert, -1;
    return 0 if @parts != 2;
    my $sig = eval { b64u_decode($parts[1]) };
    return 0 if !defined $sig;
    # Geprueft wird ueber den UNVERAENDERTEN ersten Teil, so wie er ankam.
    return FM::Keys::verify_raw($issuer_pub32, $parts[0], $sig);
}

# Prueft eine Kette "<blatt>~<ca>". Vertrauensanker ist allein der
# Fingerabdruck der CA aus dem Bereitstellungscode (ca_fp: base64url von
# SHA-256 ueber den oeffentlichen CA-Schluessel). Die Signatur der CA selbst
# wird nicht geprueft: Server bis 1.7.x tragen eine von der alten Wurzel
# unterschriebene CA, ab dem Open-Source-Server eine selbst signierte - der
# Fingerabdruck ersetzt beides.
sub verify_chain {
    my ($chain, %opt) = @_;

    my $expect_typ = $opt{expect_typ} or die "FM::Cert: expect_typ ist Pflicht\n";
    my $ca_fp      = $opt{ca_fp};
    die "FM::Cert: ca_fp ist Pflicht\n" if !defined $ca_fp || $ca_fp eq '';
    my $now        = defined $opt{now} ? $opt{now} : time();

    # 1. Struktur
    die "FM::Cert: leere Kette\n" if !defined $chain || $chain eq '';
    my @parts = split /~/, $chain, -1;
    die "FM::Cert: Kette muss genau zwei Glieder haben, hat " . scalar(@parts) . "\n"
        if @parts != 2;

    # 2. Lesen
    my $leaf = decode($parts[0]);
    my $ca   = decode($parts[1]);

    # 3. Typen
    die "FM::Cert: zweites Glied hat typ '$ca->{typ}', erwartet 'ca'\n" if $ca->{typ} ne 'ca';
    die "FM::Cert: Blatt hat typ '$leaf->{typ}', erwartet '$expect_typ'\n"
        if $leaf->{typ} ne $expect_typ;

    # 4. Verkettung
    die "FM::Cert: Blatt nennt als Aussteller '$leaf->{iss}', die CA heisst '$ca->{sub}'\n"
        if $leaf->{iss} ne $ca->{sub};

    # 5. Die CA ist die aus dem Code
    my $ca_pub = b64u_decode($ca->{pub});
    die "FM::Cert: Fingerabdruck der CA passt nicht\n"
        if b64u_encode(Digest::SHA::sha256($ca_pub)) ne $ca_fp;

    # 6. Signatur des Blatts
    die "FM::Cert: Signatur des Blatts ist ungueltig\n"
        if !verify_one($parts[0], $ca_pub);

    # 7. Zeit - bewusst NACH der Signatur, damit ein abgelaufenes echtes
    #    Zertifikat von einem gefaelschten unterscheidbar protokolliert wird.
    for my $c ([ 'CA', $ca ], [ 'Blatt', $leaf ]) {
        my ($what, $p) = @$c;
        die "FM::Cert: $what ist noch nicht gueltig (nbf $p->{nbf} > $now)\n" if $now < $p->{nbf};
        die "FM::Cert: $what ist abgelaufen (exp $p->{exp} < $now)\n"          if $now > $p->{exp};
    }

    # 8. Erwarteter Inhaber
    if (defined $opt{expect_sub}) {
        die "FM::Cert: Blatt-Inhaber '$leaf->{sub}' stimmt nicht mit erwartetem '$opt{expect_sub}' ueberein\n"
            if $leaf->{sub} ne $opt{expect_sub};
    }

    return $leaf;
}

1;
