package FM::Vault;
use strict;
use warnings;
use File::Temp ();
use IPC::Open3 ();
use Encode ();
use JSON::PP ();
use Digest::SHA qw(hmac_sha256);
use MIME::Base64 qw(encode_base64);
use FM::B64;
use FM::Keys;
use FM::Paths;

use constant INFO        => 'smartfleet-vault-v1';
use constant SPKI_X25519 => "\x30\x2a\x30\x05\x06\x03\x2b\x65\x6e\x03\x21\x00";

sub _slurp { my ($p) = @_; open my $f, '<:raw', $p or die "FM::Vault: $p: $!\n"; local $/; my $d = <$f>; close $f; return $d; }
sub _spew  { my ($p, $d) = @_; open my $f, '>:raw', $p or die "FM::Vault: $p: $!\n"; print {$f} $d; close $f or die "FM::Vault: $p: $!\n"; return 1; }
sub _run   { my (@c) = @_; return system(@c) == 0 ? 1 : 0; }

# Startet einen Befehl, speist $eingabe ueber STDIN und liefert dessen STDOUT
# (undef bei Fehler). Klartext und gemeinsames Geheimnis laufen so nur ueber
# Pipes und nie ueber eine Datei. Die Nutzdaten sind klein (unter 1 KB, weit
# unter der Pipe-Groesse): erst schreiben, Eingabe schliessen, dann lesen -
# ohne Deadlock. Das Schluesselargument (-K) steht fuer die Dauer des Aufrufs
# in der Prozessliste, wie beim vorbestehenden Passwortargument in FM::TunnelPw.
sub _run_pipe {
    my ($eingabe, @c) = @_;
    my $aus;
    my $ok = eval {
        my $pid = IPC::Open3::open3(my $in, my $out, '>&STDERR', @c);
        binmode $in;
        binmode $out;
        print {$in} $eingabe if defined $eingabe && length $eingabe;
        close $in;
        local $/;
        $aus = <$out>;
        close $out;
        waitpid($pid, 0);
        $? == 0;
    };
    return $ok ? (defined $aus ? $aus : '') : undef;
}

sub _zufall {
    my ($n) = @_;
    open my $f, '<:raw', '/dev/urandom' or die "FM::Vault: kein Zufall verfuegbar\n";
    my $got = read($f, my $buf, $n);
    close $f;
    die "FM::Vault: Zufall zu kurz\n" if !defined $got || $got != $n;
    return $buf;
}

sub hkdf {
    my ($ikm, $salt, $info, $len) = @_;
    $salt = '' if !defined $salt;
    my $prk = hmac_sha256($ikm, $salt);
    my ($t, $okm) = ('', '');
    my $i = 1;
    while (length($okm) < $len) {
        $t = hmac_sha256($t . $info . chr($i), $prk);
        $okm .= $t;
        $i++;
    }
    return substr($okm, 0, $len);
}

sub _pem_x25519_pub {
    my ($pub32) = @_;
    my $b64 = encode_base64(SPKI_X25519 . $pub32, '');
    return "-----BEGIN PUBLIC KEY-----\n" . join("\n", ($b64 =~ /(.{1,64})/g)) . "\n-----END PUBLIC KEY-----\n";
}

sub versiegeln {
    my ($enc_pub32, $klartext) = @_;
    die "FM::Vault: Empfaengerschluessel muss 32 Byte haben\n" if !defined $enc_pub32 || length($enc_pub32) != 32;
    FM::Keys::require_openssl3();
    my $tmp = File::Temp->newdir();
    my $d = $tmp->dirname;
    _run('openssl', 'genpkey', '-algorithm', 'X25519', '-out', "$d/e.pem") or die "FM::Vault: Ephemeralschluessel\n";
    _run('openssl', 'pkey', '-in', "$d/e.pem", '-pubout', '-outform', 'DER', '-out', "$d/e.der") or die "FM::Vault: Ephemeral-Pub\n";
    my $eph_pub = substr(_slurp("$d/e.der"), -32);
    _spew("$d/p.pem", _pem_x25519_pub($enc_pub32));
    my $shared = _run_pipe(undef, 'openssl', 'pkeyutl', '-derive', '-inkey', "$d/e.pem", '-peerkey', "$d/p.pem");
    die "FM::Vault: Schluesselableitung\n" if !defined $shared;
    die "FM::Vault: gemeinsames Geheimnis hat falsche Laenge\n" if length($shared) != 32;
    my $okm = hkdf($shared, '', INFO, 64);
    my ($ek, $mk) = (substr($okm, 0, 32), substr($okm, 32, 32));
    my $iv = _zufall(16);
    my $ct = _run_pipe($klartext, 'openssl', 'enc', '-aes-256-ctr', '-K', unpack('H*', $ek), '-iv', unpack('H*', $iv));
    die "FM::Vault: Verschluesselung\n" if !defined $ct || length($ct) != length($klartext);
    my $kopf = chr(1) . $eph_pub . $iv . $ct;
    return FM::B64::b64u_encode($kopf . hmac_sha256($kopf, $mk));
}

sub enc_nachricht {
    my ($site, $version, $enc_pub_b64u) = @_;
    return join("\n", 'smartfleet-vault-enc-v1', $site, $version, $enc_pub_b64u);
}

sub enc_key_pruefen {
    my ($ident_pub32, $site, $version, $enc_pub_b64u, $sig_b64u) = @_;
    return 0 if !defined $ident_pub32 || !defined $sig_b64u || !defined $enc_pub_b64u;
    my $sig = eval { FM::B64::b64u_decode($sig_b64u) };
    return 0 if !defined $sig;
    return FM::Keys::verify_raw($ident_pub32, enc_nachricht($site, $version, $enc_pub_b64u), $sig) ? 1 : 0;
}

use constant TEXT_VERSION => 1;

sub _pfad { my ($dir, $name) = @_; return "$dir/$name"; }

# Liefert (status, daten): 'fehlt' (Datei gibt es nicht), 'defekt' (Datei da,
# aber leer, unlesbar oder kein JSON-Objekt) oder 'ok'.
sub _laden {
    my ($pfad) = @_;
    return ('fehlt', undef) if !-e $pfad;
    my $roh = eval { _slurp($pfad) };
    return ('defekt', undef) if !defined $roh || !length($roh);
    my $d = eval { JSON::PP::decode_json($roh) };
    return ref($d) eq 'HASH' ? ('ok', $d) : ('defekt', undef);
}

# Sperre auf einer eigenen Sperrdatei (nicht auf den Datendateien, die per
# rename ersetzt werden). Das Handle muss fuer die Dauer des Zyklus offen
# bleiben; flock ist je Handle nicht wiedereintrittsfaehig, deshalb rufen
# gesperrte Funktionen nur die internen Varianten ohne Sperre auf.
#
# DIE SPERRDATEI LIEGT IM LAUFZEITVERZEICHNIS (RAM), nicht neben den Daten:
# Gemessen 2026-10-08 auf einem Raspberry - im Konfigurationsverzeichnis
# entstand sie jede Minute neu und FM::Paths::uebernehmen() loeschte sie im
# naechsten Skript wieder, zwei Schreibvorgaenge auf der SD-Karte je Minute.
# Alle Prozesse leiten denselben Pfad aus demselben $dir ab.
sub _sperre {
    my ($dir) = @_;
    my $lf = _pfad(FM::Paths::laufzeit($dir), 'vault.lock');
    my $alt = umask(0077);
    my $ok = open(my $fh, '>>', $lf);
    umask($alt);
    die "FM::Vault: $lf nicht sperrbar: $!\n" if !$ok;
    flock($fh, 2) or die "FM::Vault: $lf nicht sperrbar: $!\n";
    return $fh;
}

# Atomar und nur fuer den Eigentuemer lesbar: umask vor dem Oeffnen,
# temporaere Datei im selben Verzeichnis, dann rename.
#
# NUR BEI GEAENDERTEM INHALT. Die Dateien liegen im Konfigurationsverzeichnis
# auf der SD-Karte, und info_pruefen() und bestaetigt() laufen bei jedem Poll:
# gemessen 2026-10-08 an der Testmaschine wurden vault.json und
# vault_korb.json jede Minute neu geschrieben, ohne dass sich etwas aenderte
# - rund 2900 Schreibvorgaenge am Tag. Ins RAM gehoeren sie nicht, der Pin
# des Tresorschluessels muss einen Neustart ueberleben.
sub _speichern {
    my ($pfad, $daten) = @_;
    my $neu = JSON::PP->new->ascii->canonical->encode($daten);
    if (-f $pfad && ((stat _)[2] & 07777) == 0600) {
        my $bisher = eval { _slurp($pfad) };
        return 1 if defined $bisher && $bisher eq $neu;
    }
    my $alt = umask(0077);
    my $tmp = "$pfad.tmp";
    my $ok = eval {
        _spew($tmp, $neu);
        chmod(0600, $tmp) == 1 or die "FM::Vault: chmod $tmp: $!\n";
        rename($tmp, $pfad) or die "FM::Vault: rename $pfad: $!\n";
        1;
    };
    my $fehler = $@;
    umask($alt);
    if (!$ok) { unlink $tmp; die $fehler; }
    return 1;
}

# Liest den Korb. Mit $reparieren (nur innerhalb der Sperre) wird eine
# defekte Datei nach vault_korb.json.defekt beiseitegelegt; ohne bleibt sie
# unberuehrt. In beiden Faellen ist das Ergebnis dann ein leerer Korb.
sub _korb {
    my ($dir, $reparieren) = @_;
    my $pfad = _pfad($dir, 'vault_korb.json');
    my ($st, $k) = _laden($pfad);
    if ($st eq 'defekt' && $reparieren) {
        rename($pfad, "$pfad.defekt");
        chmod(0600, "$pfad.defekt");
    }
    $k = {} if $st ne 'ok';
    $k->{eintraege} = {} if ref($k->{eintraege}) ne 'HASH';
    # Merker (hashes) bedeuten seit Korbversion 2: "vom Server bestaetigt uebertragen".
    # Vorher wurden sie schon beim Einreihen gesetzt - solche Merker sagen nichts
    # darueber, ob je etwas angekommen ist, und werden verworfen (alles geht einmal neu).
    $k->{hashes}    = {} if ref($k->{hashes}) ne 'HASH' || !defined $k->{v} || $k->{v} !~ /^\d+$/ || $k->{v} < 2;
    $k->{widerruf}  = $k->{widerruf} ? 1 : 0;
    return $k;
}

sub _korb_speichern { my ($dir, $k) = @_; $k->{v} = 2; return _speichern(_pfad($dir, 'vault_korb.json'), $k); }

# Nach einem neuen oder zurueckgesetzten Pin gehoert nichts mehr in den Korb, was fuer
# den frueheren Tresor versiegelt oder als uebertragen gemerkt wurde. Unter der Sperre aufrufen.
sub _korb_leeren {
    my ($dir) = @_;
    return 1 if !-e _pfad($dir, 'vault_korb.json');   # nichts da, nichts zu leeren (und keine Datei ohne Not anlegen)
    my $k = _korb($dir, 1);
    $k->{eintraege} = {};
    $k->{hashes} = {};
    return _korb_speichern($dir, $k);
}

# Rueckgabe: keiner | gepinnt | ok | identitaet_geaendert | signatur_ungueltig
# | pin_defekt (vault.json existiert, ist aber unlesbar: nicht pinnen, nicht
# ueberschreiben; pin_loeschen entfernt die Datei).
sub info_pruefen {
    my ($dir, $site, $info) = @_;
    return 'keiner' if ref($info) ne 'HASH' || !length($info->{ident_pub} // '');
    return 'signatur_ungueltig' if ($info->{key_version} // '') !~ /^\d+$/;
    my $ident = eval { FM::B64::b64u_decode($info->{ident_pub}) };
    my $ok = defined $ident
        && enc_key_pruefen($ident, $site, $info->{key_version}, $info->{enc_pub}, $info->{enc_sig});
    return 'signatur_ungueltig' if !$ok;
    my $lock = _sperre($dir);
    my ($st, $pin) = _laden(_pfad($dir, 'vault.json'));
    return 'pin_defekt' if $st eq 'defekt';
    if ($st eq 'fehlt' || !length($pin->{ident_pub} // '')) {
        _speichern(_pfad($dir, 'vault.json'), {
            ident_pub => $info->{ident_pub}, version => $info->{key_version} + 0,
            enc_pub => $info->{enc_pub}, site => $site });
        _korb_leeren($dir);
        return 'gepinnt';
    }
    return 'identitaet_geaendert' if $pin->{ident_pub} ne $info->{ident_pub};
    return 'signatur_ungueltig' if defined $pin->{version} && $pin->{version} =~ /^\d+$/
        && $info->{key_version} + 0 < $pin->{version} + 0;
    $pin->{version} = $info->{key_version} + 0;
    $pin->{enc_pub} = $info->{enc_pub};
    _speichern(_pfad($dir, 'vault.json'), $pin);
    return 'ok';
}

# Der gepinnte, gepruefte Schluessel des Tresors fuer die Backups (Spec
# 2026-10-21-backup-tresor): { enc_pub, key_version } oder undef. Wirft nie.
sub pin {
    my ($dir) = @_;
    my ($st, $p) = eval { _laden(_pfad($dir, 'vault.json')) };
    return undef if !defined $st || $st ne 'ok' || ref($p) ne 'HASH';
    return undef if !length($p->{enc_pub} // '') || ($p->{version} // '') !~ /^\d+$/;
    return { enc_pub => $p->{enc_pub}, key_version => $p->{version} + 0 };
}

sub pin_loeschen {
    my ($dir) = @_;
    my $lock = _sperre($dir);
    my $p = _pfad($dir, 'vault.json');
    unlink $p if -e $p;
    _korb_leeren($dir);
    return 1;
}

sub optin_setzen {
    my ($dir) = @_;
    return _speichern(_pfad($dir, 'vault_optin.json'), { textversion => TEXT_VERSION, at => time() });
}

# Gueltig nur bei genau der aktuellen Textversion: ein geaenderter Text
# verlangt neue Zustimmung, eine unbekannte (hoehere) ist ebenso nicht gedeckt.
sub optin_gueltig {
    my ($dir) = @_;
    my ($st, $o) = _laden(_pfad($dir, 'vault_optin.json'));
    return 0 if $st ne 'ok';
    return (defined $o->{textversion} && $o->{textversion} =~ /^\d+$/ && $o->{textversion} == TEXT_VERSION) ? 1 : 0;
}

sub optin_widerrufen {
    my ($dir) = @_;
    my $lock = _sperre($dir);
    my $k = _korb($dir, 1);
    $k->{eintraege} = {};
    $k->{hashes} = {};
    $k->{widerruf} = 1;
    _korb_speichern($dir, $k);
    my $p = _pfad($dir, 'vault_optin.json');
    unlink $p if -e $p;
    return 1;
}

# Zeitpunkt der Zustimmung (Epochensekunden) oder undef, wenn keine gueltige
# Zustimmung vorliegt - fuer die Statuszeile der Oberflaeche.
sub optin_zeit {
    my ($dir) = @_;
    return undef if !optin_gueltig($dir);
    my ($st, $o) = _laden(_pfad($dir, 'vault_optin.json'));
    return (defined $o->{at} && $o->{at} =~ /^\d+$/) ? $o->{at} + 0 : undef;
}

# Die Aktionen der Oberflaeche. Antwort: 'ok', 'haken_fehlt', 'fehler' oder
# 'unbekannt'. Haken und Textversion werden HIER geprueft, nicht im Browser:
# ein deaktivierter Knopf ist keine Sperre. Ein NUL-verbundener Doppelwert
# (CGI->Vars bei mehrfach gesendetem Feld) ist kein '1' und wird abgewiesen.
sub optin_aktion {
    my ($dir, $aktion, $haken, $textversion) = @_;
    $aktion = '' if !defined $aktion;
    if ($aktion eq 'vault_optin') {
        return 'haken_fehlt' if !defined $haken || $haken ne '1';
        return 'haken_fehlt' if !defined $textversion || $textversion !~ /\A\d+\z/ || $textversion != TEXT_VERSION;
        return eval { optin_setzen($dir); 1 } ? 'ok' : 'fehler';
    }
    if ($aktion eq 'vault_widerruf') {
        return eval { optin_widerrufen($dir); 1 } ? 'ok' : 'fehler';
    }
    if ($aktion eq 'vault_pin_zuruecksetzen') {
        return eval { pin_loeschen($dir); 1 } ? 'ok' : 'fehler';
    }
    return 'unbekannt';
}

# Nutzdaten des Tunnel-Passworts. Das Passwort kommt aus CGI als Bytefolge
# (die UTF-8-Bytes des Browsers, aus denen auch der Schluessel K abgeleitet
# wird). JSON::PP->utf8 erwartet Zeichen; Bytes wuerden doppelt kodiert.
# Deshalb erst strikt dekodieren, dann kodieren. Ungueltiges UTF-8 liefert
# undef statt einer veraenderten Fassung des Passworts.
sub tunnel_json {
    my ($pw) = @_;
    return undef if !defined $pw;
    my $zeichen = $pw;
    if (!utf8::is_utf8($zeichen)) {
        $zeichen = eval { Encode::decode('UTF-8', $pw, Encode::FB_CROAK() | Encode::LEAVE_SRC()) };
        return undef if !defined $zeichen;
    }
    return JSON::PP->new->utf8->canonical->encode({ typ => 'tunnel', pass => $zeichen });
}

# Das Tunnel-Passwort (Fernwartung) liegt auf dem LoxBerry selbst, im Klartext, nur fuer
# den Eigentuemer lesbar (0600) - wie die Miniserver-Passwoerter in general.json. Nur so
# laesst es sich jederzeit erneut in den Tresor uebertragen (neuer Tresor, Zuruecksetzen,
# Anforderung durch den Server), ohne dass der Betreiber es neu setzen muss. Die Datei
# liegt im Konfigurationsverzeichnis und ist damit Teil der LoxBerry-Sicherung
# (verschluesselt). Nie in einer Meldung, nie im Zustand, nie im Log.
sub _pw_zeichen {
    my ($pw) = @_;
    return undef if !defined $pw;
    return $pw if utf8::is_utf8($pw);
    return eval { Encode::decode('UTF-8', $pw, Encode::FB_CROAK() | Encode::LEAVE_SRC()) };
}

sub tunnel_pw_speichern {
    my ($dir, $pw) = @_;
    my $z = _pw_zeichen($pw);
    return 0 if !defined $z || $z eq '';
    return eval { my $lock = _sperre($dir); _speichern(_pfad($dir, 'tunnel_pw.json'), { pw => $z }); 1 } ? 1 : 0;
}

sub tunnel_pw_laden {
    my ($dir) = @_;
    my ($st, $d) = _laden(_pfad($dir, 'tunnel_pw.json'));
    return undef if $st ne 'ok';
    my $p = $d->{pw};
    return (defined $p && !ref($p) && length($p)) ? $p : undef;
}

# Legt das Tunnel-Passwort auf dem LoxBerry ab und reiht es - wenn Opt-in und Pin da sind -
# gleich ein. Rueckgabe: 'kein_optin' (abgelegt, aber keine Uebertragung gewuenscht),
# 'uebertragen' (im Korb), 'wartet' (abgelegt; geht raus, sobald der Server-Tresor
# gepinnt ist), 'nicht_uebertragen' (konnte nicht abgelegt werden). Wirft nie.
sub tunnel_einreihen {
    my ($dir, $pw) = @_;
    my $abgelegt = tunnel_pw_speichern($dir, $pw);
    return 'kein_optin' if !optin_gueltig($dir);
    return 'nicht_uebertragen' if !$abgelegt;
    my $sitekey = eval { _slurp(_pfad($dir, 'site.key')) };
    return 'wartet' if !defined $sitekey || !length($sitekey);
    return tunnel_einreihen_gespeichert($dir, $sitekey) ? 'uebertragen' : 'wartet';
}

# Reiht das abgelegte Tunnel-Passwort ein (fm_vault.pl, jede Minute), nur bei Aenderung und
# vorhandenem Pin - dieselbe Logik wie bei den Miniserver-Passwoertern: der Hash wird erst
# nach der Quittung des Servers gemerkt. 1 = eingereiht, sonst 0. Wirft nie.
sub tunnel_einreihen_gespeichert {
    my ($dir, $sitekey) = @_;
    return 0 if !defined $sitekey || !length($sitekey);
    return eval {
        my $pw = tunnel_pw_laden($dir);
        return 0 if !defined $pw;
        utf8::upgrade($pw);
        my $json = tunnel_json($pw);
        return 0 if !defined $json;
        my $hash = ms_hash($sitekey, $json);
        return 0 if !hash_geaendert($dir, 'tunnel', $hash);
        return 0 if hash_ausstehend($dir, 'tunnel', $hash);
        return 0 if !einreihen($dir, 'tunnel', $json, $hash);
        1;
    } ? 1 : 0;
}

# Der Server fordert die Passwoerter erneut an (Auftrag vault_resend). Mit $neu: der Tresor
# wurde auf dem Server neu angelegt - der alte Pin gilt nicht mehr, der neue Schluessel wird
# beim naechsten Kontakt uebernommen (wie nach "Tresorschluessel zuruecksetzen"). Ohne $neu:
# nur die Merker "uebertragen" verwerfen, alles geht mit dem bestehenden Pin noch einmal.
# 'ok' | 'kein_optin'.
sub neu_anfordern {
    my ($dir, $neu) = @_;
    return 'kein_optin' if !optin_gueltig($dir);
    return eval {
        if ($neu) {
            pin_loeschen($dir);
        } else {
            my $lock = _sperre($dir);
            my $k = _korb($dir, 1);
            $k->{hashes} = {};
            _korb_speichern($dir, $k);
        }
        'ok';
    } || 'kein_optin';
}

sub widerruf_offen { my ($dir) = @_; return _korb($dir, 0)->{widerruf} ? 1 : 0; }

sub widerruf_quittiert {
    my ($dir) = @_;
    my $lock = _sperre($dir);
    my $k = _korb($dir, 1);
    $k->{widerruf} = 0;
    return _korb_speichern($dir, $k);
}

# Das Versiegeln (externer Prozess) laeuft vor der Sperre; unter der Sperre
# liegt nur das Lesen-Aendern-Schreiben des Korbs.
sub einreihen {
    my ($dir, $key, $klartext, $hash) = @_;
    my ($st, $pin) = _laden(_pfad($dir, 'vault.json'));
    return 0 if $st ne 'ok' || !length($pin->{enc_pub} // '') || !defined $klartext || !length($key // '');
    my $enc = eval { FM::B64::b64u_decode($pin->{enc_pub}) };
    return 0 if !defined $enc || length($enc) != 32;
    my $cipher = eval { versiegeln($enc, $klartext) };
    return 0 if !defined $cipher;
    my $lock = _sperre($dir);
    my $k = _korb($dir, 1);
    $k->{eintraege}{$key} = { cipher => $cipher, version => ($pin->{version} // 0) + 0, (defined $hash ? (hash => $hash) : ()) };
    _korb_speichern($dir, $k);
    return 1;
}

sub ausstehend {
    my ($dir) = @_;
    my $e = _korb($dir, 0)->{eintraege};
    return [ map { { entry_key => $_, key_version => $e->{$_}{version}, cipher => $e->{$_}{cipher} } } sort keys %$e ];
}

# Mit $gesendet (entry_key => Chiffretext, der tatsaechlich gesendete Stand)
# wird ein Eintrag nur geloescht, wenn er im Korb noch derselbe ist: wurde er
# waehrend des Requests durch einen neueren ersetzt, muss der bleiben.
sub bestaetigt {
    my ($dir, $keys, $gesendet) = @_;
    my $lock = _sperre($dir);
    my $k = _korb($dir, 1);
    for my $key (@{ $keys || [] }) {
        if (ref($gesendet) eq 'HASH') {
            my $e = $k->{eintraege}{$key};
            next if ref($e) eq 'HASH' && (!defined $gesendet->{$key} || ($e->{cipher} // '') ne $gesendet->{$key});
        }
        # Erst jetzt, nach der Quittung des Servers, gilt das Passwort als uebertragen.
        my $e = $k->{eintraege}{$key};
        $k->{hashes}{$key} = $e->{hash} if ref($e) eq 'HASH' && defined $e->{hash} && length $e->{hash};
        delete $k->{eintraege}{$key};
    }
    return _korb_speichern($dir, $k);
}

sub hash_geaendert {
    my ($dir, $hkey, $hex) = @_;
    my $alt = _korb($dir, 0)->{hashes}{$hkey};
    return (defined $alt && $alt eq $hex) ? 0 : 1;
}

# Anzeigenamen der Miniserver, wie sie in der WebUI des Servers stehen (auch
# benutzerdefinierte). Der Server schickt sie in der Poll-Antwort (vault_namen);
# hier landen sie in vault_namen.json und werden nur bei einer Aenderung
# geschrieben (die Ablage ist eine SD-Karte).
sub namen_speichern {
    my ($dir, $roh) = @_;
    return 0 if ref($roh) ne 'HASH';
    my %neu;
    for my $k (keys %$roh) {
        next if $k !~ /^ms[0-9]{1,3}\z/;
        my $v = $roh->{$k};
        next if !defined $v || ref($v) || $v eq '';
        $neu{$k} = substr($v, 0, 190);
    }
    my $pfad = _pfad($dir, 'vault_namen.json');
    my ($st, $alt) = _laden($pfad);
    my $json = JSON::PP->new->ascii->canonical;
    return 1 if $st eq 'ok' && $json->encode($alt) eq $json->encode(\%neu);
    my $lock = _sperre($dir);
    _speichern($pfad, \%neu);
    return 1;
}

# Hat der Server schon Anzeigenamen geschickt (auch eine leere Liste)?
sub namen_bekannt {
    my ($dir) = @_;
    my ($st) = _laden(_pfad($dir, 'vault_namen.json'));
    return $st eq 'ok' ? 1 : 0;
}

# Der Name des Miniservers in der WebUI oder undef, wenn der Server keinen kennt.
sub server_name {
    my ($dir, $msno) = @_;
    my ($st, $n) = _laden(_pfad($dir, 'vault_namen.json'));
    return undef if $st ne 'ok';
    my $v = $n->{"ms$msno"};
    return (defined $v && !ref($v) && length $v) ? $v : undef;
}

# Steht genau dieser Stand schon im Korb und wartet auf die Quittung des Servers?
sub hash_ausstehend {
    my ($dir, $hkey, $hex) = @_;
    my $e = _korb($dir, 0)->{eintraege}{$hkey};
    return (ref($e) eq 'HASH' && defined $e->{hash} && $e->{hash} eq $hex) ? 1 : 0;
}

sub hash_merken {
    my ($dir, $hkey, $hex) = @_;
    my $lock = _sperre($dir);
    my $k = _korb($dir, 1);
    $k->{hashes}{$hkey} = $hex;
    return _korb_speichern($dir, $k);
}

# LoxBerry::System liest general.json ohne utf8-Schicht: ein Umlaut kommt als
# zwei Zeichen (die UTF-8-Bytes) an, und JSON::PP->utf8 kodierte ihn dann ein
# zweites Mal. Hier wird, wenn alle Zeichen unter 256 liegen und die Folge
# gueltiges UTF-8 ist, zu echten Zeichen dekodiert; sonst bleibt der Wert
# unveraendert (ein echtes Latin-1-Zeichen ist kein gueltiges UTF-8).
sub zeichen {
    my ($s) = @_;
    return $s if !defined $s || $s =~ /[^\x00-\xff]/;
    my $d = eval { Encode::decode('UTF-8', Encode::encode('ISO-8859-1', $s), Encode::FB_CROAK() | Encode::LEAVE_SRC()) };
    return defined $d ? $d : $s;
}

# Nutzdaten eines Miniserver-Eintrags. Die Notiz nennt die Miniservernummer, damit
# der Betreiber im Tresor eindeutig erkennt, um welchen Miniserver es geht.
sub ms_klartext {
    my ($msno, $name, $user, $pass) = @_;
    return JSON::PP->new->canonical->utf8->encode({
        typ => 'ms', msno => $msno + 0, name => $name // '', user => $user // '', pass => $pass,
        note => "Miniserver Nr. $msno",
    });
}

# HMAC ueber den GANZEN Inhalt (Name, Benutzer, Passwort, Notiz) mit site.key: ein
# blosser SHA-256 waere fuer ein kurzes Passwort erratbar, und eine Aenderung des
# Namens in der WebUI soll den Eintrag ebenso neu uebertragen wie ein neues Passwort.
sub ms_hash {
    my ($sitekey, $klartext) = @_;
    return Digest::SHA::hmac_sha256_hex($klartext, $sitekey);
}

# Miniserver-Passwort einreihen, aber nur bei Aenderung und vorhandenem Pin.
# Der Hash (ms_hash) wandert mit dem Korbeintrag und wird erst gemerkt, wenn der
# Server den Eintrag QUITTIERT hat (bestaetigt()): Nur was wirklich angekommen
# ist, wird nicht noch einmal gesendet. Ohne Pin, bei einem Fehler oder ohne
# Quittung kommt derselbe Wert weiter dran. $name ist der Anzeigename aus der
# WebUI des Servers (server_name) bzw. der LoxBerry-Name, schon als Zeichenkette.
# Wirft nie; jeder Fehler (Sperre, Verschluesseln) ergibt 0.
sub ms_einreihen {
    my ($dir, $sitekey, $msno, $name, $user, $pass) = @_;
    return 0 if !defined $sitekey || !length($sitekey) || !defined $pass || !defined $msno;
    my $ok = eval {
        $user = zeichen($user);
        $pass = zeichen($pass);
        my $hkey = "ms$msno";
        my $klar = ms_klartext($msno, $name, $user, $pass);
        my $hash = ms_hash($sitekey, $klar);
        return 0 if !hash_geaendert($dir, $hkey, $hash);   # vom Server bestaetigt uebertragen
        return 0 if hash_ausstehend($dir, $hkey, $hash);   # schon im Korb, wartet auf die Quittung
        return 0 if !einreihen($dir, $hkey, $klar, $hash);
        1;
    };
    return $ok ? 1 : 0;
}

# Ergaenzt den Poll-Rumpf: Korb nur mit gueltigem Opt-in und nur wenn er
# nicht leer ist, Widerruf nur solange er offen ist. $eintraege = 0: der
# Server nimmt keine Passwoerter an (Antwort vault_eintraege 0, etwa ein
# aelterer Server), der Korb bleibt. Wirft nie.
sub rumpf_erweitern {
    my ($dir, $body, $eintraege) = @_;
    eval {
        if (optin_gueltig($dir) && (!defined $eintraege || $eintraege)) {
            my $liste = ausstehend($dir);
            $body->{vault} = $liste if @$liste;
        }
        $body->{vault_widerruf} = 1 if widerruf_offen($dir);
        1;
    };
    return;
}

# Wertet die Poll-Antwort aus und liefert Ereignisse als Liste von
# [kennung, text] (ohne Schluessel und Passwoerter). Gepinnt wird auch ohne
# Opt-in (Spec 2026-10-21-backup-tresor): die Backups brauchen den
# geprueften Schluessel des Tresors, das Opt-in betrifft nur die
# Passwoerter. Wirft nie: ein Fehler im Tresor darf den Sync nie verhindern.
sub antwort_verarbeiten {
    my ($dir, $site, $ans, $body) = @_;
    my @ev;
    return @ev if ref($ans) ne 'HASH';
    eval {
        if (ref($ans->{vault}) eq 'HASH') {
            my $vs = info_pruefen($dir, $site, $ans->{vault});
            if ($vs eq 'identitaet_geaendert' || $vs eq 'signatur_ungueltig') {
                require FM::Meldung;
                push @ev, ['vault_' . $vs, FM::Meldung->new('tresor_abgelehnt')];
            } elsif ($vs eq 'pin_defekt') {
                require FM::Meldung;
                push @ev, ['vault_pin_defekt', FM::Meldung->new('tresor_pin_defekt')];
            }
        }
        1;
    };
    eval {
        if (ref($ans->{vault_ok}) eq 'ARRAY') {
            my $gesendet;
            if (ref($body) eq 'HASH') {
                $gesendet = {};
                if (ref($body->{vault}) eq 'ARRAY') {
                    for my $e (@{ $body->{vault} }) { $gesendet->{ $e->{entry_key} } = $e->{cipher} if ref($e) eq 'HASH'; }
                }
            }
            bestaetigt($dir, $ans->{vault_ok}, $gesendet);
        }
        1;
    };
    eval { widerruf_quittiert($dir) if $ans->{vault_widerruf_ok}; 1 };
    eval { namen_speichern($dir, $ans->{vault_namen}) if ref($ans->{vault_namen}) eq 'HASH' && optin_gueltig($dir); 1 };
    return @ev;
}

1;
