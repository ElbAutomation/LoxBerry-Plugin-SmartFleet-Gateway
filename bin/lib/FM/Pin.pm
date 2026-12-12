package FM::Pin;
#
# Freigabe der Einstellungen durch die SecurePIN des LoxBerry.
#
# WARUM SERVERSEITIG UND NICHT NUR IM BROWSER:
#
# Ein Dialog, den JavaScript einblendet, ist eine Bequemlichkeit - wer die
# Anfrage von Hand schickt, umgeht ihn muehelos. Deshalb wird hier ein
# kurzlebiger Freigabeschein ausgestellt, und JEDE schreibende Aktion verlangt
# ihn. Ohne gueltigen Schein tut der Server nichts, egal was im Browser
# passiert ist.
#
# WAS DER SCHEIN IST: eine Zufallszeichenkette, die auf der Platte liegt, mit
# Ablaufzeitpunkt. Kein Abbild der PIN - die verlaesst LoxBerry::System nie,
# und sie waere das Letzte, was in einer Datei stehen sollte, die eine WebUI
# schreibt.
#
# WARUM ER ABLAEUFT: Ein Browserfenster bleibt offen. Ohne Ablauf gaebe die
# einmal eingegebene PIN dauerhaft frei - auch fuer den, der sich Stunden
# spaeter an dasselbe Geraet setzt.
use strict;
use warnings;
use File::Spec;

# Fuenfzehn Minuten. Lang genug fuer eine Einrichtung, kurz genug, dass ein
# vergessenes Fenster nicht den Rest des Tages offensteht.
use constant GUELTIG_SEK => 900;

sub _datei { my ($dir) = @_; return File::Spec->catfile($dir, 'pin.session'); }

# Stellt einen Schein aus. Der Aufrufer hat die PIN VORHER geprueft - dieses
# Modul sieht sie nie.
sub ausstellen {
    my ($dir) = @_;

    # 24 Byte aus /dev/urandom. Kein rand(): Ein vorhersagbarer Schein waere
    # kein Schein.
    my $roh;
    if (open(my $fh, '<:raw', '/dev/urandom')) {
        read($fh, $roh, 24);
        close $fh;
    }
    return undef if !defined $roh || length($roh) != 24;
    my $schein = unpack('H*', $roh);

    my $f   = _datei($dir);
    my $tmp = "$f.tmp.$$";
    my $bis = time() + GUELTIG_SEK;

    # umask VOR dem open, nicht chmod danach: Zwischen beiden laege die Datei
    # sonst kurz fuer alle lesbar. Dieselbe Ueberlegung wie bei tunnel.key.
    my $alt = umask(0077);
    my $ok = eval {
        open(my $fh, '>', $tmp) or die "FM::Pin: $tmp: $!\n";
        print {$fh} "$schein\n$bis\n" or die "FM::Pin: Schreiben: $!\n";
        close($fh) or die "FM::Pin: Schliessen: $!\n";
        rename($tmp, $f) or die "FM::Pin: Umbenennen: $!\n";
        1;
    };
    my $fehler = $@;
    umask($alt);
    die $fehler if !$ok;

    return $schein;
}

# Gilt dieser Schein? Alles andere als ein Treffer heisst nein.
sub gueltig {
    my ($dir, $schein) = @_;
    return 0 if !defined $schein || $schein !~ /\A[0-9a-f]{48}\z/;

    my $f = _datei($dir);
    return 0 if !-e $f;
    open(my $fh, '<', $f) or return 0;
    my $gespeichert = <$fh>;
    my $bis         = <$fh>;
    close $fh;
    return 0 if !defined $gespeichert || !defined $bis;
    chomp($gespeichert, $bis);

    return 0 if $bis !~ /\A[0-9]+\z/ || time() > $bis;

    # Konstante Laufzeit: Ein Vergleich, der beim ersten abweichenden Zeichen
    # abbricht, verraet ueber die Zeit, wie viele Zeichen stimmten. Bei 48
    # Hexzeichen ist das theoretisch; die Gewohnheit ist es nicht.
    return 0 if length($gespeichert) != length($schein);
    my $diff = 0;
    for my $i (0 .. length($schein) - 1) {
        $diff |= ord(substr($gespeichert, $i, 1)) ^ ord(substr($schein, $i, 1));
    }
    return $diff == 0 ? 1 : 0;
}

# Zieht den Schein ein - beim Verlassen der Seite oder nach einer Aktion, die
# ihn verbrauchen soll.
sub einziehen {
    my ($dir) = @_;
    unlink(_datei($dir));
    return 1;
}

1;
