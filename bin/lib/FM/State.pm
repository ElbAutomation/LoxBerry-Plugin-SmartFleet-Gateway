package FM::State;

# Laufzeitzustand des Agents: Sequenznummer, offene Quittungen, zuletzt
# empfangener Sollzustand.
#
# Das liegt bewusst NEBEN der Konfiguration in einer eigenen Datei: die
# Konfiguration aendert sich fast nie, der Zustand jede Minute. Getrennte
# Dateien bedeuten, dass ein Schreibfehler im Zustand die Anmeldung des
# Standorts nicht gefaehrdet.

use strict;
use warnings;
use JSON::PP;
use File::Spec;
use File::Path qw(make_path);
use Fcntl qw(:flock O_RDWR O_CREAT);

sub _file { my ($dir) = @_; return File::Spec->catfile($dir, 'state.json'); }

sub load {
    my ($dir) = @_;
    my $default = { seq => 0, pending_acks => [], desired => {} };
    my $f = _file($dir);
    return $default if !-e $f;
    open my $fh, '<:raw', $f or return $default;
    local $/;
    my $raw = <$fh>;
    close $fh;
    # ->utf8: die Datei enthaelt echte UTF-8-Bytes (siehe save() unten) - ohne
    # diesen Schalter zerlegt JSON::PP jedes Mehrbytezeichen in einzelne
    # Latin1-Zeichen. Gefunden 2026-09-10: dieselbe Klasse Fehler wie in
    # FM::Miniserver::identity() (siehe dort), hier aber besonders tueckisch -
    # die Datei selbst blieb korrekt (ein doppelt falsch dekodiertes und dann
    # wieder ohne ->utf8 gespeichertes Zeichenpaar landet bytegleich mit dem
    # Original auf der Platte), nur jeder GELADENE Wert war ab dem naechsten
    # Prozessstart falsch - bis er erneut (mit ->utf8) korrekt kodiert wurde,
    # etwa im Sync-Request, wo daraus sichtbar "Ã..." statt "Ü..." wurde.
    my $s = eval { JSON::PP->new->utf8->decode($raw) };
    # Ein kaputter Zustand darf den Agent nicht dauerhaft lahmlegen - lieber
    # bei null anfangen als jede Minute sterben.
    return $default if !$s || ref($s) ne 'HASH';
    # seq muss eine nichtnegative ganze Zahl sein, sonst faellt sie auf 0
    # zurueck - genau wie pending_acks und desired auf ihren Typ. Ohne diese
    # Pruefung ueberlebt ein als Zeichenkette korrumpiertes seq unveraendert,
    # und Perls magisches String-Autoincrement ("abc"++ wird zu "abd")
    # laesst die Sequenz in fm_sync.pl lautlos zu Unsinn mutieren, statt
    # sauber bei null anzufangen.
    $s->{seq} = 0
        if ref($s->{seq}) ne '' || !defined($s->{seq}) || $s->{seq} !~ /\A[0-9]+\z/;
    $s->{pending_acks} = [] if ref($s->{pending_acks}) ne 'ARRAY';
    $s->{desired}      = {} if ref($s->{desired})      ne 'HASH';
    return $s;
}

sub save {
    my ($dir, $state) = @_;
    make_path($dir) if !-d $dir;
    my $f   = _file($dir);
    my $tmp = "$f.new.$$";
    open my $fh, '>:raw', $tmp or die "FM::State: $tmp nicht schreibbar: $!\n";
    # ->utf8: siehe load() oben - symmetrisch zum Decoder dort, sonst haengt
    # die Richtigkeit der Datei vom Zufall ab (siehe Kommentar dort).
    print {$fh} JSON::PP->new->canonical->utf8->encode($state);
    close $fh or die "FM::State: $tmp nicht geschlossen: $!\n";
    chmod 0600, $tmp;
    rename $tmp, $f or die "FM::State: $tmp nicht nach $f verschiebbar: $!\n";
    return 1;
}

# Nicht blockierende Sperre. Der zweite Lauf beendet sich sofort und still,
# statt sich anzustellen - bei einem Minutentakt ist Anstellen sinnlos.
#
# Der Name trennt die Sperren: Sammler und Transporter laufen beide aus
# cron.01min und duerfen sich nicht gegenseitig blockieren - jeder aber nur
# einmal gleichzeitig. Ohne Namen (der bestehende Aufruf in fm_sync.pl) bleibt
# es bei 'sync.lock' wie bisher.
sub lock {
    my ($dir, $name) = @_;
    $name = 'sync' if !defined $name || $name !~ /\A[a-z]+\z/;
    make_path($dir) if !-d $dir;
    my $lf = File::Spec->catfile($dir, "$name.lock");
    open my $fh, '>>', $lf or return undef;
    if (!flock($fh, LOCK_EX | LOCK_NB)) {
        close $fh;
        return undef;
    }
    return $fh;
}

1;
