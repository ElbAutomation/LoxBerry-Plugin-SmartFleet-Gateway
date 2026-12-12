package FM::Backup::Pack;

# Fingerabdruck bilden - und Archive im alten Format schnueren.
#
# Gepackt wird seit dem Backup im Datenstrom von FM::Backup::Strom7z, nicht
# mehr mit der 7z-Kommandozeile. make_7z(), add_to_7z() und
# make_7z_encrypted() haben keinen Produktivpfad mehr: Die Tests brauchen sie
# fuer Archive, wie sie vor der Umstellung entstanden und auf den Servern
# liegen - FM::Restore muss die weiterhin einspielen koennen.
#
# Der Fingerabdruck ist NICHT der Hash des ZIP: ein ZIP traegt Zeitstempel,
# zweimal Packen derselben Dateien ergibt verschiedene Bytes. Der Vergleich
# "hat sich etwas geaendert" schluege damit immer an, und jeder Lauf luede
# erneut hoch. Er geht deshalb ueber den Inhalt - sortierte Zeilen
# pfad\0groesse\0sha256hex\n, darueber SHA-256.
#
# Der Hash des ZIP wird getrennt gebildet und dient nur dazu, die
# Uebertragung zu pruefen.

use strict;
use warnings;
use Digest::SHA qw(sha256_hex);
use Cwd ();

sub sha256_file {
    my ($pfad) = @_;
    return undef if !defined $pfad || !-f $pfad;
    my $d = eval { Digest::SHA->new(256)->addfile($pfad, 'b')->hexdigest };
    return $d;
}

sub fingerprint {
    my ($dateien, $encrypt) = @_;
    return sha256_hex('') if !$dateien || ref($dateien) ne 'ARRAY';

    my @zeilen;
    for my $d (@$dateien) {
        next if ref($d) ne 'HASH' || !defined $d->{path};
        push @zeilen, join("\0", $d->{path},
                                 defined $d->{size} ? $d->{size} : 0,
                                 defined $d->{sha256} ? $d->{sha256} : '')
                    . "\n";
    }
    # Der Verschluesselungszustand gehoert MIT in den Fingerabdruck. Sonst
    # aendert das Einschalten der Option nichts - die Klartextdateien sind
    # ja dieselben -, es entstuende keine neue Generation, und auf dem
    # Server bliebe fuer immer die unverschluesselte Kopie liegen.
    push @zeilen, "\0encrypt\0" . ($encrypt ? 1 : 0) . "\n";
    return sha256_hex(join '', sort @zeilen);
}

# Ein fester Kennwert im Manifest des LoxBerry-Eigenbackups (siehe
# FM::Restore) - eine Konstante statt eines an zwei Stellen wiederholten
# Strings, damit Schreiben und Pruefen nie auseinanderlaufen.
use constant MANIFEST_TYP => 'smartfleet-loxberry-backup';

# Ist 7z da? Ohne es entsteht KEIN Paket - weder verschluesselt noch nicht,
# seit dieses Werkzeug seit 2026-09-18 fuer JEDES Backup zustaendig ist
# (vorher packte "zip" die unverschluesselten Faelle). Ein stiller Rueckfall
# auf ein anderes Werkzeug waere die schlimmste Antwort: der Partner hielte
# ein Backup fuer vorhanden, das nie entstand.
sub have_7z {
    my $rc = system('sh', '-c', 'command -v 7z >/dev/null 2>&1');
    return $rc == 0 ? 1 : 0;
}

# Packt EXAKT die uebergebenen Dateien (relativ zum aktuellen
# Arbeitsverzeichnis) in ein natives, unverschluesseltes 7z-Archiv. Was
# nicht in der Liste steht, kommt nicht mit - kein 7z-Ausschlussschalter
# noetig.
#
# KEIN Produktivpfad mehr: Seit dem 2026-09-18 ist auch das
# LoxBerry-Eigenbackup verschluesselt (make_7z_encrypted mit Dateiliste,
# siehe fm_backup.pl). Diese Funktion bleibt, weil die Tests
# unverschluesselte Archive brauchen - unter anderem, um zu belegen, dass
# FM::Restore ein solches weiterhin einspielen kann (bestehende Backups
# von vor der Umstellung).
sub make_7z {
    my ($dateiliste, $zieldatei) = @_;
    return (0, 0) if ref($dateiliste) ne 'ARRAY' || !@$dateiliste;
    return (0, 0) if !have_7z();

    unlink $zieldatei if -e $zieldatei;
    my $rc = system('7z', 'a', '-t7z', '-bso0', '-bsp0', $zieldatei, @$dateiliste);
    if ($rc != 0) {
        unlink $zieldatei if -e $zieldatei;
        return (0, 0);
    }
    my $sz = -s $zieldatei;
    return (0, 0) if !$sz;
    return (1, $sz);
}

# Fuegt EINE weitere Datei zu einem bestehenden (oder neuen) 7z-Archiv hinzu -
# fuer das Manifest des LoxBerry-Eigenbackups, das NICHT im
# Konfigurationsverzeichnis selbst liegen soll (siehe fm_backup.pl). $ziel
# muss absolut sein, weil hier ins Manifest-Verzeichnis gewechselt wird -
# sonst wuerde manifest.json mit dem Pfad des VORIGEN Arbeitsverzeichnisses
# im Archiv landen statt als eigenstaendiger Eintrag ganz oben.
# Das vierte Argument ist das Passwort und optional. Es MUSS mitkommen, wenn
# $zieldatei mit -mhe=on erzeugt wurde: Ohne -p koennte 7z den bereits
# verschluesselten Kopf nicht lesen. Ein -mhe=on-Schalter ist beim Anhaengen
# dagegen NICHT noetig - gemessen: Kopf- und Dateinamenverschluesselung
# bleiben fuer BEIDE Eintraege erhalten (Auflisten mit falschem Passwort
# zeigt danach keinen der Namen, mit dem richtigen beide).
#
# Ein LEERES Passwort darf NICHT als '-p' mitgehen, sondern gar nicht -
# ebenfalls gemessen: "7z a -p''" fragt interaktiv nach einem Passwort und
# bricht ohne Terminal mit "Break signaled" ab (rc 255). Beim Entpacken ist
# ein leeres -p harmlos, beim Packen nicht; die Asymmetrie ist der Grund
# fuer diese Zeile.
sub add_to_7z {
    my ($zieldatei, $verzeichnis, $dateiname, $passwort) = @_;
    return 0 if !-f "$verzeichnis/$dateiname";
    return 0 if !have_7z();

    my $vorher = Cwd::getcwd();
    chdir $verzeichnis or return 0;
    my @pw_arg = (defined $passwort && $passwort ne '') ? ('-p' . $passwort) : ();
    my $rc = system('7z', 'a', '-t7z', @pw_arg, '-bso0', '-bsp0', $zieldatei, $dateiname);
    chdir $vorher;
    return $rc == 0 ? 1 : 0;
}

# Packt verschluesselt, natives 7z-Format statt ZIP-AES (Umstellung
# 2026-09-18: 7z ist ohnehin schon Pflichtpaket, ein zweiter Container ohne
# Grund). "-mhe=on" verschluesselt zusaetzlich Dateinamen und Header - bei
# ZIP-AES blieb die Verzeichnisstruktur immer im Klartext lesbar (siehe
# CLAUDE.md), das war eine bekannte, jetzt geschlossene Luecke.
#
# Wie zuvor arbeitet 7z relativ zum Arbeitsverzeichnis: der Aufrufer
# wechselt vorher nach $quelldir und uebergibt $zieldatei absolut.
#
# $quelle ist entweder ein Verzeichnis ('.' beim Miniserver-Zweig, dessen
# Wegwerfverzeichnis ausschliesslich zu sichernde Dateien enthaelt) ODER
# eine ARRAY-Referenz mit Dateinamen. Die Dateiliste braucht das
# LoxBerry-Eigenbackup (seit 2026-09-18 ebenfalls verschluesselt): Sein
# Quellverzeichnis ist das ECHTE Konfigurationsverzeichnis, in dem auch
# *.lock und pin.session liegen. Mit '.' kaemen die mit - die Ausschluesse
# ergeben sich allein daraus, dass sie nicht in der Liste stehen (Spec,
# Abschnitt C), und ein 7z-Ausschlussschalter bleibt unnoetig.
sub make_7z_encrypted {
    my ($quelle, $zieldatei, $passwort) = @_;
    my @quellen;
    if (ref($quelle) eq 'ARRAY') {
        return (0, 0, 'leere Dateiliste') if !@$quelle;
        @quellen = @$quelle;
    }
    else {
        return (0, 0, 'kein Quellverzeichnis') if !-d $quelle;
        @quellen = ($quelle);
    }
    return (0, 0, 'leeres Passwort')
        if !defined $passwort || $passwort eq '';
    return (0, 0, '7z fehlt') if !have_7z();

    unlink $zieldatei if -e $zieldatei;

    # Das Passwort geht als Argument mit und ist damit kurzzeitig in der
    # Prozessliste sichtbar - auf dem LoxBerry hinnehmbar (siehe Begruendung
    # der Vorgaengerfassung). system() mit Argumentliste, keine Shell-Zeile.
    my $rc = system('7z', 'a', '-t7z', '-mhe=on',
                    '-p' . $passwort, '-bso0', '-bsp0',
                    $zieldatei, @quellen);
    if ($rc != 0) {
        unlink $zieldatei if -e $zieldatei;
        return (0, 0, "7z meldete $rc");
    }
    my $sz = -s $zieldatei;
    return (0, 0, 'leeres Paket') if !$sz;
    return (1, $sz, undef);
}

1;
