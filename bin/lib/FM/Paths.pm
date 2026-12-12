package FM::Paths;
#
# Wo die Laufzeitdaten liegen - und warum nicht dort, wo die Konfiguration
# liegt.
#
# DER GRUND IST DIE SPEICHERKARTE. Ein LoxBerry laeuft auf einem Raspberry mit
# SD-Karte. Die vertraegt eine begrenzte Zahl von Schreibvorgaengen, und sie
# faellt nicht mit einer Fehlermeldung aus, sondern liefert irgendwann falsche
# Daten. Gemessen auf einer laufenden Installation kamen allein aus dem
# Minutentakt rund 3200 Schreibvorgaenge am Tag zusammen: state.json bei jedem
# Poll, und der Spool wird bei jedem Kuerzen vollstaendig neu geschrieben.
#
# Nichts davon muss einen Neustart ueberleben:
#
#   seq            Der Server prueft die Sequenz nicht auf Monotonie, er
#                  speichert sie nur. Der Replay-Schutz laeuft ueber die
#                  Nonce-Tabelle.
#   desired        Kommt beim naechsten Poll wieder vom Server.
#   pending_acks   Ein erledigter Auftrag kann erneut zugestellt werden; die
#                  Zustellung ist ohnehin auf drei Versuche begrenzt.
#   ms_ident       Wird beim naechsten Sammellauf neu gelesen.
#   spool.jsonl    Noch nicht uebertragene Messwerte - im Normalbetrieb die
#                  der letzten Minute. Ein Neustart ist selten, die
#                  Schreiblast ist jede Minute.
#   *.lock         Sperrdateien, die neu entstehen. Eine ueberlebende Sperre
#                  aus einem abgebrochenen Lauf waere sogar schaedlich.
#   pin.session    Der Freigabeschein der SecurePIN. Er SOLL einen Neustart
#                  nicht ueberdauern.
#
# Was bleibt, wo es ist: site.key, tunnel.key, agent.json, plugin.json. Sie
# werden beim Koppeln und beim Speichern angefasst, sonst nie.
use strict;
use warnings;
use File::Spec;
use File::Path ();
use File::Copy ();

# /dev/shm ist der Ort, den der Core selbst benutzt - remoteconnect.pl,
# healthcheck.pl, mqtt_gateway.py, mqttfinder.pl und setloxberryid.pl legen
# ihre Laufzeitdaten dort ab.
#
# NICHT log/system_tmpfs: Der Name verspricht eine RAM-Disk, aber ob es eine
# ist, haengt von der Installation ab - auf einer VM ohne Karte liegt das
# Verzeichnis auf der Platte. Darauf laesst sich nichts aufbauen.
use constant SHM => '/dev/shm';

# Der Pluginordner wird NICHT geraten. Bei einer Namenskollision haengt der
# Core 01, 02, ... an, und zwei Installationen duerfen sich kein Verzeichnis
# teilen.
sub _ordner {
    my ($konfigdir) = @_;
    my @teile = File::Spec->splitdir($konfigdir);
    pop @teile while @teile && $teile[-1] eq '';
    return @teile ? $teile[-1] : 'smartfleet';
}

# Das Laufzeitverzeichnis, angelegt falls noetig.
#
# FAELLT AUF DAS KONFIGURATIONSVERZEICHNIS ZURUECK, wenn /dev/shm fehlt oder
# nicht beschreibbar ist. Das ist die schlechtere, aber funktionierende
# Variante: Lieber schreibt der Agent auf die Karte, als dass er stehenbleibt.
# Wer wissen will, was gerade gilt, ruft ist_ram() dazu.
sub laufzeit {
    my ($konfigdir) = @_;
    return $konfigdir if !defined $konfigdir || $konfigdir eq '';

    my $ziel = File::Spec->catdir(SHM, _ordner($konfigdir));

    if (-d SHM && -w SHM) {
        if (!-d $ziel) {
            # 0700: Im Verzeichnis liegt der PIN-Freigabeschein. /dev/shm ist
            # fuer alle lesbar, das Unterverzeichnis darf es nicht sein.
            my $alt = umask(0077);
            eval { File::Path::make_path($ziel); 1 };
            umask($alt);
        }
        return $ziel if -d $ziel && -w $ziel;
    }

    return $konfigdir;
}

sub ist_ram {
    my ($konfigdir) = @_;
    return laufzeit($konfigdir) ne $konfigdir ? 1 : 0;
}

# Einmalige Uebernahme aus dem Konfigurationsverzeichnis.
#
# VERSCHIEBEN, NICHT KOPIEREN: Bliebe die alte Datei liegen, stuenden nach
# einem Update zwei Zustaende nebeneinander, und welcher gilt, haengt davon
# ab, wer zuerst liest. Ein halb uebernommener Zustand ist schlimmer als
# gar keiner - deshalb wird jede Datei einzeln verschoben und ein
# Fehlschlag ignoriert: Dann bleibt sie eben, wo sie war, und der Agent
# arbeitet mit dem, was er findet.
our @UMZUG = qw(state.json spool.jsonl events.jsonl);

sub uebernehmen {
    my ($konfigdir) = @_;
    my $ziel = laufzeit($konfigdir);
    return 0 if $ziel eq $konfigdir;

    my $n = 0;
    for my $name (@UMZUG) {
        my $alt = File::Spec->catfile($konfigdir, $name);
        my $neu = File::Spec->catfile($ziel, $name);
        next if !-e $alt;
        next if -e $neu;          # im RAM steht schon einer - der gilt
        # move() UND NICHT rename(): /dev/shm ist ein anderes Dateisystem als
        # die Karte, und rename() kann Dateisystemgrenzen nicht ueberschreiten -
        # es scheitert dort mit EXDEV. Der Umzug waere stillschweigend
        # ausgefallen: Die alte Datei bliebe liegen, die neue entstuende im RAM,
        # und der gespeicherte Zustand waere weg. File::Copy::move faengt den
        # Fall ab und kopiert dann.
        $n++ if File::Copy::move($alt, $neu);
    }

    # Sperrdateien und der PIN-Schein ziehen NICHT um, sie werden geloescht:
    # Eine Sperre aus einem abgebrochenen Lauf wuerde den naechsten
    # blockieren, und ein Freigabeschein soll ein Update nicht ueberdauern.
    for my $name (qw(sync.lock collect.lock backup.lock spool.lock events.lock vault.lock
                     pin.session)) {
        unlink(File::Spec->catfile($konfigdir, $name));
    }

    return $n;
}

1;
