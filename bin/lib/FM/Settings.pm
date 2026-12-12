package FM::Settings;
#
# Die Einstellungen des Betreibers - plugin.json im Konfigurationsverzeichnis.
#
# WARUM EINE ZWEITE DATEI NEBEN agent.json:
#
# Die beiden haben verschiedene Besitzer. agent.json gehoert dem AGENTEN: Sie
# entsteht bei der Anmeldung, traegt Standortkennung, Serveradresse und das
# Zertifikat, und fm_enroll.pl schreibt sie. plugin.json gehoert dem
# BETREIBER: Was er in der Plugin-Oberflaeche einstellt, und sonst nichts.
#
# Der praktische Unterschied zeigt sich beim Abmelden. Dabei verschwindet die
# Anmeldung - die Backup-Ablage, das Sammelintervall und der Support-Riegel
# sollen aber stehen bleiben, denn sie sind Entscheidungen dieses Geraets und
# nicht des Servers. Lagen sie in derselben Datei, waeren sie mit weg.
#
# ZWEI FELDER, DIE HIER NICHT LIEGEN: Standort und Server. Sie kommen aus dem
# Bereitstellungscode und sind keine Einstellung, sondern Identitaet.
#
# RUECKFALL AUF agent.json BEIM LESEN: Auf einer Installation, die vor dieser
# Aufteilung eingerichtet wurde, stehen die drei Werte noch dort. Ohne den
# Rueckfall waere ein Plugin-Update ein stiller Verlust - die Backups liefen
# weiter, gingen aber nicht mehr hoch. Geschrieben wird immer nur nach
# plugin.json; beim ersten Speichern wandert der Wert damit von selbst
# herueber.
use strict;
use warnings;
use File::Spec;
use JSON::PP;

# Was hierher gehoert. Ein Katalog, keine freie Menge: Wer ein Feld
# hinzufuegt, muss es hier eintragen - sonst faellt es beim Speichern still
# weg, und niemand sucht die Ursache in dieser Zeile.
# COLLECT_INTERVAL STEHT HIER NICHT MEHR, und das ist eine bewusste Grenze:
# Wie oft ein Standort Messwerte sammelt, bestimmt ausschliesslich der Server.
# Duerfte der Kunde es lokal heruntersetzen, koennte ein einzelner Standort
# den Server mit Daten ueberschuetten - und der Partner saehe die Ursache
# nicht, weil in seiner Oberflaeche etwas anderes staende als auf dem Geraet.
#
# ms_weglassen: general.json-Schluessel der Miniserver, die dieses Geraet
# NICHT uebertraegt, weil ein anderes Gateway des Standorts sie uebernimmt
# (FM::Miniserver::auswahl()).
#
# backup_store (Sicherungsordner) ist mit dem Backup im Datenstrom entfallen
# (Spec 2026-10-08-plugin-backup-datenstrom); ein Altbestand in plugin.json
# faellt beim naechsten Speichern still weg.
our @FELDER = qw(tunnel_erlaubt ms_weglassen);

sub _file { my ($dir) = @_; return File::Spec->catfile($dir, 'plugin.json'); }

sub load {
    my ($dir) = @_;
    my $f = _file($dir);
    my $out = {};

    if (-e $f && open(my $fh, '<:raw', $f)) {
        local $/;
        my $roh = <$fh>;
        close $fh;
        my $j = eval { JSON::PP->new->decode($roh) };
        # Kaputtes JSON ergibt eine leere Konfiguration, keinen Absturz: Die
        # Vorgabewerte greifen dann, und der Agent laeuft weiter. Eine
        # unlesbare Einstellungsdatei darf den Minutentakt nicht anhalten.
        $out = $j if ref($j) eq 'HASH';
    }

    return $out;
}

# Liest einen Wert - erst aus plugin.json, dann aus $agentcfg.
#
# $agentcfg ist die bereits geladene agent.json (FM::Config::load). Sie wird
# uebergeben statt hier erneut gelesen: Die Aufrufer haben sie ohnehin schon,
# und ein zweites Einlesen je Wert waere im Minutentakt spuerbar.
# KEIN RUECKFALL AUF agent.json FUER ms_weglassen: Welche Miniserver dieses
# Geraet uebertraegt, entscheidet sich an der Anlage, nicht beim Partner.
# Fuer die uebrigen Felder bleibt der Rueckfall bestehen; dort ist der Server
# die richtige Quelle.
our %NUR_LOKAL = (ms_weglassen => 1);

sub get {
    my ($dir, $feld, $agentcfg) = @_;
    my $s = load($dir);
    return $s->{$feld} if exists $s->{$feld};
    return undef if $NUR_LOKAL{$feld};
    return $agentcfg->{$feld} if ref($agentcfg) eq 'HASH' && exists $agentcfg->{$feld};
    return undef;
}

# Schreibt die Einstellungen. Nur Felder aus @FELDER, alles andere faellt weg.
#
# Geschrieben wird ueber eine temporaere Datei und rename: Ein Absturz
# mitten im Schreiben liesse sonst eine halbe JSON-Datei zurueck, und die
# waere beim naechsten Start unlesbar - dann stuenden alle Einstellungen
# wieder auf Vorgabe, ohne dass jemand weiss warum.
sub save {
    my ($dir, $werte) = @_;
    my $f    = _file($dir);
    my $tmp  = "$f.tmp.$$";

    my %rein;
    for my $k (@FELDER) {
        $rein{$k} = $werte->{$k} if exists $werte->{$k} && defined $werte->{$k};
    }

    my $json = JSON::PP->new->canonical->pretty->encode(\%rein);
    open(my $fh, '>:raw', $tmp) or die "FM::Settings: $tmp: $!\n";
    print {$fh} $json           or die "FM::Settings: Schreiben nach $tmp: $!\n";
    close($fh)                  or die "FM::Settings: Schliessen von $tmp: $!\n";
    rename($tmp, $f)            or die "FM::Settings: Umbenennen nach $f: $!\n";
    return 1;
}

1;
