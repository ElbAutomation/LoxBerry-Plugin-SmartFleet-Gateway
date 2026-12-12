package FM::Backup::Fehlliste;
# Nicht gesicherte Dateien eines Backup-Laufs: Meldung mit den ersten zwei
# Dateien und Grund, Detail mit allen. Gegenstueck der Firmware
# (fm_core/fm_bkfehl.c), dieselben Regeln und dieselben Grund-Codes; Faelle in
# tests/perl/t_108_backup_fehlliste.t und tests/esp32/t_bkfehl.c.
#
# Ein Eintrag ist { pfad => '/prog/x', status => <HTTP-Status> } - status 0
# heisst keine Antwort (HTTP::Tiny meldet dann 599).
use strict;
use warnings;
use utf8;
use FM::Meldung;

use constant TEXT_MAX   => 170;    # Zeichen; msg am Server VARCHAR(190)
use constant DETAIL_MAX => 1500;   # Zeichen; der Server nimmt 2000
my @STUFEN = (48, 36, 24, 20);

# Pfad ueber $max Zeichen: Anfang, "…", Ende; der Dateiname bleibt ganz,
# solange vorn noch 5 Zeichen bleiben.
sub kurz {
    my ($p, $max) = @_;
    $p //= '';
    my $z = length $p;
    return $p if $z <= $max || $max < 8;
    my $vorn = int(($max - 1) * 45 / 100);
    my $hinten = $max - 1 - $vorn;
    my $name = $p =~ m{/([^/]*)\z} ? length $1 : 0;
    if ($name > $hinten) {
        $hinten = $name < $max - 6 ? $name : $max - 6;
        $vorn = $max - 1 - $hinten;
    }
    return substr($p, 0, $vorn) . "\x{2026}" . substr($p, $z - $hinten);
}

sub grund {
    my ($e) = @_;
    my $st = $e->{status} // 0;
    $st = 0 if $st == 599;
    return $st ? FM::Meldung->new('grund_datei_http', $st) : FM::Meldung->new('grund_datei_keine_antwort');
}

sub _bauen {
    my ($wer, $l, $fehlend, $gesamt, $max) = @_;
    my @d1 = (kurz($l->[0]{pfad}, $max), grund($l->[0]));
    if (@$l == 1 || $fehlend <= 1) {
        return FM::Meldung->new('backup_unvollstaendig_1', $wer, $fehlend, $gesamt, @d1) if $fehlend <= 1;
        return FM::Meldung->new('backup_unvollstaendig_1_mehr', $wer, $fehlend, $gesamt, @d1, $fehlend - 1);
    }
    my @d2 = (kurz($l->[1]{pfad}, $max), grund($l->[1]));
    return FM::Meldung->new('backup_unvollstaendig_2', $wer, $fehlend, $gesamt, @d1, @d2) if $fehlend == 2;
    return FM::Meldung->new('backup_unvollstaendig_2_mehr', $wer, $fehlend, $gesamt, @d1, @d2, $fehlend - 2);
}

# meldung($wer, \@eintraege, $fehlend, $gesamt) -> FM::Meldung
sub meldung {
    my ($wer, $l, $fehlend, $gesamt) = @_;
    $l ||= [];
    return FM::Meldung->new('backup_unvollstaendig', $wer, $fehlend, $gesamt) if !@$l || !$fehlend;
    my $m;
    for my $max (@STUFEN) {
        $m = _bauen($wer, $l, $fehlend, $gesamt, $max);
        # Grenze ohne den Namen davor, wie in der Firmware ohne "Miniserver <n>: "
        my $text = "$m";
        $text =~ s/\A\Q$wer\E: //;
        last if length($text) <= TEXT_MAX;
    }
    return $m;
}

# detail(\@eintraege, $fehlend) -> Text, eine Zeile je Datei "pfad (grund)"
sub detail {
    my ($l, $fehlend) = @_;
    $l ||= [];
    my ($out, $gezeigt) = ('', 0);
    for my $e (@$l) {
        my $z = ($out eq '' ? '' : "\n") . ($e->{pfad} // '') . ' (' . grund($e) . ')';
        last if length($out) + length($z) + 24 >= DETAIL_MAX;
        $out .= $z;
        $gezeigt++;
    }
    $out .= ($out eq '' ? '' : "\n") . 'und ' . ($fehlend - $gezeigt) . ' weitere' if ($fehlend // 0) > $gezeigt;
    return $out;
}

1;
