package FM::Geraeteupdate;
# Updates der Geraete, LoxBerry-Teil (Spec 2026-10-06-geraete-updates, 4).
#
# AUSNAHME von der Plugin-Regel "nichts anfassen, was der Core verwaltet"
# (Nutzervorgabe 2026-10-06, docs/projekt/client-erfahrungen.md): genau zwei
# Handgriffe - die EIGENE Auto-Update-Stufe in der Plugin-Datenbank setzen und
# plugininstall.pl fuer sich selbst starten. Der Core hat dafuer keine
# Schnittstelle, eine Core-Aenderung ist nicht gewollt.
use strict;
use warnings;
use File::Spec;
use JSON::PP ();

# Stufe nach dem Sollzustand: auto an -> 3 (Releases), aus -> 2 (nur melden).
# Fehlt der Block (aelterer Server), bleibt die Stufe unberuehrt.
sub soll_stufe {
    my ($desired) = @_;
    return undef if ref($desired) ne 'HASH' || ref($desired->{update}) ne 'HASH';
    return $desired->{update}{auto} ? 3 : 2;
}

# release.cfg des Plugins (Format wie der Core sie liest).
sub release_cfg {
    my ($text) = @_;
    return undef if !defined $text || $text !~ /^\s*\[AUTOUPDATE\]/m;
    my ($v) = $text =~ /^\s*VERSION\s*=\s*(\S+)/m;
    my ($a) = $text =~ /^\s*ARCHIVEURL\s*=\s*(\S+)/m;
    return undef if !$v || !$a;
    return { version => $v, archiv => $a };
}

# Numerischer Vergleich X.Y.Z; Anhaenge (-beta) zaehlen nicht.
sub vergleich {
    my ($x, $y) = @_;
    my @a = map { /^(\d+)/ ? $1 : 0 } split /\./, (defined $x ? $x : '');
    my @b = map { /^(\d+)/ ? $1 : 0 } split /\./, (defined $y ? $y : '');
    for my $i (0 .. 2) {
        my $c = ($a[$i] || 0) <=> ($b[$i] || 0);
        return $c if $c;
    }
    return 0;
}

# Setzt die eigene Stufe ueber LoxBerry::System::PluginDB - nur bei Abweichung
# (jeder Schreibvorgang kostet die SD-Karte). Gespeichert als Text wie im Core.
# _dbfile nur fuer Tests (Kopie der Datenbank). Liefert (geschrieben, alt, neu).
sub stufe_setzen {
    my (%a) = @_;
    my $soll = "$a{soll}";
    my $ok = eval { require LoxBerry::System::PluginDB; 1 };
    return (0, undef, $soll) if !$ok || !$a{md5};
    my %p = (md5 => $a{md5});
    $p{_dbfile} = $a{_dbfile} if $a{_dbfile};
    my $plugin = LoxBerry::System::PluginDB->plugin(%p);
    return (0, undef, $soll) if !$plugin;
    my $alt = $plugin->{autoupdate};
    return (0, $alt, $soll) if defined $alt && "$alt" eq $soll;
    $plugin->{autoupdate} = $soll;
    $plugin->save;
    return (1, $alt, $soll);
}

# "Jetzt aktualisieren": ZIP der neueren Version in den eigenen Temp-Ordner
# laden und den Start von plugininstall.pl an den Aufrufer geben (starter).
sub update_starten {
    my (%a) = @_;
    require FM::Meldung;
    my $r = $a{release} or return (0, FM::Meldung->new('job_update_keine_releasecfg'));
    return (1, FM::Meldung->new('job_update_aktuell')) if vergleich($r->{version}, $a{laufend}) <= 0;
    my ($st, $zip) = $a{holen}->($r->{archiv});
    return (0, FM::Meldung->new('job_update_archiv_http', defined $st ? $st : '-'))
        if !defined $st || $st != 200 || !defined $zip || $zip eq '';
    # fester Name: das naechste Update ueberschreibt ihn (Laufzeitordner = RAM-Disk)
    my $datei = File::Spec->catfile($a{temp}, 'smartfleet-update.zip');
    open my $fh, '>:raw', $datei or return (0, FM::Meldung->new('job_update_archiv_ablage'));
    print {$fh} $zip;
    close $fh or return (0, FM::Meldung->new('job_update_archiv_ablage'));
    $a{starter}->($datei, $a{md5}) or return (0, FM::Meldung->new('job_update_nicht_gestartet'));
    return (1, FM::Meldung->new('job_update_gestartet', $r->{version}));
}

# Eigener Eintrag des Plugins aus der Plugin-Datenbank (nur lesend):
# md5, Version, Auto-Update-Stufe, RELEASECFG. Ordnername als Argument, im
# Plugin $LoxBerry::System::lbpplugindir. undef ohne LoxBerry.
sub eigene {
    my ($ordner) = @_;
    my $ok = eval { require LoxBerry::System; 1 };
    return undef if !$ok || !defined &LoxBerry::System::plugindata;
    no warnings 'once';
    $ordner = $LoxBerry::System::lbpplugindir if !defined $ordner;
    return undef if !defined $ordner;
    my $d = eval { LoxBerry::System::plugindata($ordner) };
    return undef if ref($d) ne 'HASH' || !$d->{PLUGINDB_MD5_CHECKSUM};
    return {
        md5        => $d->{PLUGINDB_MD5_CHECKSUM},
        version    => $d->{PLUGINDB_VERSION},
        stufe      => $d->{PLUGINDB_AUTOUPDATE},
        releasecfg => $d->{PLUGINDB_RELEASECFG},
    };
}

# Verfuegbare Version laut release.cfg, hoechstens einmal am Tag abgerufen
# (Spec 4.3). Der letzte bekannte Stand liegt im Laufzeitordner
# (release_check.json, RAM-Disk) und bleibt, wenn ein Abruf scheitert.
sub verfuegbar_pruefen {
    my ($rt, $now, $url, $holen) = @_;
    return undef if !defined $url || $url eq '';
    my $f = File::Spec->catfile($rt, 'release_check.json');
    my $stand = {};
    if (open my $fh, '<', $f) {
        local $/;
        $stand = eval { JSON::PP->new->decode(scalar <$fh>) } || {};
        close $fh;
    }
    return $stand->{version} if $stand->{zeit} && $now - $stand->{zeit} < 86400;
    my ($st, $text) = $holen->($url);
    my $r = (defined $st && $st == 200) ? release_cfg($text) : undef;
    $stand = { zeit => $now + 0, version => $r ? $r->{version} : $stand->{version} };
    if (open my $fh, '>', $f) {
        print {$fh} JSON::PP->new->encode($stand);
        close $fh;
    }
    return $stand->{version};
}

1;
