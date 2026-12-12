package FM::Linfo;

# Die Kennzahlen des LoxBerry selbst.
#
# Gelesen wird nicht selbst gemessen, sondern was der Core ohnehin bereitstellt:
# Linfo liefert unter /system/tools/linfo/index.php?out=json eine JSON-Struktur
# mit Last, CPU, RAM, Prozessen, Mounts und Netzzaehlern.
#
# Die Struktur ist verschachtelt und nicht dokumentiert - der Katalog nennt
# deshalb Pfade als Arrayrefs, und pluck() laeuft sie ab. Ein Pfad, der ins
# Leere zeigt, ergibt undef und landet in der Fehlliste; er bringt den Sammler
# nicht zum Absturz.

use strict;
use warnings;
use HTTP::Tiny;
use JSON::PP;

my $UA;

sub _ua {
    return $UA if $UA;
    # Linfo laeuft auf demselben Geraet ueber localhost. Ein Timeout von 15
    # Sekunden ist grosszuegig und deckt eine belastete Maschine ab.
    $UA = HTTP::Tiny->new(agent => 'fm-agent/1.0', timeout => 15);
    return $UA;
}

# Arrays werden bewusst NICHT unterstuetzt: ein Schritt im Pfad ist immer ein
# Hash-Schluessel, nie ein Array-Index. Trifft pluck() auf ein Array (oder auf
# einen anderen Nicht-Hash: String, Zahl, ...), bricht es mit undef ab, statt
# zu dereferenzieren - das ist der Fall, der frueher in parse_value() per
# direktem $data->{...}-Zugriff am mountpct-Zweig vorbeiging und ein
# uncaught die ausloeste. Ein leerer Pfad ([]) durchlaeuft die Schleife gar
# nicht und gibt die uebergebene Struktur unveraendert zurueck, auch wenn sie
# kein Hash ist - das ist beabsichtigt, kommt aber aus dem Katalog nie vor.
sub pluck {
    my ($data, $path) = @_;
    return undef if !defined $data || ref($path) ne 'ARRAY';
    my $cur = $data;
    for my $step (@$path) {
        return undef if ref($cur) ne 'HASH';
        return undef if !exists $cur->{$step};
        $cur = $cur->{$step};
    }
    return $cur;
}

sub _num {
    my ($v) = @_;
    return undef if !defined $v || ref $v;
    return $v =~ /(-?[0-9]+(?:\.[0-9]+)?)/ ? $1 + 0 : undef;
}

sub _pct {
    my ($total, $free) = @_;
    $total = _num($total);
    $free  = _num($free);
    return undef if !defined $total || !defined $free || $total <= 0;
    my $p = ($total - $free) / $total * 100;
    # total < free ist eine unsinnige Eingabe, aber moeglich (fehlerhafte
    # Quelle, Race zwischen zwei Messungen). Ein unmoeglicher Messwert ist
    # keine Messung - lieber undef als eine negative oder ueber 100 liegende
    # Zahl, die spaeter in der Historie niemand einordnen kann.
    return undef if $p < 0 || $p > 100;
    # Zwei Nachkommastellen reichen; mehr taeuscht Genauigkeit vor.
    return sprintf('%.2f', $p) + 0;
}

sub parse_value {
    my ($pick, $data, $path) = @_;
    return undef if !defined $pick;

    if ($pick eq 'number') {
        return _num(pluck($data, $path));
    }
    if ($pick eq 'usedpct') {
        my $r = pluck($data, $path);
        return undef if ref($r) ne 'HASH';
        return _pct($r->{total}, $r->{free});
    }
    if ($pick eq 'swappct') {
        my $r = pluck($data, $path);
        return undef if ref($r) ne 'HASH';
        return _pct($r->{swapTotal}, $r->{swapFree});
    }
    if ($pick eq 'mountpct') {
        # Mounts kommen als Liste; gesucht wird der Eintrag mit dem passenden
        # Einhaengepunkt. Der Pfad aus dem Katalog ist hier der Einhaengepunkt
        # selbst, nicht ein Schluesselpfad.
        my $wanted = (ref($path) eq 'ARRAY' && @$path) ? $path->[0] : '/';
        # Ueber pluck() statt direktem $data->{Mounts}: ist $data kein Hash
        # (Array, String, Zahl - eine valide, aber unerwartet geformte JSON-
        # Antwort), wuerde ein direkter Zugriff mit einem uncaught die
        # abbrechen. pluck() faengt das ab und liefert undef.
        my $mounts = pluck($data, ['Mounts']);
        return undef if ref($mounts) ne 'ARRAY';
        for my $m (@$mounts) {
            next if ref($m) ne 'HASH';
            my $mp = $m->{mount} // $m->{mountpoint} // $m->{path};
            next if !defined $mp || $mp ne $wanted;
            return _num($m->{used_percent}) if defined $m->{used_percent};
            return _pct($m->{size}, $m->{free});
        }
        return undef;
    }
    if ($pick eq 'firsttemp') {
        # Linfo liefert 'Temps' als Liste - je nach Quelle (thermal_zone,
        # hwmon, ...) mit wechselnder Laenge und wechselnden Namen, kein
        # fester Schluessel. Gemessen an einem echten Raspberry Pi
        # (2026-09-18, loxberrypoolboy): genau EIN Eintrag
        # {"name":"cpu-thermal (thermal_zone0)","temp":40.894,"unit":"C"}.
        # Auf einer VM (keine Board-Sensoren) ist die Liste leer - dann
        # bewusst undef statt eines erfundenen Werts, dieselbe Regel wie
        # ueberall sonst in diesem Modul. Mehrere Eintraege (z.B. zusaetzlich
        # eine Festplattentemperatur ueber hwmon) waeren denkbar; der erste
        # bleibt die CPU-Temperatur, weil thermal_zone0 laut Kernel-Konvention
        # die Haupt-SoC-Zone ist.
        my $liste = pluck($data, $path);
        return undef if ref($liste) ne 'ARRAY' || !@$liste;
        my $erster = $liste->[0];
        return undef if ref($erster) ne 'HASH';
        return _num($erster->{temp});
    }
    return undef;
}

# Aus einer bereits geholten Struktur lesen - so ist der Weg ohne Netz testbar.
sub from_data {
    my ($data, $metrics) = @_;
    my (%values, @missing);
    for my $m (@$metrics) {
        my $v = parse_value($m->{pick}, $data, $m->{path});
        if (defined $v) { $values{ $m->{key} } = $v; }
        else            { push @missing, $m->{key}; }
    }
    return (\%values, \@missing);
}

# Liefert (\%values, \@missing, $err). $err ist undef im Erfolgsfall.
sub collect {
    my ($url, $metrics) = @_;
    my $r = _ua()->get($url);
    return ({}, [ map { $_->{key} } @$metrics ], "HTTP $r->{status}")
        if !$r->{success};
    my $data = eval { JSON::PP->new->decode($r->{content}) };
    return ({}, [ map { $_->{key} } @$metrics ], 'Antwort ist kein gueltiges JSON')
        if !$data;
    my ($v, $miss) = from_data($data, $metrics);
    return ($v, $miss, undef);
}

1;
