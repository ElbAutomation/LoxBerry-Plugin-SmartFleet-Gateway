package FM::Config;

# Lokale Konfiguration des Agents und der Bereitstellungscode.
#
# Die Konfiguration liegt als JSON im Konfigverzeichnis des Plugins. Sie
# enthaelt Standortkennung, Server-URL und die Kette - kein Geheimnis. Das
# einzige Geheimnis ist site.key daneben, und der verlaesst den LoxBerry nie.

use strict;
use warnings;
use JSON::PP;
use File::Spec;
use File::Path qw(make_path);
use FM::B64 qw(b64u_decode);

sub _file { my ($dir) = @_; return File::Spec->catfile($dir, 'agent.json'); }
sub keyfile { my ($dir) = @_; return File::Spec->catfile($dir, 'site.key'); }

sub load {
    my ($dir) = @_;
    my $f = _file($dir);
    return {} if !-e $f;
    open my $fh, '<:raw', $f or die "FM::Config: $f nicht lesbar: $!\n";
    local $/;
    my $raw = <$fh>;
    close $fh;
    return {} if !defined $raw || $raw eq '';
    my $c = eval { JSON::PP->new->decode($raw) };
    die "FM::Config: $f ist kein gueltiges JSON\n" if !$c;
    # Ein Server auf einem LoxBerry (Bereitstellungscode mit "l":1) hat ein
    # selbst signiertes Zertifikat. Hier gesetzt statt in jedem Skript, das
    # mit dem Server spricht: Jedes laedt seine Konfiguration ueber diese
    # Funktion, keines kann es vergessen.
    require FM::Http;
    FM::Http::verify_ssl(!$c->{lb_server});
    return $c;
}

sub save {
    my ($dir, $cfg) = @_;
    make_path($dir) if !-d $dir;
    my $f = _file($dir);
    my $tmp = "$f.new.$$";
    open my $fh, '>:raw', $tmp or die "FM::Config: $tmp nicht schreibbar: $!\n";
    print {$fh} JSON::PP->new->canonical->pretty->encode($cfg);
    close $fh or die "FM::Config: $tmp nicht geschlossen: $!\n";
    chmod(0600, $tmp) == 1 or die "FM::Config: Rechte von $tmp nicht setzbar: $!\n";
    # Erst schreiben, dann umbenennen: ein Stromausfall mittendrin darf keine
    # halbe Konfiguration hinterlassen, sonst faellt der Standort aus der Flotte.
    rename $tmp, $f or die "FM::Config: $tmp nicht nach $f verschiebbar: $!\n";
    return 1;
}

# Bereitstellungscode: FM1-<b64url von {"u":...,"t":...,"f":...}>
sub parse_code {
    my ($code) = @_;
    die "FM::Config: leerer Bereitstellungscode\n" if !defined $code || $code eq '';
    $code =~ s/\s+//g;
    die "FM::Config: Bereitstellungscode beginnt nicht mit FM1-\n" if $code !~ s/^FM1-//;
    my $json = eval { b64u_decode($code) };
    die "FM::Config: Bereitstellungscode ist kein gueltiges base64url\n" if !defined $json;
    my $p = eval { JSON::PP->new->decode($json) };
    die "FM::Config: Bereitstellungscode enthaelt kein gueltiges JSON\n" if !$p;
    for my $f (qw(u t f)) {
        die "FM::Config: Bereitstellungscode ist unvollstaendig (Feld $f fehlt)\n"
            if !defined $p->{$f} || $p->{$f} eq '';
    }
    # Der Code wandert per Zwischenablage. Ueber einen unverschluesselten
    # Kanal wuerde der Token preisgegeben - deshalb nur https.
    #
    # Ausnahme nur fuer den Ende-zu-Ende-Durchstich (tests/e2e/): PHPs
    # eingebauter Webserver kann kein TLS. FM_ALLOW_HTTP muss dafuer
    # ausdruecklich gesetzt sein - im Produktivbetrieb ist die Variable nie
    # gesetzt, die Pruefung bleibt scharf.
    die "FM::Config: nur https ist zulaessig\n"
        if $p->{u} !~ m{^https://} && !$ENV{FM_ALLOW_HTTP};
    # "l":1 - der Server laeuft auf einem LoxBerry (LoxBerry-Server-Plugin,
    # nur fuer interne Tests) mit selbst signiertem Zertifikat.
    return { url => $p->{u}, token => $p->{t}, fp => $p->{f}, lb => ($p->{l} ? 1 : 0) };
}

# Pfadpraefix aus einer Basis-URL ziehen. Ein auf Shared Hosting typisches
# Deployment in einem Unterverzeichnis (https://host/fleet) muss den
# signierten Pfad um genau dieses Praefix ergaenzen - der Server sieht in
# REQUEST_URI immer den vollen Pfad inklusive Unterverzeichnis. Liegt der
# Server auf dem Domain-Root, ist das Praefix die leere Zeichenkette.
#
#   https://host/fleet   -> /fleet
#   https://host/fleet/  -> /fleet   (abschliessender Schraegstrich faellt weg)
#   https://host         -> ''       (kein Pfad)
#   https://host:8443/fleet -> /fleet (Portangabe gehoert zur Autoritaet, nicht zum Pfad)
sub path_prefix {
    my ($url) = @_;
    return '' if !defined $url || $url eq '';
    my ($path) = $url =~ m{^[a-zA-Z][a-zA-Z0-9+.-]*://[^/]+(/.*)?$};
    return '' if !defined $path || $path eq '';
    $path =~ s{/+$}{};
    return $path;
}

1;
