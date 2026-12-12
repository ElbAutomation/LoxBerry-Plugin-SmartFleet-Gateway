package FM::Selftest;

# Der Nachweis, dass die Backup-Ablage des Servers wirklich gesperrt ist.
#
# Warum der Agent das macht und nicht der Server: der Server braeuchte dafuer
# einen ausgehenden HTTP-Aufruf, und weder curl noch allow_url_fopen
# gehoeren zum kleinsten gemeinsamen Nenner. Der Agent hat HTTP::Tiny
# immer - und er prueft von AUSSEN, also genau so, wie ein Angreifer es
# taete. Ein serverseitiger Aufruf koennte an der Sperre vorbei aufs
# Dateisystem greifen und einen Schutz bescheinigen, den es nicht gibt.
#
# Der Server nennt die zu pruefende URL. Damit er daraus kein Werkzeug
# machen kann, den Agenten beliebige Adressen abrufen zu lassen, wird sie
# streng gegen die konfigurierte Server-Basis geprueft.

use strict;
use warnings;
use HTTP::Tiny;

sub allowed {
    my ($base, $url) = @_;
    return 0 if !defined $base || $base eq '';
    return 0 if !defined $url  || $url  eq '';
    return 0 if $url !~ m{\Ahttps?://}i;

    my $praefix = $base;
    $praefix =~ s{/+\z}{};
    $praefix .= '/';

    # Nur wenn die URL mit "<basis>/" beginnt. Das "/" ist wesentlich:
    # ohne es passierte https://fm.example.org.boese.net die Pruefung.
    return 0 if index($url, $praefix) != 0;
    return 1;
}

# Liefert den Statuscode oder undef, wenn gar nichts zu holen war.
# Eigener HTTP::Tiny (kurzer Zeitrahmen), aber dieselbe Zertifikatspruefung
# wie FM::Http: Gegen einen Server auf einem LoxBerry ("l":1) ist sie aus.
# Sonst scheiterte der Abruf am selbst signierten Zertifikat, der Server
# bekaeme nie sein 403 bestaetigt und wiese jedes Backup ab.
sub _ua {
    require FM::Http;
    return HTTP::Tiny->new(agent => 'fm-agent/1.0', timeout => 15, verify_SSL => FM::Http::verify_an());
}

sub run {
    my ($base, $url) = @_;
    return undef if !allowed($base, $url);

    my $r  = _ua()->get($url);
    my $st = $r->{status};

    # HTTP::Tiny meldet eigene Fehler als 599. Das ist kein Statuscode des
    # Servers und taugt nicht als Nachweis.
    return undef if !defined $st || $st == 599;
    return $st + 0;
}

1;
