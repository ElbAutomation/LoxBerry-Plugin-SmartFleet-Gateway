package FM::Http;

# Duenne Huelle um HTTP::Tiny.
#
# HTTP::Tiny ist Kernmodul seit Perl 5.14 und braucht kein CPAN. Fuer https
# wird IO::Socket::SSL gebraucht; das ist auf jedem LoxBerry vorhanden, und
# wir pruefen es beim ersten Aufruf statt spaeter mit einer kryptischen
# Meldung zu scheitern.

use strict;
use warnings;
use HTTP::Tiny;

my $UA;
my $VERIFY = 1;

# Zertifikatspruefung an (1) oder aus (0). Aus nur fuer einen Server auf
# einem LoxBerry (Bereitstellungscode mit "l":1, siehe FM::Config) - der hat
# ein selbst signiertes Zertifikat, das keine CA kennt. Die Signaturen der
# Requests pruefen Client und Server trotzdem; was ohne Zertifikatspruefung
# wegfaellt, ist allein die Vertraulichkeit gegen einen Angreifer im LAN.
sub verify_ssl {
    my ($an) = @_;
    my $neu = $an ? 1 : 0;
    undef $UA if $neu != $VERIFY;
    $VERIFY = $neu;
    return $VERIFY;
}

# Ob die Zertifikatspruefung an ist - fuer Module mit eigenem HTTP::Tiny, die
# denselben Server ansprechen (FM::Selftest).
sub verify_an { return $VERIFY }

sub _ua {
    return $UA if $UA;
    if (!eval { require IO::Socket::SSL; 1 }) {
        die "FM::Http: IO::Socket::SSL fehlt - https ist damit nicht moeglich\n";
    }
    $UA = HTTP::Tiny->new(
        agent           => 'fm-agent/1.0',
        timeout         => 30,
        verify_SSL      => $VERIFY,
        default_headers => { 'Accept' => 'application/json' },
    );
    return $UA;
}

# $sagen ist optional und bekommt die ROHEN Zeichenketten von Anfrage und
# Antwort (Nutzerwunsch 2026-09-07: die Kommunikation mit dem Flottenserver
# soll sich im Debug-Log nachvollziehen lassen - "was wird im Raw gesendet,
# was wird im Raw empfangen"). Bewusst KEIN modulweiter Zustand (kein
# set_logger()): der Aufrufer entscheidet PRO AUFRUF, ob und wie geloggt
# wird - FM::Backup::Strom braucht dafuer eine eigene, saeubernde Fassung
# (chunk.php traegt Backup-Bytes im Body, die nicht ins Log gehoeren, siehe
# dort), fm_sync.pl gibt fuer den einfachen Telemetrie-Poll sein say_deb()
# direkt durch. Ohne $sagen bleibt das Verhalten unveraendert (bestehende
# Aufrufer/Tests unberuehrt).
sub get {
    my ($url, $sagen) = @_;
    $sagen ||= sub { };
    $sagen->("-> GET $url");
    my $r = _ua()->get($url);
    $sagen->('<- ' . $r->{status} . ($r->{content} ? "\n$r->{content}" : ''));
    return ($r->{status}, $r->{content}, $r->{headers});
}

# Fremde Hosts (release.cfg und Plugin-Archiv von GitHub): Zertifikatspruefung
# immer an, unabhaengig von verify_ssl() - die Ausnahme fuer einen Server auf
# einem LoxBerry gilt nur fuer diesen Server. Ohne Pruefung koennte ein
# Angreifer im LAN ein Archiv unterschieben, das plugininstall.pl als root
# ausfuehrt.
my $UA_EXTERN;
sub _ua_extern {
    return $UA_EXTERN if $UA_EXTERN;
    if (!eval { require IO::Socket::SSL; 1 }) {
        die "FM::Http: IO::Socket::SSL fehlt - https ist damit nicht moeglich\n";
    }
    $UA_EXTERN = HTTP::Tiny->new(agent => 'fm-agent/1.0', timeout => 30, verify_SSL => 1);
    return $UA_EXTERN;
}

sub get_extern {
    my ($url) = @_;
    my $r = _ua_extern()->get($url);
    return ($r->{status}, $r->{content}, $r->{headers});
}

sub post_json {
    my ($url, $body, $headers, $sagen) = @_;
    $sagen ||= sub { };
    my %h = ( 'Content-Type' => 'application/json', %{ $headers || {} } );
    $sagen->("-> POST $url\n" . (defined $body ? $body : ''));
    my $r = _ua()->request('POST', $url, { content => $body, headers => \%h });
    $sagen->('<- ' . $r->{status} . ($r->{content} ? "\n$r->{content}" : ''));
    return ($r->{status}, $r->{content}, $r->{headers});
}

1;
