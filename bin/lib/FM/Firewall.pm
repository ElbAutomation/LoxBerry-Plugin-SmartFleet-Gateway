package FM::Firewall;

# Application Firewall des Miniservers (ab Firmware 17.3.11.12).
#
# Gemessen an einem Gen 2 mit 17.3.11.12: Jede Antwort mit HTTP 404 gibt der
# IP des Absenders Punkte, sie bauen sich von selbst ab. Ab 100 Punkten wird
# jede Antwort an diese IP verzoegert, ab 200 kommt HTTP 429 mit Retry-After
# (52-55 s) - auf ALLE Anfragen der IP, auch auf gueltige. Die Punkte sammelt
# die IP, nicht das Plugin: MQTT Gateway und andere Plugins desselben LoxBerry
# zaehlen mit. Die Menge gueltiger Anfragen zaehlte nicht (200/s ohne 429).
#
# Ein Objekt gilt fuer EINEN Miniserver und EINEN Lauf: es fuehrt Buch, wie
# lange schon gewartet wurde. Ohne die Grenze hinge ein Lauf beliebig lange an
# einem Miniserver, den ein anderes Programm dauerhaft in die Sperre treibt.

use strict;
use warnings;
use JSON::PP;
use IO::Socket::INET;

use constant BUDGET   => 300;   # Sekunden je Miniserver und Lauf
use constant VORGABE  => 60;    # 429 ohne brauchbares Retry-After

# budget   Sekunden, die insgesamt gewartet werden darf
# pause    Ersatz fuer sleep (Tests)
# melden   Rueckruf fuer die Logzeile "gesperrt, warte n s"
# danach   Rueckruf nach jeder Wartezeit (fm_backup.pl: Stand der Firewall)
sub new {
    my ($cls, %a) = @_;
    return bless {
        rest   => defined $a{budget} ? $a{budget} : BUDGET,
        pause  => $a{pause}  || sub { sleep $_[0] },
        melden => $a{melden} || sub { },
        danach => $a{danach} || sub { },
    }, $cls;
}

# Retry-After in Sekunden. Die Datumsform wird nicht gedeutet - der
# Miniserver schickt Sekunden, und seine Uhr muss nicht stimmen.
sub wartezeit {
    my ($retry_after) = @_;
    return VORGABE if !defined $retry_after || $retry_after !~ /\A\s*([0-9]{1,9})\s*\z/;
    return $1 < 1 ? 1 : $1 + 0;
}

# Nach einem 429: 1 = gewartet, dieselbe Anfrage wiederholen; 0 = das Budget
# reicht nicht, aufhoeren. Reicht es nicht, wird auch kein Teil abgesessen.
sub warten {
    my ($self, $retry_after) = @_;
    my $s = wartezeit($retry_after);
    if ($s > $self->{rest}) {
        $self->{melden}->("HTTP 429: Application Firewall sperrt dieses Gateway noch $s s - Abbruch, "
                        . "so lange wird nicht gewartet (uebrig $self->{rest} s)");
        return 0;
    }
    $self->{melden}->("HTTP 429: Application Firewall sperrt dieses Gateway - Wiederholung in $s s");
    $self->{rest} -= $s;
    $self->{pause}->($s);
    $self->{danach}->();
    return 1;
}

# Die eigene IP, mit der dieser LoxBerry den Miniserver erreicht - unter ihr
# fuehrt ihn die Firewall. UDP-connect schickt nichts, es waehlt nur den Weg.
sub eigene_ip {
    my ($base) = @_;
    my ($host) = ($base // '') =~ m{\Ahttps?://([^/:]+)};
    return undef if !defined $host;
    my $s = IO::Socket::INET->new(PeerAddr => $host, PeerPort => 9, Proto => 'udp') or return undef;
    return $s->sockhost;
}

# Antwort von /jdev/sys/firewall als eine Logzeile fuer die IP $ip. undef bei
# unlesbarer Antwort. 'clients' hat einen Eintrag je Absender-IP.
sub stand_text {
    my ($body, $ip) = @_;
    my $d = eval { JSON::PP->new->utf8->decode($body) };
    if (ref($d) eq 'HASH' && ref($d->{LL}) eq 'HASH') {
        my $v = $d->{LL}{value};
        if (!ref $v) {
            utf8::encode($v) if defined $v && utf8::is_utf8($v);
            $v = eval { JSON::PP->new->utf8->decode($v) };
        }
        $d = $v;
    }
    return undef if ref($d) ne 'HASH' || ref($d->{clients}) ne 'ARRAY';
    my ($e) = grep { ref($_) eq 'HASH' && ($_->{key} // '') eq ($ip // '') } @{ $d->{clients} };
    my $modus = $d->{mode} // '?';
    return 'Application Firewall (Modus ' . $modus . '): kein Eintrag fuer ' . ($ip // 'unbekannte IP') if !$e;
    my $z = sub { my ($v) = @_; return defined $v && !ref $v ? $v : '?' };
    my $sig = ref($e->{signals}) eq 'HASH' ? $e->{signals} : {};
    # Alle Zaehler, nicht nur notFound (404): auch falsche Anmeldungen
    # (loginFailed) und anderes geben Punkte.
    my $liste = join ', ', map { "$_ $sig->{$_}" } grep { !ref $sig->{$_} && $sig->{$_} } sort keys %$sig;
    return 'Application Firewall (Modus ' . $modus . "): $ip hat " . $z->($e->{score}) . ' Punkte'
         . ' (Bremse ab ' . $z->($e->{delayFrom}) . ', HTTP 429 ab ' . $z->($e->{tooManyFrom}) . '), '
         . 'gezaehlt an dieser IP, aus allen Programmen dieses LoxBerry: ' . ($liste || 'nichts');
}

1;
