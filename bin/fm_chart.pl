#!/usr/bin/perl

# Charts: liest alle fuenf Minuten die vom Partner gewaehlten Ausgaenge und
# beantwortet jede Minute die Einzelanforderungen des Servers (aktuelle Werte
# fuer die Systemwerte-Ansicht). Die Werte gehen in den Spool, fm_sync.pl
# schickt sie mit. Laeuft im Minutentakt, jeder Lauf entscheidet selbst, ob er
# etwas tut. Der Bausteinkatalog kommt aus der Projektdatei (fm_projekt.pl).

use strict;
use warnings;
use Getopt::Long;
use File::Spec;
use JSON::PP;

use FindBin qw($Bin);
use lib "$Bin/lib", "$Bin/../lib";

use FM::Paths;
use FM::Config;
use FM::State;
use FM::Loxlog;
use FM::Miniserver;
use FM::Settings;
use FM::Events;
use FM::Meldung;
use FM::Spool;
use FM::Chart;
use FM::Element;

use constant LAUF_BUDGET    => 40;
use constant ANTWORT_TEIL   => 50;

my ($dir, $verbose);
GetOptions('dir=s' => \$dir, 'verbose' => \$verbose)
    or die "Aufruf: fm_chart.pl --dir <konfigdir> [--verbose]\n";
die "fm_chart: --dir fehlt\n" if !$dir;

my $rt = FM::Paths::laufzeit($dir);
FM::Paths::uebernehmen($dir);

my $cfg = FM::Config::load($dir);
exit 0 if !$cfg->{site} || !$cfg->{server};
my $keyfile = FM::Config::keyfile($dir);

# Das Log entsteht erst, wenn es etwas abzufragen gibt (log_oeffnen unten) -
# wie in fm_collect.pl: der Minutentakt ruft das Skript 1440-mal am Tag.
my $log;
sub log_oeffnen { return if $log; $log = FM::Loxlog::start('chart', 'Werteabfrage'); }
sub say_v    { print "$_[0]\n" if $verbose; FM::Loxlog::inf($log, $_[0]); }
sub say_warn { print "$_[0]\n" if $verbose; FM::Loxlog::warn($log, $_[0]); }
sub say_deb  { print "$_[0]\n" if $verbose; FM::Loxlog::deb($log, $_[0]); }

# Ein Baustein, mit der rohen Kommunikation im Debug. Eine 404 steht schon ab
# Stufe Warnung mit der UUID im Log: der Baustein ist nicht mehr im Programm,
# und jede 404 zaehlt bei der Application Firewall des Miniservers gegen die
# IP dieses LoxBerry (FM::Firewall).
sub baustein_holen {
    my ($msno, $ms, $u) = @_;
    my ($ok, $body, $status) = FM::Miniserver::get(FM::Miniserver::base_url($ms), $ms->{Credentials_RAW},
        "/jdev/sps/io/$u/all", sub { say_deb("Miniserver $msno: $_[0]") });
    say_warn("Miniserver $msno: Baustein $u: HTTP 404 - nicht (mehr) im Programm des Miniservers")
        if !$ok && ($status // 0) == 404;
    return ($ok, $body, $status);
}

my $lock = FM::State::lock($rt, 'chart');
if (!$lock) {
    say_v('Ein Chart-Lauf laeuft bereits - die Sperre ist belegt.');
    exit 0;
}

my $ok_lb = eval {
    require LoxBerry::System;
    no strict 'refs';
    die "get_miniservers fehlt\n" if !defined &{"LoxBerry::System::get_miniservers"};
    1;
};
if (!$ok_lb) {
    say_v('LoxBerry::System ist hier nicht verfuegbar - der Laeufer beendet sich.');
    exit 0;
}

my %miniservers = LoxBerry::System::get_miniservers();
# Nur die Miniserver, die dieses Geraet uebertraegt (Plugin-Einstellung).
%miniservers = FM::Miniserver::auswahl(\%miniservers, FM::Settings::get($dir, 'ms_weglassen', {}));
my $state = FM::State::load($rt);
$state->{chart} = {} if ref($state->{chart}) ne 'HASH';
my $now = time();
my $lauf_deadline = $now + LAUF_BUDGET;

my $auswahl     = FM::Chart::auswahl_laden($dir);
my $gruppen     = FM::Chart::gruppen_der_auswahl($auswahl);
my $erfassen    = (%miniservers && @$auswahl && FM::Chart::due($state, $now)) ? 1 : 0;

my $anf = FM::Chart::anforderungen_laden($rt);
my $pruef_roh = FM::Element::pruefung_roh($rt);
my $pruef = FM::Element::pruefung_laden($rt);
exit 0 if !@$anf && !$erfassen && !@$pruef;
log_oeffnen();

my %anf_je_ms;
push @{ $anf_je_ms{ $_->{msno} } }, $_ for @$anf;
my (@antworten, @offen);
for my $msno (sort { $a <=> $b } keys %anf_je_ms) {
    my $ms = $miniservers{$msno};
    if (!$ms) {
        push @antworten, map { { msno => $msno + 0, b => $_->{b}, o => $_->{o}, v => undef } } @{ $anf_je_ms{$msno} };
        next;
    }
    my $abruf = sub { return baustein_holen($msno, $ms, $_[0]) };
    my ($cr, $rest) = FM::Chart::anforderungen_lesen($anf_je_ms{$msno}, $abruf, deadline => $lauf_deadline);
    # Die Einheit nur weiterreichen, wenn eine da ist - sonst schnitte diese
    # Abbildung sie wieder ab, die anforderungen_lesen gerade gelesen hat.
    push @antworten, map {
        my $a = { msno => $msno + 0, b => $_->{b}, o => $_->{o}, v => $_->{v} };
        $a->{e} = $_->{e} if defined $_->{e} && $_->{e} ne '';
        $a;
    } @$cr;
    push @offen, map { { msno => $msno + 0, b => $_->{b}, o => $_->{o} } } @$rest;
    say_v("Miniserver $msno: " . scalar(@$cr) . ' Einzelanforderungen beantwortet, ' . scalar(@$rest) . ' offen');
}
while (@antworten) {
    FM::Spool::append($rt, { ts => $now, cr => [ splice(@antworten, 0, ANTWORT_TEIL) ] });
}
FM::Chart::anforderungen_speichern($rt, \@offen) if @$anf;

if (@$pruef) {
    my $abruf_e = sub {
        my ($msno, $u) = @_;
        my $ms = $miniservers{$msno} or return (0, undef);
        return baustein_holen($msno, $ms, $u);
    };
    my ($ep, $ep_rest) = FM::Element::abrufen($pruef, $abruf_e, deadline => $lauf_deadline);
    while (@$ep) {
        FM::Spool::append($rt, { ts => $now, ep => [ splice(@$ep, 0, ANTWORT_TEIL) ] });
    }
    FM::Element::pruefung_rest_speichern($rt, $ep_rest, $pruef_roh);
    say_v('Elementpruefung: ' . (scalar(@$pruef) - scalar(@$ep_rest)) . ' bearbeitet, ' . scalar(@$ep_rest) . ' offen');
}

my @werte;
my $lesbar = 1;
for my $msno (sort { $a <=> $b } keys %miniservers) {
    my $ms   = $miniservers{$msno};
    my $cs   = ($state->{chart}{$msno} ||= {});
    delete @$cs{qw(katalog_version katalog_retry_at version_next)};
    my $abruf = sub { return baustein_holen($msno, $ms, $_[0]) };

    next if !$erfassen || ref($gruppen->{$msno}) ne 'ARRAY' || !@{ $gruppen->{$msno} };
    my ($w, $fehlt, $voll, $next) = FM::Chart::werte_lesen($gruppen->{$msno}, $abruf,
        deadline => $lauf_deadline, start => $cs->{start} || 0);
    $cs->{start} = $next;
    push @werte, map { { msno => $msno + 0, b => $_->{b}, o => $_->{o}, v => $_->{v} } } @$w;
    $lesbar = 0 if !@$w;
    if ($fehlt && !$cs->{fehlt_gemeldet}) {
        FM::Events::add($rt, 'warn', 'chart', FM::Meldung->new('ms', $msno, FM::Meldung->new('chart_nicht_lesbar', $fehlt)), msno => 0);
        $cs->{fehlt_gemeldet} = 1;
    } elsif (!$fehlt) {
        delete $cs->{fehlt_gemeldet};
    }
    if (!$voll && !$cs->{budget_gemeldet}) {
        FM::Events::add($rt, 'warn', 'chart', FM::Meldung->new('ms', $msno, FM::Meldung->new('chart_zeitbudget')), msno => 0);
        $cs->{budget_gemeldet} = 1;
    } elsif ($voll) {
        delete $cs->{budget_gemeldet};
    }
    say_v("Miniserver $msno: " . scalar(@$w) . " Werte gelesen, $fehlt nicht lesbar" . ($voll ? '' : ', Zeitbudget erreicht'));
}

FM::Spool::append($rt, { ts => $now, ch => \@werte }) if @werte;
$state->{chart_next} = FM::Chart::naechster($now, $lesbar) if $erfassen;
my $frisch = FM::State::load($rt);
for my $k (qw(chart chart_next)) {
    if (exists $state->{$k}) { $frisch->{$k} = $state->{$k}; }
    else                     { delete $frisch->{$k}; }
}
FM::State::save($rt, $frisch);
FM::Loxlog::ende($log);
exit 0;
