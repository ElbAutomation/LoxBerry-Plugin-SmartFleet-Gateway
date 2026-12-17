package FM::Miniserver;

# Den Miniserver abfragen und seine Antworten lesen.
#
# TLS-PRUEFUNG IST HIER ABSICHTLICH AUS. Der Miniserver steht im Kundennetz,
# wird ueber seine IP angesprochen und traegt ein selbst ausgestelltes
# Zertifikat - eine Pruefung gegen eine oeffentliche Wurzel kann nicht gelingen.
# Deshalb wird FM::Http hier NICHT benutzt: das spricht mit verify_SSL => 1 zum
# Flottenserver, und diese Strenge ist dort richtig. Wer beides zusammenlegt,
# schwaecht entweder die eine Seite oder bricht die andere.
#
# Ein fehlender Endpunkt ist kein Ausfall: nicht jeder Miniserver beantwortet
# jeden Katalogeintrag. collect() trennt deshalb "Wert fehlt" von
# "Miniserver weg".
#
# /jdev/sys/temperature ist ein SONDERFALL: gemessen 2026-09-09 an einem
# echten Gen-2-Miniserver antwortet er zwar (Content-Type application/json),
# der Koerper ist aber reiner Fliesstext ("Cpu Temperature: 52 C. STM32 Cpu
# Temperature: 33 C."), keine "LL"-Huelle mit einem "value"-Feld. ll_value()
# faende darin nichts - die picks 'tempcpu'/'tempstm32' bekommen deshalb in
# collect() den ROHEN Antwortkoerper, nicht das Ergebnis von ll_value().

use strict;
use warnings;
use HTTP::Tiny;
use Time::HiRes ();
use MIME::Base64 qw(encode_base64);
use JSON::PP;

my $UA;

sub _ua {
    return $UA if $UA;
    $UA = HTTP::Tiny->new(
        agent      => 'fm-agent/1.0',
        timeout    => 10,
        verify_SSL => 0,   # siehe Kopfkommentar
    );
    return $UA;
}

sub base_url {
    my ($ms) = @_;
    my $transport = $ms->{Transport} || 'http';
    my $port = ($ms->{PreferHttps} && $ms->{PortHttps})
        ? $ms->{PortHttps}
        : ($ms->{Port} || ($transport eq 'https' ? 443 : 80));
    return $transport . '://' . $ms->{IPAddress} . ':' . $port;
}

# Liefert wahr, wenn dieser Miniserver LOKAL angebunden ist - falsch, wenn er
# ueber Loxone Cloud DNS erreicht wird (general.json, Feld UseCloudDNS unter
# Miniserver.<n>).
#
# Nur noch fuer die Anzeige in der Plugin-Oberflaeche (anzeige_adresse()):
# Miniserver hinter Cloud DNS werden uebertragen wie lokale.
#
# Dieselbe Wahrheitspruefung wie LoxBerry::System::is_enabled() (Core,
# System.pm) - absichtlich hier NACHGEBAUT statt importiert: LoxBerry::System
# wird in den bin-Skripten immer WEICH geladen (nur auf einem echten LoxBerry
# vorhanden), FM::Miniserver dagegen soll ohne LoxBerry testbar bleiben, wie
# der Rest dieses Moduls. Die Werteliste ist identisch zu is_enabled(), damit
# eine Checkbox, die der Core selbst als "an" liest, hier nicht als "aus"
# gilt.
my %WAHR = map { $_ => 1 } qw(true yes on enabled enable 1 check checked select selected);

sub ist_lokal {
    my ($ms) = @_;
    my $v = $ms->{UseCloudDNS};
    return 1 if !defined $v || $v eq '';
    $v =~ s/^\s+|\s+$//g;
    return $WAHR{lc $v} ? 0 : 1;
}

# Adresszeile der Miniserver-Liste: die Adresse aus der LoxBerry-
# Konfiguration, bei Cloud DNS statt der wechselnden oeffentlichen IP der
# Text $cloud_text und die Seriennummer (CloudURL), sofern eingetragen.
sub anzeige_adresse {
    my ($ms, $cloud_text) = @_;
    if (!ist_lokal($ms)) {
        my $snr = defined $ms->{CloudURL} ? $ms->{CloudURL} : '';
        $snr =~ s/^\s+|\s+$//g;
        # Mittelpunkt als UTF-8-Bytes: index.cgi arbeitet mit Byte-Strings.
        return $snr ne '' ? $cloud_text . " \xc2\xb7 " . $snr : $cloud_text;
    }
    return defined $ms->{IPAddress} ? $ms->{IPAddress} : '';
}

# Miniserver, die dieses Geraet uebertraegt: alle aus general.json ausser den
# in den Plugin-Einstellungen weggelassenen (plugin.json, ms_weglassen - eine
# Liste von general.json-Schluesseln). Gespeichert wird, was FEHLT, nicht was
# dabei ist: Ein spaeter in general.json angelegter Miniserver ist damit
# automatisch dabei, wie vor der Auswahl. Weggelassen wird, was ein anderes
# Gateway desselben Standorts uebertraegt (Spec 2026-10-06-mehrere-geraete,
# 7.1). Liefert eine Kopie; die Eingabe bleibt unveraendert.
sub auswahl {
    my ($ms, $weglassen) = @_;
    my %weg = map { ("$_" => 1) } (ref($weglassen) eq 'ARRAY' ? @$weglassen : ());
    return map { ($_ => $ms->{$_}) } grep { !$weg{"$_"} } keys %$ms;
}

# Das Passwort fuer die Backup-Verschluesselung (Nutzerentscheidung
# 2026-09-06): dasselbe, mit dem dieser Miniserver ohnehin angesprochen wird
# (general.json, Credentials_RAW = "user:passwort", LoxBerry-Kernformat fuer
# HTTP Basic Auth - siehe get() oben). Kein zusaetzliches Geheimnis noetig:
# jeder konfigurierte Miniserver hat eins, der Server bekommt es nie zu
# sehen, und der Agent muss nichts zusaetzlich ablegen. Getrennt wird nur am
# ERSTEN Doppelpunkt - ein Doppelpunkt im Passwort selbst ist bei HTTP Basic
# Auth erlaubt (nur der Nutzername darf keinen enthalten) und bleibt Teil
# des Passworts.
sub backup_passwort {
    my ($ms) = @_;
    my $cred = $ms->{Credentials_RAW};
    return undef if !defined $cred || $cred eq '';
    my ($user, $pass) = split(/:/, $cred, 2);
    return (defined $pass && $pass ne '') ? $pass : undef;
}

# Die tatsaechliche IP-Adresse des Miniservers, UEBER SEINE EIGENE API
# (/jdev/cfg/ip) - nicht general.json (Nutzerwunsch 2026-09-09): der
# Betreiber koennte dort einen Hostnamen statt einer IP eingetragen haben,
# der Loxone-kompatible Backup-Dateiname (siehe fm_backup.pl) braucht aber
# die reale IP, wie sie ein echter LoxBerry-Backup traegt. Live an der
# Testmaschine belegt: liefert die Adresse, z. B. "192.0.2.10".
sub ip {
    my ($ms, $sagen) = @_;
    my ($ok, $body) = get(base_url($ms), $ms->{Credentials_RAW}, '/jdev/cfg/ip', $sagen);
    return undef if !$ok;
    my $v = ll_value($body);
    return (defined $v && $v ne '') ? $v : undef;
}

# Die Firmware-Version ("17.1.7.3") - ebenfalls fuer den Loxone-kompatiblen
# Backup-Dateinamen. Ein Miniserver ohne diesen Endpunkt (aeltere Firmware)
# liefert einfach undef - der Dateiname faellt dann auf das bisherige
# Schema zurueck (server/ui/download.php), kein Fehler im Backup selbst.
sub firmware_version {
    my ($ms, $sagen) = @_;
    my ($ok, $body) = get(base_url($ms), $ms->{Credentials_RAW}, '/jdev/cfg/version', $sagen);
    return undef if !$ok;
    my $v = ll_value($body);
    return (defined $v && $v ne '') ? $v : undef;
}

# Baut den Loxone-kompatiblen Backup-Dateinamen (Nutzerwunsch 2026-09-09):
# Loxone Config erkennt ein entpacktes Backup im eigenen Backups-
# Verzeichnis nur, wenn es genau so heisst wie beim LoxBerry-eigenen
# Backup-Plugin - "Backup_<IP>_<Zeitstempel>_<Firmware ohne Punkte>", z.B.
# "Backup_192.0.2.10_20260908143022_17010703".
#
# Reine Funktion, kein Netzzugriff - $ip/$version kommen vom Aufrufer
# (ip()/firmware_version() oben). Liefert undef, wenn $ip fehlt oder
# $version nicht dem erwarteten Vier-Teile-Schema entspricht (aeltere
# Firmware kann andere Formen liefern) - der Aufrufer (fm_backup.pl)
# behandelt das als "kein Loxone-Name", nicht als Fehler.
#
# $now wird bewusst als LOKALE Zeit formatiert, nicht als UTC (der sonst im
# Projekt uebliche Standard, siehe fm_backup.pl): ein echter LoxBerry-
# Backup-Ordner traegt die Wanduhrzeit des Geraets - belegt am eigenen
# Loxone-Config-Backups-Verzeichnis, wo Ordner- und eingebettete Zeit
# minutengenau uebereinstimmen, nicht um eine Zeitzonendifferenz
# verschoben.
sub loxname {
    my ($ip, $version, $now) = @_;
    return undef if !defined $ip || $ip eq '';
    return undef if !defined $version
        || $version !~ /\A([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\z/;
    my $versionKompakt = sprintf('%02d%02d%02d%02d', $1, $2, $3, $4);

    my @l = localtime($now);
    my $lokal = sprintf('%04d%02d%02d%02d%02d%02d',
                        $l[5] + 1900, $l[4] + 1, $l[3], $l[2], $l[1], $l[0]);

    return "Backup_${ip}_${lokal}_${versionKompakt}";
}

# Der Miniserver verpackt jede Antwort in eine LL-Huelle. Faellt sie weg -
# etwa weil eine HTML-Fehlerseite kam -, gibt es keinen Wert.
sub ll_value {
    my ($raw) = @_;
    return undef if !defined $raw || $raw eq '';
    return $1 if $raw =~ /"value"\s*:\s*"([^"]*)"/;
    return $1 if $raw =~ /"value"\s*:\s*([0-9.eE+-]+)/;
    return undef;
}

sub parse_value {
    my ($pick, $raw) = @_;
    return undef if !defined $pick || !defined $raw;

    if ($pick eq 'number') {
        return $raw =~ /(-?[0-9]+(?:\.[0-9]+)?)/ ? $1 + 0 : undef;
    }
    # Gemessen 2026-09-09 an einem echten Gen-2-Miniserver (ueber die
    # Testmaschine, curl gegen /jdev/sys/heap): die erste Zahl ist der
    # BELEGTE Anteil, nicht der freie - "369064/1016404kB" ergab mit der
    # Anlage selbst verglichen (Loxones eigene Systemleistung-Anzeige,
    # Speichernutzung 36 %) genau 369064/1016404 = 36,3 %. Hiess bis dahin
    # 'heapfree' und wurde in Metrics.php als freier Speicher verrechnet -
    # das drehte die Speicher-Prozent-Kachel um (100 % minus dem tatsaechlichen
    # Wert). Name und Verrechnung jetzt korrigiert; die Extraktion selbst
    # (erste vs. zweite Zahl) war nie das Problem.
    if ($pick eq 'heapused') {
        return $raw =~ m{^\s*(-?[0-9]+(?:\.[0-9]+)?)\s*/} ? $1 + 0 : undef;
    }
    if ($pick eq 'heaptotal') {
        return $raw =~ m{/\s*(-?[0-9]+(?:\.[0-9]+)?)} ? $1 + 0 : undef;
    }
    if ($pick eq 'spsfreq') {
        return $raw =~ m{([0-9]+(?:\.[0-9]+)?)\s*/\s*sec} ? $1 + 0 : undef;
    }
    # Gemessen 2026-09-09 (siehe Modulkommentar): reiner Fliesstext "Cpu
    # Temperature: 52 C. STM32 Cpu Temperature: 33 C.", kein JSON-Feld.
    # $raw ist hier deshalb der ROHE Antwortkoerper, nicht ll_value()s
    # Ergebnis - collect() reicht ihn fuer diese beiden picks unveraendert
    # durch. Die Ausschlussklausel "nicht direkt nach STM32" haelt tempcpu
    # davon ab, versehentlich die STM32-Zahl zu lesen, wenn deren Zeile aus
    # irgendeinem Grund zuerst im Text stuende.
    if ($pick eq 'tempcpu') {
        return $raw =~ /(?<!STM32 )Cpu Temperature:\s*(-?[0-9]+(?:\.[0-9]+)?)/ ? $1 + 0 : undef;
    }
    if ($pick eq 'tempstm32') {
        return $raw =~ /STM32\s*Cpu Temperature:\s*(-?[0-9]+(?:\.[0-9]+)?)/ ? $1 + 0 : undef;
    }
    return undef;
}

# Eine Antwort des Miniservers als Logzeile (Debug): Status, Dauer, bei
# Erfolg der Inhalt. Die Dauer gehoert dazu, weil die Application Firewall vor
# dem HTTP 429 erst bremst (bis 1,9 s je Antwort) - ohne sie sieht man im Log
# nicht, dass die IP schon vor dem Lauf vorbelastet war. Lange Antworten
# (fslist von /stats, LoxAPP3.json: mehrere hundert KB) werden gekuerzt, das
# Log liegt auf einer RAM-Disk. $kurz (optional) ersetzt den Inhalt.
use constant LOG_MAX => 4096;
sub antwort_zeile {
    my ($r, $sekunden, $kurz) = @_;
    my $st = $r->{status} // 0;
    my $z  = sprintf('<- %s, %d ms', $st, ($sekunden || 0) * 1000);
    my $c  = defined $r->{content} ? $r->{content} : '';
    if ($r->{success}) {
        return "$z ($kurz)" if defined $kurz;
        return $z if $c eq '';
        my $n = length $c;
        return "$z\n" . ($n > LOG_MAX ? substr($c, 0, LOG_MAX) . "\n... (gekuerzt, $n Byte)" : $c);
    }
    if ($st == 599) {          # HTTP::Tiny selbst: keine Antwort, Grund im Inhalt
        $c =~ s/\s+/ /g;
        $c =~ s/\A | \z//g;
        return "$z, keine Antwort: " . substr($c, 0, 200);
    }
    my $ra = ref($r->{headers}) eq 'HASH' ? $r->{headers}{'retry-after'} : undef;
    return $z . ', Retry-After ' . (defined $ra ? "$ra s" : 'fehlt') . ' (Application Firewall des Miniservers)' if $st == 429;
    return "$z (zaehlt bei der Application Firewall des Miniservers)" if $st == 404;
    return $z;
}

# Fuehrender Unterstrich absichtlich weggelassen: eine spaetere Aufgabe ruft
# diese Funktion von aussen auf. Ein "_get", das trotzdem oeffentlich benutzt
# wird, waere eine Luege ueber die Schnittstelle.
# $sagen (optional) bekommt die ROHE Anfrage/Antwort - Nutzerwunsch
# 2026-09-07: "ich moechte sehen, ob er sich mit den Credentials aus
# general.json erfolgreich einloggen kann". Das Passwort selbst steht NIE
# im Log, nur OB Basic-Auth mitgeschickt wurde - der Antwortstatus (200 vs.
# 401/403) zeigt bereits, ob der Login gelang.
sub get {
    my ($base, $cred, $path, $sagen) = @_;
    $sagen ||= sub { };
    my %headers;
    if (defined $cred && $cred ne '') {
        my $b = encode_base64($cred, '');
        $headers{Authorization} = "Basic $b";
    }
    $sagen->("-> GET $base$path" . ($headers{Authorization} ? ' (Basic-Auth)' : ''));
    my $t0 = Time::HiRes::time();
    my $r = _ua()->get($base . $path, { headers => \%headers });
    $sagen->(antwort_zeile($r, Time::HiRes::time() - $t0));
    # Der Statuscode ist ein dritter Rueckgabewert: die meisten Aufrufer
    # lesen nur (ok, body), collect() braucht ihn, um "der Miniserver kennt
    # den Endpunkt nicht" (404) von "gerade nicht erreichbar" (599, 5xx) zu
    # trennen.
    return (0, undef, $r->{status}) if !$r->{success};
    return (1, $r->{content}, $r->{status});
}

# Erste Generation? Nach der Strukturdatei-Beschreibung von Loxone (msInfo,
# miniserverType): 0 = Miniserver (Gen 1), 1 = Miniserver Go (Gen 1),
# 2 = Miniserver (Gen 2), 3 = Miniserver Go (Gen 2), 4 = Miniserver Compact.
# Der Go der ersten Generation hat dieselbe Hardware wie der Miniserver
# (Atmel AT91SAM9G20, 400 MHz, 64 MiB), alles andere gilt als Gen 2 - auch ein
# unbekannter oder noch nicht ermittelter Typ.
sub ist_gen1 {
    my ($mstype) = @_;
    return (defined $mstype && $mstype =~ /\A[01]\z/) ? 1 : 0;
}

# Liefert (\%values, \@missing, $reachable).
#
# $reachable ist 0 nur dann, wenn KEIN einziger Endpunkt geantwortet hat. Ein
# einzelner Fehlschlag landet in @missing und bleibt folgenlos.
sub collect {
    my ($ms, $metrics, %opt) = @_;
    my $base  = base_url($ms);
    my $cred  = $ms->{Credentials_RAW};
    my $dm    = $opt{device_monitor_uuid};
    my $sagen = $opt{sagen} || sub { };
    # skip: Schluessel, die der Miniserver nachweislich nicht liefert (der
    # Aufrufer merkt sie sich 24 Stunden, siehe FM::Collect). Sie werden nicht
    # abgefragt und stehen auch nicht in @missing - "bekannt fehlend" ist
    # keine Meldung wert.
    my $skip = ref($opt{skip}) eq 'HASH' ? $opt{skip} : {};

    my (%values, @missing, @neu_fehlend);
    my $antworten = 0;
    # Ein Pfad, der von mehreren Katalogeintraegen gebraucht wird (heap fuer
    # genutzt und gesamt, temperature fuer CPU und STM32), wird je Lauf nur
    # EINMAL abgerufen - jeder Abruf kostet den Miniserver Rechenzeit, am
    # Gen 1 gemessen ca. 11 ms.
    my %antwort;

    for my $m (@$metrics) {
        next if $skip->{ $m->{key} };
        my $path = $m->{path};
        if ($path eq 'DEVICEMONITOR') {
            if (!$dm) { push @missing, $m->{key}; next; }
            $path = "/jdev/sps/io/$dm/all";
        }
        if (!$antwort{$path}) {
            my ($ok, $body, $status) = get($base, $cred, $path, $sagen);
            $antwort{$path} = [ $ok, $body, $status ];
            $antworten++ if $ok;
        }
        my ($ok, $body, $status) = @{ $antwort{$path} };
        if (!$ok) {
            push @missing, $m->{key};
            # Nur eine ausdrueckliche Absage des Miniservers ("kenne ich
            # nicht") zaehlt als fehlender Endpunkt. Zeitueberschreitung
            # (599), 5xx, 401 und Verbindungsfehler sind voruebergehend -
            # sie duerfen einen Wert nicht 24 Stunden lang abschalten.
            push @neu_fehlend, $m->{key} if defined $status && ($status == 404 || $status == 400);
            next;
        }
        # tempcpu/tempstm32 lesen den ROHEN Koerper (siehe Modulkommentar
        # zu /jdev/sys/temperature) - jeder andere pick geht weiter ueber
        # die LL-Huelle.
        my $will_roh = ($m->{pick} eq 'tempcpu' || $m->{pick} eq 'tempstm32');
        my $v = parse_value($m->{pick}, $will_roh ? $body : ll_value($body));
        if (defined $v) { $values{ $m->{key} } = $v; }
        else {
            # Der Miniserver hat geantwortet, aber nichts Lesbares geliefert
            # (der Gen 1 kennt keine Temperatur und antwortet trotzdem mit 200).
            push @missing, $m->{key};
            push @neu_fehlend, $m->{key};
        }
    }

    return (\%values, \@missing, ($antworten > 0 ? 1 : 0), \@neu_fehlend);
}

# Identitaet und Kennzahlen aus der Strukturdatei. Wird nur abgerufen, wenn
# LoxAPPversion3 sich geaendert hat - die Datei ist 277 KB gross, und das
# jede Minute zu holen waere Verschwendung.
#
# $app_version kommt vom Aufrufer, statt hier ein zweites Mal geholt zu
# werden: der Aufrufer hat LoxAPPversion3 bereits abgefragt, um identity_due()
# zu pruefen (Fix-Runde 1, Task 9). Ein zweiter Abruf hier waere nicht nur
# Verschwendung, sondern koennte - scheitert ausgerechnet dieser zweite Abruf,
# waehrend LoxAPP3.json gelingt - app_version im Cache auf undef setzen, obwohl
# serial gueltig ist. identity_due() haette diesen Cache dann bei jedem
# folgenden Lauf erneut als faellig gemeldet, dauerhaft.
#
# 'ok' sagt, ob der Abruf GELUNGEN ist - nicht, ob er brauchbare Felder
# geliefert hat. Ein Miniserver ohne serialNr in msInfo ist ein erfolgreicher
# Abruf mit einem fehlenden Feld, kein Fehlschlag. Ohne diese Unterscheidung
# kann der Aufrufer den Erfolg nicht vermerken und holt die 277 KB grosse
# Strukturdatei fuer immer erneut (Abschlussfund 5).
sub identity {
    my ($ms, $app_version, $sagen) = @_;
    my $base = base_url($ms);
    my $cred = $ms->{Credentials_RAW};

    my ($ok, $body) = get($base, $cred, '/data/LoxAPP3.json', $sagen);
    return { ok => 0, app_version => $app_version } if !$ok;

    # ->utf8: $body sind rohe Netzwerkbytes (HTTP::Tiny dekodiert nicht selbst,
    # siehe get() oben) - ohne diesen Schalter zerlegt JSON::PP jedes Mehrbyte-
    # zeichen in msName/projectName in einzelne Latin1-Zeichen (dasselbe Muster
    # wie in Events.pm dokumentiert). Gefunden 2026-09-10: ein Projektname mit
    # "Ü" kam als "Ã" + Steuerzeichen in der Datenbank an.
    my $d = eval { JSON::PP->new->utf8->decode($body) };
    return { ok => 0, app_version => $app_version } if !$d || ref($d->{msInfo}) ne 'HASH';

    my $i = $d->{msInfo};
    # Eigener Abruf, nicht aus msInfo: die Firmware-Version steht dort nicht
    # drin (belegt an der Testmaschine) - dasselbe /jdev/cfg/version wie
    # firmware_version() oben fuer den Loxone-kompatiblen Backup-Dateinamen.
    # Faellt der Abruf aus (aeltere Firmware ohne diesen Endpunkt), bleibt
    # das Feld undef - kein Fehlschlag des ganzen Inventarabrufs.
    my $firmware = firmware_version($ms, $sagen);
    return {
        ok                  => 1,
        app_version         => $app_version,
        serial              => $i->{serialNr},
        mstype              => $i->{miniserverType},
        firmware            => $firmware,
        name                => $i->{msName},
        project             => $i->{projectName},
        device_monitor_uuid => $i->{deviceMonitor},
        controls            => (ref $d->{controls} eq 'HASH' ? scalar(keys %{ $d->{controls} }) : 0),
        # Koordinaten (fuer eine kuenftige Flottenuebersicht auf OpenStreetMap-
        # Basis) stehen in msInfo selbst - GENAU dieselbe Strukturdatei, die
        # oben schon fuer serial/mstype/name/project geholt wird, kein
        # zweiter Abruf. Am Core nachgesehen (webfrontend/htmlauth/system/
        # miniserver.cgi, Aktion "fetchgeo"): der Core fragt exakt dieselben
        # drei Felder aus msInfo ab, gegen dieselbe Datei.
        #
        # BEWUSST NICHT aus general.json/Miniserver.Latitude gelesen - das
        # waere, was der BETREIBER dort von Hand eingetragen oder ueber die
        # Core-eigene "Koordinaten abrufen"-Schaltflaeche einmalig geholt hat
        # (oder eben nicht), nicht zwingend das, was der Miniserver gerade
        # tatsaechlich meldet. Der direkte Abruf haengt an nichts, was der
        # Betreiber vorher schon erledigt haben muss.
        #
        # Kein eigener 24h-Zeitgeber noetig: identity() laeuft ohnehin nur,
        # wenn identity_due() eine geaenderte LoxAPPversion3 sieht (siehe
        # dortiger Kommentar) - eine Aenderung der Projektkoordinaten in
        # Loxone Config ist eine Projektaenderung wie jede andere und hebt
        # die Version mit an. Ein Standort, dessen Konfiguration sich nie
        # aendert, holt die Koordinaten damit sogar SELTENER als alle 24h,
        # nicht haeufiger.
        location            => $i->{location},
        latitude            => $i->{latitude},
        longitude           => $i->{longitude},
        # MessageCenter: ein fest eingebautes virtuelles Steuerelement, das
        # JEDER Miniserver hat (nicht manuell projektiert) - der Schluessel
        # unter $d->{messageCenter} ist seine UUID. Belegt an einem echten
        # Miniserver (Testmaschine): "messageCenter": {"<uuid>": {"name":
        # "Systemstatus", "uuidAction": "<uuid>"}}. Analog zu deviceMonitor
        # oben aus derselben schon geladenen Strukturdatei, kein zweiter
        # Abruf.
        message_center_uuid => (ref $d->{messageCenter} eq 'HASH')
            ? (sort keys %{ $d->{messageCenter} })[0] : undef,
        # Raumnamen fuer die Systemmeldungen (roomUuid je Eintrag, siehe
        # messages()) - nur der Name wird gecacht, nicht der volle
        # Raum-Datensatz (Icon, Farbe, ...), um den Zwischenspeicher klein
        # zu halten. Belegt an der Testmaschine: $d->{rooms}{<uuid>}{name}
        # loest die roomUuid einer echten Meldung korrekt zu "Außenbereich" auf.
        rooms => (ref $d->{rooms} eq 'HASH')
            ? { map { $_ => $d->{rooms}{$_}{name} } keys %{ $d->{rooms} } }
            : {},
    };
}

# Aktive Systemmeldungen des MessageCenter - dieselbe generische
# jdev/sps/io-Schnittstelle wie DEVICEMONITOR in collect(), aber eine
# strukturierte Liste statt eines einzelnen Zahlenwerts, deshalb eine eigene
# Funktion statt eines weiteren Sonderfalls in parse_value().
#
# Format von getEntries/2 (belegt an der Testmaschine, drei echte Eintraege):
# {"LL":{"value":"{\"entries\":[{\"entryUuid\":..,\"severity\":..,
# \"title\":..,\"affectedName\":..,\"desc\":..,\"isHistoric\":..}, ...]}"}}
# - die "2" ist ein Format-/Versionskennzeichen des Befehls, keine
# Mengenangabe: der Aufruf liefert ALLE aktiven Eintraege, nicht nur zwei.
#
# Liefert eine Liste von Hashes (leer bei jedem Fehler - ein MessageCenter
# ohne Meldungen ist kein Unterschied zu einem nicht erreichbaren, fuer den
# Aufrufer zaehlt nur "nichts zu melden").
sub messages {
    my ($ms, $mc_uuid, $sagen) = @_;
    return () if !defined $mc_uuid || $mc_uuid eq '';

    my ($ok, $body) = get(base_url($ms), $ms->{Credentials_RAW},
        "/jdev/sps/io/$mc_uuid/getEntries/2", $sagen);
    return () if !$ok;

    # ->utf8 wie in identity(): $body sind rohe Netzwerkbytes.
    my $outer = eval { JSON::PP->new->utf8->decode($body) };
    return () if !$outer || ref($outer->{LL}) ne 'HASH';
    my $value = $outer->{LL}{value};
    return () if !defined $value || $value eq '';

    # KEIN ->utf8 hier: $value kommt schon aus dem obigen decode() als
    # normaler Perl-String (kein Bytestring mehr) - ein zweites ->utf8 wuerde
    # ihn erneut als UTF-8-Bytes interpretieren und Umlaute in affectedName
    # zerlegen.
    my $inner = eval { JSON::PP->new->decode($value) };
    return () if !$inner || ref($inner->{entries}) ne 'ARRAY';

    # Nur nicht-historische Eintraege - isHistoric war an der Testbox bei
    # jeder aktiven Meldung false, aber die API dokumentiert das Feld
    # ausdruecklich, und eine bereits historisierte Meldung ist keine
    # AKTUELLE Systemmeldung mehr.
    return grep { !$_->{isHistoric} } @{ $inner->{entries} };
}

# Baut aus einem XML::LibXML::Element einen generischen Baum {tag,attrs,
# children} - exakt wie PHPs msx_node() (LoxTools) fuer dieselbe Datenquelle.
# Reine Funktion, kein Netz - eigenstaendig testbar, wenn XML::LibXML da ist.
sub _xml_node {
    my ($el) = @_;
    my %attrs;
    for my $a ($el->attributes) {
        $attrs{$a->nodeName} = $a->value;
    }
    my @children;
    for my $c ($el->childNodes) {
        next if !$c->isa('XML::LibXML::Element');
        push @children, _xml_node($c);
    }
    return { tag => $el->nodeName, attrs => \%attrs, children => \@children };
}

# Oeffentlich fuer den direkten Test gegen ein Beispiel-XML (siehe
# 29-devicetree.t) - devicetree() unten ruft dieselbe Funktion nach dem
# Netzabruf. XML::LibXML muss beim Aufrufer bereits geladen sein (devicetree()
# tut das weich, siehe dort) - hier kein eigener eval, sonst wuerde ein
# Ladefehler zweimal verschluckt und schwerer aufzufinden.
sub parse_status_xml {
    my ($raw) = @_;
    return undef if !defined $raw || $raw eq '';
    my $doc = eval { XML::LibXML->load_xml(string => $raw) };
    return undef if !$doc;
    return _xml_node($doc->documentElement);
}

# Der Geraetebaum von /data/status (Fallback /status) - dieselbe Quelle wie
# LoxTools' "Bus und Geraete". XML::LibXML wird WEICH geladen (Muster wie
# Data::Password::zxcvbn in FM::TunnelPw): fehlt das nachinstallierte
# Debian-Paket auf dem LoxBerry (noch nicht installiert, aeltere
# Plugin-Version), liefert diese Funktion ok=0 statt zu sterben - derselbe
# Fehlschlag wie ein nicht erreichbarer Miniserver, der Aufrufer unterscheidet
# nicht zwischen beidem.
#
# Der Server interpretiert den Baum, nicht der Agent - keine Kategorie-
# Zuordnung, kein Label, keine Online-Normalisierung hier drin.
sub devicetree {
    my ($ms, $sagen) = @_;
    $sagen ||= sub { };
    my $have = eval { require XML::LibXML; 1 };
    if (!$have) {
        $sagen->('XML::LibXML fehlt - Geraetebaum wird uebersprungen');
        return { ok => 0 };
    }
    my ($ok, $body) = get(base_url($ms), $ms->{Credentials_RAW}, '/data/status', $sagen);
    if (!$ok) {
        ($ok, $body) = get(base_url($ms), $ms->{Credentials_RAW}, '/status', $sagen);
    }
    return { ok => 0 } if !$ok;
    my $baum = parse_status_xml($body);
    return { ok => 0 } if !$baum;
    return { ok => 1, tag => $baum->{tag}, attrs => $baum->{attrs}, children => $baum->{children} };
}

1;
