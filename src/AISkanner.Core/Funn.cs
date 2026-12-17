namespace AISkanner;

public enum Risiko { Rod = 0, Gul = 1, Gronn = 2 }

public static class RisikoTekst
{
    public static Risiko Fra(string s) => s.ToLowerInvariant() switch
    {
        "rod" or "rød" => Risiko.Rod,
        "gronn" or "grønn" => Risiko.Gronn,
        _ => Risiko.Gul,
    };

    public static string Vis(Risiko r) => r switch
    {
        Risiko.Rod => "RØD",
        Risiko.Gul => "GUL",
        _ => "GRØNN",
    };

    /// <summary>Lavere tall er høyere risiko.</summary>
    public static Risiko Hoyeste(Risiko a, Risiko b) => (Risiko)Math.Min((int)a, (int)b);
}

/// <summary>Hva sporene viser om AI-en. Flere kan gjelde samme funn.</summary>
[Flags]
public enum Tilstand { Finnes = 1, SattOpp = 2, BruktFor = 4, KjorerNa = 8, SlattOpp = 16 }

/// <summary>
/// Bevisstandarden (Jørund 18.11.2026): Bekreftet = AI kjent igjen på innholdet eller målt oppførsel (modellhode, tensorer,
/// kjent hash, oppsett for en AI-agent, svar fra en AI-tjeneste, målt trafikk til AI). Sannsynlig = to uavhengige spor av ulik
/// type, eller en verifisert produktregel som traff noe annet enn bare en mappe. Spor = bare navn, sti, endelse, DNS,
/// kjøremotor eller driver: står i lista «Mulig spor», telles aldri og blir aldri rød.
/// </summary>
public enum Bevisniva { Bekreftet = 0, Sannsynlig = 1, Spor = 2 }

/// <summary>Ett produkt på listen. Samme produkt funnet flere steder slås sammen til ett funn.</summary>
public sealed class Funn
{
    public required string Navn { get; init; }
    public required string Kategori { get; init; }
    public Risiko Risiko { get; set; }

    /// <summary>
    /// Hvor AI-en lever: "lokal" (kjører på PC-en: modeller, motorer, lokale servere),
    /// "nettleser" (nettsteder, utvidelser, innebygd AI) eller "skjult" (alt annet på PC-en: apper og agenter som bruker AI i skyen, kode, nøkler, bakgrunnsprogrammer).
    /// «spor» er lista «Mulig spor»: alt som bare har spor-nivå (navn eller sti alene). Den telles aldri.
    /// </summary>
    public string Gruppe => Bevisniva == Bevisniva.Spor ? "spor" : Kategori.StartsWith("Nettleser") ? "nettleser" : Kategori.StartsWith("Lokal") ? "lokal" : "skjult";
    /// <summary>Et ukjent AI-spor (oppsett, logg eller program uten kjent opphav), uansett bevisnivå.</summary>
    public bool Ukjentspor => Kategori == Skanner.SporKategori;
    public required string Hvorfor { get; init; }
    public string? Enkelt { get; init; }
    /// <summary>Kort om hvor mye noe brukes, f.eks. "Brukes ofte i Chrome."</summary>
    public string? Bruk { get; set; }
    public List<string> Advarsler { get; } = new();
    /// <summary>
    /// Bygger på nettleserdata (historikk eller DNS). Analyseres i minnet og lagres aldri av seg selv.
    /// Står i rapporten brukeren selv laster ned (AI-domene, nettleser, besøk, tider), men ikke i revisjonsloggen.
    /// </summary>
    public bool Privat { get; set; }
    public List<string> Hvor { get; } = new();
    public List<string> Merknader { get; } = new();
    public List<string> Detaljer { get; } = new();
    public Produkt? Regel { get; init; }
    /// <summary>Hvor programmet er koblet til akkurat nå. Målt fra Windows, ikke anslått.</summary>
    public List<Mal> Trafikk { get; } = new();
    /// <summary>Landet selskapet bak tjenesten hører hjemme i (to bokstaver), når det er kjent fra listene. Der havner det du skriver.</summary>
    public string? Land { get; set; }
    /// <summary>Selskapet som har laget AI-en, og landet det hører hjemme i (to bokstaver), når det er kjent.</summary>
    public string? Opprinnelse { get; set; }
    public string? OpprinnelseLand { get; set; }
    /// <summary>Hva slags AI dette er, kort: "AI-nettsted", "Lokal modell", "Ukjent AI" osv. Settes av Risikoregler.</summary>
    public string Type { get; set; } = "";
    /// <summary>Hvorfor den har den risikoen den har, én setning.</summary>
    public string? RisikoGrunn { get; set; }
    /// <summary>Land (to bokstaver) dataene går til, utenom målte forbindelser: tjenester Windows har slått opp nylig.</summary>
    public List<string> SenderTil { get; } = new();
    /// <summary>Kontoen funnet kjører som (prosess, tjeneste eller oppgave), og om den har administrator. Null = ikke målt.</summary>
    public string? Konto { get; set; }
    public bool? SomAdmin { get; set; }
    /// <summary>Navn på MCP-servere (verktøy) i et MCP-funn. Brukes i «Hva den kan gjøre».</summary>
    public List<string> Verktoy { get; } = new();
    /// <summary>«Hva den kan gjøre»: ledd for ledd, regnet ut til slutt i søket.</summary>
    public List<Ledd> Kan { get; set; } = new();
    /// <summary>Tjenestens adresse nå (skannerens eget oppslag, med land og eier fra OSINT). Ikke sett under søket, ikke bevis for bruk.</summary>
    public List<string> Oppslag { get; } = new();
    private int _modeller;
    /// <summary>Hvor mange AI-modeller (modellfiler eller modellmapper) funnet hører til.</summary>
    public int Modeller => _modeller;
    public void LeggTilModeller(int n) => Interlocked.Add(ref _modeller, n);
    private int _innebygde;
    /// <summary>
    /// Modellfiler en leverandør har bygget inn i et program eller en nettleser (ONNX i Office, Bilder, Teams, små
    /// nettlesermodeller for tale og oversettelse). Telles ikke som AI-modeller i overskriften: programmet telles én gang.
    /// </summary>
    public int Innebygde => _innebygde;
    public void LeggTilInnebygde(int n) => Interlocked.Add(ref _innebygde, n);

    /// <summary>Versjonen slik den står på PC-en (programfila, avinstalleringslista, modellfila, utvidelsens manifest). Bare ekte verdier.</summary>
    public string? Versjon { get; private set; }
    /// <summary>Hvor versjonen ble lest, f.eks. «programfila».</summary>
    public string? VersjonKilde { get; private set; }

    /// <summary>Setter versjonen første gang en ekte verdi finnes. Tomme og meningsløse verdier (0.0.0.0) ignoreres.</summary>
    public void SettVersjon(string? versjon, string kilde)
    {
        versjon = versjon?.Trim();
        if (string.IsNullOrEmpty(versjon) || versjon!.Length > 40 || System.Text.RegularExpressions.Regex.IsMatch(versjon, @"^[0.\s,]*$")) return;
        lock (this) if (Versjon == null) { Versjon = versjon; VersjonKilde = kilde; }
    }

    public void LeggTilHvor(string s) { lock (this) if (!Hvor.Contains(s)) Hvor.Add(s); }

    private int _tilstand;
    /// <summary>Alt sporene viser: finnes på PC-en nå, satt opp til å starte, brukt før, kjører nå. Tom når bare historikken viser den.</summary>
    public Tilstand Tilstander => (Tilstand)Volatile.Read(ref _tilstand);
    public void Merk(Tilstand t) { int gammel; do gammel = _tilstand; while (Interlocked.CompareExchange(ref _tilstand, gammel | (int)t, gammel) != gammel); }

    /// <summary>Det sterkeste sporet: Kjører nå, så Brukt før, så Satt opp, så Bare slått opp (et DNS-navn, ingen bruk sett), ellers Finnes.</summary>
    public Tilstand Status =>
        Tilstander.HasFlag(Tilstand.KjorerNa) ? Tilstand.KjorerNa : Tilstander.HasFlag(Tilstand.BruktFor) ? Tilstand.BruktFor
        : Tilstander.HasFlag(Tilstand.SattOpp) ? Tilstand.SattOpp : Tilstander.HasFlag(Tilstand.SlattOpp) ? Tilstand.SlattOpp : Tilstand.Finnes;

    /// <summary>Spor som kjenner igjen AI på innholdet eller oppførselen (modellhode, import i kode, trafikk til AI-tjeneste, YARA, utvidelses-ID).</summary>
    private int _sterke;
    /// <summary>Spor som bare bygger på et navn eller et ord (mappenavn, «mulig AI-nettsted»).</summary>
    private int _svake;
    public void Sterkt() => Interlocked.Increment(ref _sterke);
    public void Svakt() => Interlocked.Increment(ref _svake);
    /// <summary>Nøyaktig treff i en verifisert liste som ikke er en produktregel (kjent AI-nettsted på domenet, nettleserens kjente modellmappe). Teller som regel.</summary>
    private int _katalog;
    public void Katalogtreff() => Interlocked.Increment(ref _katalog);

    /// <summary>Uavhengige spor: steder funnet er sett (installert, kjører, oppstart, historikk …) og målt trafikk.</summary>
    public int Spor { get { lock (this) return Hvor.Count + (Trafikk.Count > 0 && !Hvor.Contains("Koblet til nå") ? 1 : 0); } }

    /// <summary>Bevisnivået etter bevisstandarden. To spor av samme type (to stier) er fortsatt bare Spor.</summary>
    public Bevisniva Bevisniva
    {
        get
        {
            if (Volatile.Read(ref _sterke) > 0) return Bevisniva.Bekreftet;
            bool bareNavn = Volatile.Read(ref _svake) > 0;
            if (Regel == null && Volatile.Read(ref _katalog) == 0) return !bareNavn && Spor >= 2 ? Bevisniva.Sannsynlig : Bevisniva.Spor;
            return !bareNavn || Spor >= 2 ? Bevisniva.Sannsynlig : Bevisniva.Spor;
        }
    }

    /// <summary>Hva slags bevis nivået bygger på, kort, til skjerm og rapport.</summary>
    public string Bevistype => Bevisniva switch
    {
        Bevisniva.Bekreftet => "Innhold eller målt oppførsel",
        Bevisniva.Sannsynlig => (Regel != null || _katalog > 0) && Spor < 2 ? "Verifisert produktregel" : "Flere uavhengige spor",
        _ => "Bare navn, sti eller ett spor",
    };

    /// <summary>
    /// Hva funnet er, fra kategori og navn (aldri gjettet): et funn er ikke en agent. Modell, motor og lokal server er
    /// komponenter, MCP, A2A, tunneler, ferdigheter og instruksjonsfiler er infrastruktur, og bare en agent kan bruke verktøy selv. Null for IT-regler.
    /// </summary>
    public string? Rolle =>
        Kategori == "Regler" ? null
        : Navn.StartsWith("MCP-server", StringComparison.Ordinal) || Navn.StartsWith("A2A-agent", StringComparison.Ordinal)
          || Navn.StartsWith("AI åpnet mot internett", StringComparison.Ordinal) || Navn.StartsWith("Ferdigheter installert", StringComparison.Ordinal)
          || Navn.StartsWith("Instruksjonsfil for AI-agenter", StringComparison.Ordinal) ? "Infrastruktur for agenter"
        : Kategori.StartsWith("Skygge-AI (agent)", StringComparison.Ordinal) ? (Regel != null ? "Agent som kan bruke verktøy" : "Mulig agent: kjent igjen på koden")
        : Ukjentspor ? "Ukjent: for få spor til å si hva det er"
        : Modeller > 0 || Kategori.StartsWith("Lokal", StringComparison.Ordinal) ? "Komponent: modell, motor eller lokal server"
        : Innebygde > 0 || Kategori.StartsWith("Innebygd", StringComparison.Ordinal) ? "App med innebygd AI"
        : Kategori.StartsWith("Skygge-AI (utvikling)", StringComparison.Ordinal) ? "Kode som bruker AI"
        : "App eller tjeneste med AI";

    /// <summary>
    /// Bevisskalaen E0–E4 fra etterforskning av agenter. Mulig spor er E0, AI som er funnet er E1, og E2 krever at den
    /// kjører nå og at trafikk til AI ble målt under søket. E3 (agenten handlet selv i flere steg) og E4 (handlingen er
    /// knyttet til en konto eller ressurs) krever hendelser over tid: ett øyeblikksbilde viser dem aldri.
    /// </summary>
    public string? Eniva => Kategori == "Regler" ? null : Bevisniva == Bevisniva.Spor ? "E0" : Tilstander.HasFlag(Tilstand.KjorerNa) && Trafikk.Count > 0 ? "E2" : "E1";

    /// <summary>Stoppet er ikke borte: kjører ikke nå, men er satt opp (oppstart, planlagt oppgave, tjeneste, oppsett) og kan starte igjen.</summary>
    public string? Igjen => Bevisniva != Bevisniva.Spor && Tilstander.HasFlag(Tilstand.SattOpp) && !Tilstander.HasFlag(Tilstand.KjorerNa)
        ? "Kjører ikke nå, men er satt opp og kan starte igjen." : null;

    /// <summary>Hvor AI-en kjører: lokal, sky, hybrid eller ukjent. Bare fra det som er sett.</summary>
    public string Drift
    {
        get
        {
            bool lokal = Modeller > 0 || Kategori.StartsWith("Lokal", StringComparison.Ordinal);
            bool sky = Trafikk.Count > 0 || SenderTil.Count > 0 || Kategori.Contains("(nettsted)");
            return lokal && sky ? "hybrid" : lokal ? "lokal" : sky ? "sky" : "ukjent";
        }
    }

    /// <summary>Det viktigste skanneren ikke kan si om funnet (§6), eller null.</summary>
    public string? Begrensning =>
        Bevisniva == Bevisniva.Spor ? "Ikke bekreftet at dette er AI: bare navn, sti eller ett spor."
        : Status == Tilstand.SlattOpp ? "Bare slått opp i DNS, ikke sett brukt."
        : Rolle is "Agent som kan bruke verktøy" or "Mulig agent: kjent igjen på koden" ? "Kan bruke verktøy, men ett øyeblikksbilde viser ikke om den har handlet selv (E3–E4)."
        : Rolle == "Infrastruktur for agenter" ? "Gir agenter verktøy eller en vei inn, men er ikke selv bevis på at en agent har handlet."
        : Drift == "ukjent" ? "Ikke sett om den kjører lokalt eller sender data ut."
        : null;

    /// <summary>Hvor «Kommer fra» er lest: «signatur», «nedlastingsmerke», «produktregel», «navn» eller null (opphav ukjent).</summary>
    public string? OpphavKilde { get; set; }

    /// <summary>Hva IT har sagt: godkjent, blokkert eller ikke vurdert. Settes av Risikoregler.</summary>
    public string Godkjenning { get; set; } = "Ikke vurdert";
    public void Advarsel(string s) { lock (this) if (!Advarsler.Contains(s)) Advarsler.Add(s); }

    /// <summary>Én setning til vanlige folk: hvordan det brukes, og den viktigste grunnen.</summary>
    public string Kort
    {
        get
        {
            var grunn = Advarsler.FirstOrDefault() ?? ForsteSetning(Hvorfor);
            return string.IsNullOrEmpty(Bruk) ? grunn : $"{Bruk} {grunn}";
        }
    }

    private static string ForsteSetning(string s)
    {
        int i = s.IndexOf(". ", StringComparison.Ordinal);
        return i > 0 ? s.Substring(0, i + 1) : s;
    }

    public void Merknad(string s) { lock (this) if (!Merknader.Contains(s)) Merknader.Add(s); }
    public void Detalj(string s)
    {
        lock (this)
        {
            if (Detaljer.Contains(s)) return;
            if (Detaljer.Count < 500) { Detaljer.Add(s); return; }
            // Full liste: behold de 500 første i fast rekkefølge, så hvilke som vises ikke avhenger av hvilken sjekk som ble ferdig først
            if (_sist < 0 || _sist >= Detaljer.Count) _sist = SisteDetalj();
            if (DetaljRekkefolge.Compare(s, Detaljer[_sist]) >= 0) return;
            Detaljer[_sist] = s;
            _sist = SisteDetalj();
        }
    }

    private int _sist = -1;
    private int SisteDetalj()
    {
        int maks = 0;
        for (int i = 1; i < Detaljer.Count; i++) if (DetaljRekkefolge.Compare(Detaljer[i], Detaljer[maks]) > 0) maks = i;
        return maks;
    }

    /// <summary>Fast rekkefølge på sporene: det som ligger på disken (program, fil, mappe, kommando) først, så resten etter type og sti.</summary>
    public static readonly Comparer<string> DetaljRekkefolge = Comparer<string>.Create((a, b) =>
    {
        int r = PaDisk(a).CompareTo(PaDisk(b));
        if (r == 0) r = StringComparer.OrdinalIgnoreCase.Compare(a, b);
        return r != 0 ? r : string.CompareOrdinal(a, b);
    });
    private static int PaDisk(string d) => d.StartsWith("Program:", StringComparison.Ordinal) || d.StartsWith("Fil:", StringComparison.Ordinal)
        || d.StartsWith("Mappe:", StringComparison.Ordinal) || d.StartsWith("Kommando:", StringComparison.Ordinal) ? 0 : 1;

    /// <summary>Sorterer spor og steder fast, så to søk på samme PC gir samme rapport uansett hvilken sjekk som ble ferdig først.</summary>
    public void Ordne() { lock (this) { Detaljer.Sort(DetaljRekkefolge); _sist = -1; Hvor.Sort(StringComparer.OrdinalIgnoreCase); } }

    /// <summary>Fast rekkefølge på funnene: rød (kjent før ukjent), gul, grønn, så navn og sted.</summary>
    public static List<Funn> Ordnet(IEnumerable<Funn> funn) => funn.OrderBy(f => f.Risiko)
        .ThenBy(f => Oversikt.Risikogruppe(f) == "ukjent" ? 1 : 0)
        .ThenBy(f => f.Navn, StringComparer.CurrentCultureIgnoreCase).ThenBy(f => Oversikt.Lokasjon(f), StringComparer.OrdinalIgnoreCase)
        .ThenBy(f => f.Kategori, StringComparer.Ordinal).ToList();

    /// <summary>Erstatter en detaljlinje som starter likt, så tall fra en tidligere lesing ikke blir stående ved siden av nye.</summary>
    public void ErstattDetalj(string start, string s) { lock (this) { Detaljer.RemoveAll(d => d.StartsWith(start, StringComparison.Ordinal)); _sist = -1; Detalj(s); } }

    /// <summary>Første og siste spor etter bruk, når det finnes (besøk, filer endret, forbindelse nå).</summary>
    public DateTime? Forst { get; set; }
    public DateTime? Sist { get; set; }

    public void Tidspunkt(DateTime? forst, DateTime? sist)
    {
        lock (this)
        {
            // Et tidspunkt alene (f.eks. når noe ble lagt inn) er både første og siste spor, så «først» aldri kommer etter «sist»
            forst ??= sist; sist ??= forst;
            if (forst != null && sist < forst) sist = forst;   // fil endret før den ble lagt inn (kopiert med gammel dato)
            if (forst != null && (Forst == null || forst < Forst)) Forst = forst;
            if (sist != null && (Sist == null || sist > Sist)) Sist = sist;
        }
    }

    /// <summary>Tar inn alt et annet funn for samme program har sett: kilder, tilstander, styrke, trafikk og land.</summary>
    public void SlaInn(Funn a)
    {
        List<string> d, h, adv, mer; List<Mal> t; List<string> st;
        lock (a) { d = a.Detaljer.ToList(); h = a.Hvor.ToList(); adv = a.Advarsler.ToList(); mer = a.Merknader.ToList(); t = a.Trafikk.ToList(); st = a.SenderTil.ToList(); }
        foreach (var x in d) Detalj(x);
        foreach (var x in h) LeggTilHvor(x);
        foreach (var x in adv) Advarsel(x);
        lock (this)
        {
            foreach (var x in mer) if (!Merknader.Contains(x)) Merknader.Add(x);
            foreach (var x in t) if (!Trafikk.Contains(x)) Trafikk.Add(x);
            foreach (var x in st) if (!SenderTil.Contains(x)) SenderTil.Add(x);
            Land ??= a.Land;
            OpprinnelseLand ??= a.OpprinnelseLand;
            Bruk ??= a.Bruk;
        }
        Merk(a.Tilstander);
        Interlocked.Add(ref _sterke, Volatile.Read(ref a._sterke));
        Interlocked.Add(ref _svake, Volatile.Read(ref a._svake));
        Interlocked.Add(ref _katalog, Volatile.Read(ref a._katalog));
        LeggTilModeller(a.Modeller);
        LeggTilInnebygde(a.Innebygde);
        Tidspunkt(a.Forst, a.Sist);
        Risiko = RisikoTekst.Hoyeste(Risiko, a.Risiko);
    }
}

/// <summary>
/// Ett mål på nettet som et AI-program er koblet til nå.
/// Ut og Inn er målte byte i måleperioden, eller null når datamengde ikke kunne måles (krever administrator).
/// </summary>
public sealed class Mal
{
    public required string Adresse { get; init; }
    public string? Tjeneste { get; set; }
    public string? Land { get; set; }
    public string? EierLand { get; set; }
    /// <summary>CDN-en tjenesten skjuler seg bak (Cloudflare, Akamai …). Da er Land "CDN".</summary>
    public string? Cdn { get; set; }
    public int Antall { get; set; }
    public long? Ut { get; set; }
    public long? Inn { get; set; }
    /// <summary>Første og siste gang en forbindelse hit ble sett i lyttevinduet.</summary>
    public DateTime? Forst { get; set; }
    public DateTime? Sist { get; set; }
    /// <summary>IP-adressene forbindelsene gikk til (høyst 8), hver med sitt land.</summary>
    public List<IpSted> Ip { get; } = new();
    /// <summary>Lokale IP-adresser forbindelsene gikk fra (høyst 4).</summary>
    public List<string> KildeIp { get; } = new();
    /// <summary>Protokollene som ble sett hit: «TCP», «UDP · QUIC (HTTP/3)» …</summary>
    public SortedSet<string> Protokoller { get; } = new(StringComparer.Ordinal);
    /// <summary>Programfilene (full sti) som hadde forbindelsene, med PID (høyst 4).</summary>
    public List<Prosessfil> Prosesser { get; } = new();
}

/// <summary>En IP-adresse og landet den er registrert i. Cdn er satt når adressen bare er en kantserver.</summary>
/// Eier er firmaet som har adressen (ASN), fra offentlige rutetabeller (OSINT), ikke målt.
public sealed record IpSted(string Ip, string? Land, string? Cdn, string? Eier = null);

/// <summary>Et program (PID og full sti) som hadde en forbindelse.</summary>
public sealed record Prosessfil(int Pid, string Fil);

/// <summary>
/// Ingen funn uten kilde: hvert funn må ha minst én linje som sier hvor det ble sett (fil, register, buffer, logg,
/// tilkobling), og skannerens egen aktivitet er aldri et bevis. Brukes av --kontroll og lastetesten i CI.
/// </summary>
public static class Kildesjekk
{
    public static List<string> Mangler(IEnumerable<Funn> funn)
    {
        var feil = new List<string>();
        string? egen = null;
        try { egen = System.Diagnostics.Process.GetCurrentProcess().MainModule?.FileName; } catch { }
        foreach (var f in funn)
        {
            List<string> d;
            lock (f) d = f.Detaljer.ToList();
            if (d.Count == 0 && f.Trafikk.Count == 0) feil.Add($"{f.Navn}: ingen kilde");
            if (d.Any(x => x.IndexOf("AISkanner.exe", StringComparison.OrdinalIgnoreCase) >= 0
                           || (egen != null && x.IndexOf(egen, StringComparison.OrdinalIgnoreCase) >= 0)))
                feil.Add($"{f.Navn}: skannerens egen aktivitet brukt som bevis");
        }
        return feil;
    }
}
