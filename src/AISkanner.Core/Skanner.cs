using System.Diagnostics;
using System.Net;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace AISkanner;

/// <summary>
/// Finner lokal AI, skygge-AI og nettleser-AI.
/// Sikkerhet: leser bare, endrer ingenting, trenger ikke admin, starter ingen andre programmer.
/// Sender ingenting ut: ingen DNS-oppslag, ingen nettverkskall. Bare spørsmål til lokale AI-servere på 127.0.0.1.
/// </summary>
public sealed partial class Skanner
{
    private readonly Regelsett _regler;
    private readonly Dictionary<string, Funn> _funn = new(StringComparer.OrdinalIgnoreCase);
    private IProgress<string>? _status;

    /// <summary>
    /// Sikkerhetssperre: de eneste filene skanneren åpner og leser innholdet i.
    /// Passord, informasjonskapsler, historikk og lommebøker i nettleseren blir aldri åpnet.
    /// </summary>
    public static readonly ISet<string> LovligeFiler =
        new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "manifest.json", "messages.json", "extensions.json", "Preferences", "History", "places.sqlite", "QuotaManager", "caches.sqlite" };

    private readonly bool _historikk;

    /// <summary>Hvor lang tid hver sjekk tok i siste søk.</summary>
    public Dictionary<string, TimeSpan> Tider { get; } = new();

    /// <param name="historikk">Søk etter AI-nettsteder i nettleserhistorikken (bare i minnet, lagres aldri).</param>
    public Skanner(Regelsett regler, bool historikk = true)
    {
        _regler = regler;
        _historikk = historikk;
        Monstre.StorBuffer();
        // Pakke- og bildelistene kommer fra regelfila (§9), ikke fra koden
        PythonAi = regler.PythonPakker.GroupBy(p => p.Navn, StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g.First().Agent, StringComparer.OrdinalIgnoreCase);
        NodeAi = regler.NodePakker.GroupBy(p => p.Navn, StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g.First().Agent, StringComparer.OrdinalIgnoreCase);
        DotnetAi = regler.DotnetPakker.GroupBy(p => p.Navn, StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g.First().Agent, StringComparer.OrdinalIgnoreCase);
        SkjulteModuler = regler.SkjulteModuler.Where(m => m.Fil.Length > 0).GroupBy(m => m.Fil, StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);
        AiBilder = regler.DockerBilder.Select(b => b.Navn.ToLowerInvariant()).ToArray();
    }

    /// <summary>Når søket startet, for rapporten.</summary>
    public DateTime? Startet { get; private set; }
    public DateTime? Ferdig { get; private set; }

    /// <summary>Alt søket prøvde å lese, og hvordan det gikk (utviklermodus og revisjonslogg).</summary>
    public Tilgangslogg Logg { get; private set; } = new();

    /// <summary>Reglene søket bruker (for revisjonsloggen).</summary>
    public Regelsett Regelsett => _regler;
    public bool MedHistorikk => _historikk;

    /// <summary>Hendelser fra Defender under søket som gjelder dette programmet.</summary>
    public Antivirus.Resultat? Forsvar { get; private set; }

    public async Task<List<Funn>> KjorAsync(IProgress<string>? status = null, CancellationToken ct = default, IProgress<int>? steg = null, IProgress<int>? prosent = null)
    {
        _funn.Clear();
        _status = status;
        Interlocked.Exchange(ref _mapperLest, 0);
        Startet = DateTime.Now;
        Logg = new Tilgangslogg();
        Tilgangslogg.Aktiv = Logg;
        ModellFormat.NullstillTelling();
        // Som administrator: låste mapper og filer leses med lesing for sikkerhetskopi (bare lesing)
        Admintilgang.SlaPa();
        var stegliste = new (string Tekst, Action Gjor)[]
        {
            ("Ser etter AI som kjører nå...", () => { Prosesser(); Kommandolinjer(); MotorerIProsesser(); GpuBruk(); }),
            ("Sjekker installerte programmer...", Installert),
            ("Sjekker hva som starter av seg selv...", Oppstart),
            ("Ser etter AI-verktøy og AI-nøkler...", () => { Spor(); Nokler(); }),
            ("Spør lokale programmer om de er AI...", () => { Porter(); LokaleServere(); Beholdere(); }),
            ("Sjekker utvidelser i nettleserne...", Nettlesere),
            ("Ser etter AI-nettsteder du har brukt...", Nettsteder),
            ("Sjekker innebygd AI i Chrome og Edge...", InnebygdAi),
            ("Ser etter AI-modeller som nettsider kjører i nettleseren...", NettsideModeller),
            ("Leter gjennom filene etter AI-modeller og AI-kode...", Gjennomgang),
            ("Sjekker registeret...", () => { Register(); OfficeTillegg(); }),
            ("Leter etter AI som leverandører har lagt inn...", LeverandorAi),
            ("Ser etter ukjente AI-spor...", UkjenteSporSjekk),
            ("Ser i Windows' historikk etter AI som er brukt før...", WindowsHistorikk),
            ("Sjekker forsvaret på PC-en...", Forsvaret),
        };
        // Alle sjekkene kjører samtidig. Fremdriften er antall ferdige sjekker.
        Tider.Clear();
        _mappeFunn.Clear();
        _pidFunn.Clear();
        _aiPid.Clear();
        while (_prosjektOppsett.TryTake(out _)) { }
        TomMisbruk();
        TomAngrep();
        lock (Blindsoner)
        {
            Blindsoner.Clear();
            // Det ingen skanner på PC-en kan se: sies alltid, så ingen tror det er sjekket
            Blindsoner.Add("Møtebots og AI-agenter i skyen (bots som blir med i Teams-møter, Copilot-agenter, notatbots) kjører hos leverandøren og kan ikke ses fra PC-en. IT sjekker dem i Teams-administrasjonen (apper og bots) og i Microsoft 365-administrasjonen (integrerte apper og agenter).");
            Blindsoner.Add("Opptak av lyden PC-en spiller av (de andre i et møte) logges ikke av Windows. Bare mikrofon, kamera og skjermopptak står i personvernloggen.");
        }
        var klokke = Stopwatch.StartNew();
        // Med administrator: slå på Windows' egne datatellere mens søket pågår, så vi kan måle ekte datamengde
        Tilgangslogg.Sjekk.Value = "Ser hvor AI sender data";
        var maling = TestNett == null ? Datamaling.Start() : null;
        // Lyttevindu: TCP-tabellen og DNS-bufferen leses ofte mens søket går, ikke bare én gang til slutt
        var lytting = TestNett == null && LytteSekunder > 0 && Plattform.ErWindows ? Lyttevindu.Start(maling, Kommandolinje.Tillatt(_regler, out _)) : null;
        // Adressene til kjente AI-tjenester hentes bare fra Windows' DNS-buffer: skanneren spør aldri en DNS-server
        _nettleserVerter = null;
        _aiIp = TestNett == null && Plattform.ErWindows
            ? Task.Run(() => AiAdresser.FraBuffer(_regler.AiTjenester.Concat(_regler.AiNettsteder).SelectMany(t => t.Domener)))
            : null;
        // Med LyttIBakgrunnen vises resultatet straks sjekkene er ferdige; lyttingen fortsetter og fullføres med FullforLyttingAsync
        bool bakgrunn = LyttIBakgrunnen && lytting != null;
        var ferdig = new int[1];
        steg?.Report(0);
        // Prosent for søkesirkelen, regnet ut fra faktisk fremdrift: ferdige sjekker (70 %), tid brukt av lyttevinduet
        // mot lengden (25 %) og analysen til slutt (5 %). Sjekkene og lyttevinduet går samtidig. Går aldri bakover.
        // Lytter vi i bakgrunnen, venter ikke sirkelen på lyttingen: sjekkene er 95 %.
        var minstLytt = lytting != null ? Math.Min(60, LytteSekunder) : maling != null ? 5 : 0;
        int sistProsent = -1;
        void Rapporter(bool helt = false)
        {
            if (prosent == null) return;
            double lyttet = minstLytt <= 0 ? (Volatile.Read(ref ferdig[0]) == stegliste.Length ? 1 : 0)
                : Math.Min(1, (lytting?.Sekunder ?? maling?.Sekunder ?? 0) / minstLytt);
            int p = helt ? 100 : bakgrunn ? (int)Math.Min(99, 95.0 * Volatile.Read(ref ferdig[0]) / stegliste.Length)
                : (int)Math.Min(99, 70.0 * Volatile.Read(ref ferdig[0]) / stegliste.Length + 25 * lyttet);
            lock (stegliste)
            {
                if (p <= sistProsent) return;
                sistProsent = p;
            }
            prosent.Report(p);
        }
        using var prosentStopp = new CancellationTokenSource();
        var prosentLop = prosent == null ? Task.CompletedTask : Task.Run(async () =>
        {
            while (!prosentStopp.IsCancellationRequested)
            {
                Rapporter();
                try { await Task.Delay(250, prosentStopp.Token).ConfigureAwait(false); } catch (OperationCanceledException) { break; }
            }
        });
        Rapporter();
        Steg.Clear();
        foreach (var x in stegliste) Steg[x.Tekst.TrimEnd('.')] = 0;
        await Task.WhenAll(stegliste.Select(x => Task.Run(() =>
        {
            ct.ThrowIfCancellationRequested();
            var tid = Stopwatch.StartNew();
            Tilgangslogg.Sjekk.Value = x.Tekst.TrimEnd('.');
            Steg[x.Tekst.TrimEnd('.')] = 1;
            try { x.Gjor(); }
            catch (Exception e)
            {
                Debug.WriteLine($"{x.Tekst} feilet: {e.Message}");
                Tilgangslogg.Logg("Sjekk", x.Tekst.TrimEnd('.'), Utfall.Feil, $"Sjekken stoppet: {Tilgangslogg.Beskriv(e)}");
            }
            lock (Tider) Tider[x.Tekst.TrimEnd('.')] = tid.Elapsed;
            Steg[x.Tekst.TrimEnd('.')] = 2;
            var n = Interlocked.Increment(ref ferdig[0]);   // ikke inne i steg?.Report(...): ?. hopper over hele kallet når steg er null
            steg?.Report(n);
            Rapporter();
            _status?.Report(x.Tekst);
        }, ct)));
        // Til slutt: hvor AI-programmene sender data akkurat nå
        try
        {
            var minst = minstLytt;
            var brukt = lytting?.Sekunder ?? maling?.Sekunder ?? 0;
            if (brukt < minst && !bakgrunn)
            {
                _status?.Report($"Lytter på nettverket i {Math.Ceiling(minst - brukt):0} sekunder til...");
                await Task.Delay(TimeSpan.FromSeconds(minst - brukt), ct);
            }
            var tid = Stopwatch.StartNew();
            Tilgangslogg.Sjekk.Value = "Ser hvor AI sender data";
            var nb = TestNett?.Invoke() ?? (bakgrunn ? lytting!.Bilde() : lytting?.Stopp()) ?? NettBilde.Hent(maling);
            LyttetSekunder = nb.LytteSekunder; UdpLest = nb.UdpLest;
            Trafikk(nb);
            InnTilAiServer(nb);
            KortlivedeProsesser(nb);
            LyttendeAiPorter();
            NasUtenfra(nb);
            Tider["Ser hvor AI sender data"] = tid.Elapsed;
        }
        catch (Exception e) when (e is not OperationCanceledException) { Debug.WriteLine($"Trafikk feilet: {e.Message}"); }
        VaktTilFunn();
        Moteopptak();
        Vbom();
        MotorOgWindowsAi();
        SlaSammenSpor();
        Ordne();
        Risikoregler.Bruk(_funn.Values, _regler);
        Ordne();
        LagSjekker();
        // Stoppet antivirus noe av det vi leste? Defender skriver det i sin egen logg.
        Tilgangslogg.Sjekk.Value = "Antivirus";
        Forsvar = Antivirus.Hendelser(Startet.Value);
        Tilgangslogg.Sjekk.Value = null;
        Tider["Totalt"] = klokke.Elapsed;
        Ferdig = DateTime.Now;
        if (bakgrunn) { _bakgrunn = (lytting!, maling, minstLytt); LytterNa = true; }
        else { lytting?.Dispose(); maling?.Dispose(); }
        prosentStopp.Cancel();
        await prosentLop.ConfigureAwait(false);
        Rapporter(helt: true);
        _status?.Report("Ferdig.");
        return Funn.Ordnet(_funn.Values);
    }

    private void Ordne() { foreach (var f in _funn.Values) f.Ordne(); }

    /// <summary>Måler en del av en sjekk («Del: navn») for rapporten. Samme navn flere ganger legges sammen.</summary>
    private void Maal(string navn, Action gjor)
    {
        var tid = Stopwatch.StartNew();
        try { gjor(); }
        finally { lock (Tider) Tider[navn] = (Tider.TryGetValue(navn, out var f) ? f : TimeSpan.Zero) + tid.Elapsed; }
    }

    /// <summary>Resultatet vises før nettverkslyttingen er ferdig; lyttingen fortsetter og fullføres med FullforLyttingAsync.</summary>
    public bool LyttIBakgrunnen { get; set; }

    /// <summary>
    /// Fullt søk av PC: alle brukerprofiler, hele C:\ (unntatt Windows), alle faste og flyttbare disker, uten dybdegrense
    /// og uten tidsgrense på disken, og filhodet til alle store filer uansett endelse. Samme regler som hurtigsøket.
    /// Som vanlig bruker hoppes mapper uten tilgang over; Datagrunnlag viser hvilke.
    /// </summary>
    public bool Fullt { get; set; }

    /// <summary>Mapper gått gjennom så langt i dette søket (fremdrift for fullt søk).</summary>
    public long MapperLest => Interlocked.Read(ref _mapperLest);
    private long _mapperLest;

    private int Dybde(int vanlig) => Fullt ? 64 : vanlig;
    private TimeSpan Frist(int sekunder) => Fullt ? TimeSpan.FromMinutes(30) : TimeSpan.FromSeconds(sekunder);
    /// <summary>Sjekkene i søket og hvor langt de er kommet (0 venter, 1 går, 2 ferdig), for fremdriften i vinduet.</summary>
    public System.Collections.Concurrent.ConcurrentDictionary<string, int> Steg { get; } = new();

    /// <summary>Funn så langt i søket, etter risikoen de har nå (ukjent teller som høy). Mulig spor telles ikke.
    /// Endelig risiko og sammenslåing skjer når søket er ferdig, så tallene kan endre seg da.</summary>
    public object FunnetSaLangt()
    {
        List<Funn> l;
        lock (_funn) l = _funn.Values.ToList();
        l = l.Where(f => f.Bevisniva != Bevisniva.Spor).ToList();
        return new { rod = l.Count(f => f.Risiko == Risiko.Rod), gul = l.Count(f => f.Risiko == Risiko.Gul), gronn = l.Count(f => f.Risiko == Risiko.Gronn) };
    }
    /// <summary>Sant mens lyttevinduet fortsatt går etter at resultatet er vist.</summary>
    public bool LytterNa { get; private set; }
    private (Lyttevindu Lytting, Datamaling? Maling, double Minst)? _bakgrunn;

    /// <summary>
    /// Venter til lyttevinduet har gått hele lengden, og oppdaterer nettverksdelen av funnene med alt som ble sett.
    /// <paramref name="igjen"/> får antall sekunder som er igjen, hvert sekund. Gir den oppdaterte lista, eller null hvis
    /// det ikke lyttes i bakgrunnen.
    /// </summary>
    public async Task<List<Funn>?> FullforLyttingAsync(IProgress<int>? igjen = null, CancellationToken ct = default)
    {
        if (_bakgrunn is not { } b) return null;
        _bakgrunn = null;
        try
        {
            while (b.Lytting.Sekunder < b.Minst)
            {
                igjen?.Report((int)Math.Ceiling(b.Minst - b.Lytting.Sekunder));
                await Task.Delay(TimeSpan.FromSeconds(Math.Min(1, b.Minst - b.Lytting.Sekunder)), ct).ConfigureAwait(false);
            }
            igjen?.Report(0);
            await Task.Run(() =>
            {
                var tid = Stopwatch.StartNew();
                Tilgangslogg.Aktiv = Logg;
                Tilgangslogg.Sjekk.Value = "Ser hvor AI sender data";
                var nb = b.Lytting.Stopp();
                LyttetSekunder = nb.LytteSekunder; UdpLest = nb.UdpLest;
                Trafikk(nb);
                InnTilAiServer(nb);
                KortlivedeProsesser(nb);
                VaktTilFunn();
                Moteopptak();
                Vbom();
                SlaSammenSpor();
                Ordne();
                Risikoregler.Bruk(_funn.Values, _regler);
                Ordne();
                LagSjekker();
                Tilgangslogg.Sjekk.Value = null;
                lock (Tider) Tider["Ser hvor AI sender data"] = Tider.TryGetValue("Ser hvor AI sender data", out var f) ? f + tid.Elapsed : tid.Elapsed;
            }, ct).ConfigureAwait(false);
            return Funn.Ordnet(_funn.Values);
        }
        finally
        {
            LytterNa = false;
            b.Lytting.Dispose();
            b.Maling?.Dispose();
        }
    }

    // ---------- hjelpere ----------

    internal static string Utvid(string sti)
    {
        var s = Environment.ExpandEnvironmentVariables(sti);
        return Plattform.ErWindows ? s : s.Replace('\\', '/');   // bare for testing utenfor Windows
    }

    // Et ord som starter eller slutter med en skillestrek (\\programs\\kiro\\) er en mappe: da avgjør streken grensen
    // Mønsteret for hvert ord lages én gang (regelsjekken kalles for hver prosess, fil og logglinje)
    private static readonly System.Collections.Concurrent.ConcurrentDictionary<string, Regex> OrdMonstre = new();
    private static bool Treffer(string tekst, string ord) =>
        OrdMonstre.GetOrAdd(ord, o => new Regex((o.StartsWith("\\") || o.StartsWith("/") ? "" : "(?<![a-z0-9])") + Regex.Escape(o.ToLowerInvariant())
            + (o.EndsWith("\\") || o.EndsWith("/") ? "" : "(?![a-z0-9])"), RegexOptions.IgnoreCase)).IsMatch(tekst);

    internal Produkt? FinnRegel(string? tekst, bool utvidelse = false)
    {
        if (string.IsNullOrWhiteSpace(tekst)) return null;
        IEnumerable<Produkt> kandidater = utvidelse
            ? _regler.Produkter.Where(p => p.Kategori == "Nettleser-AI" && !p.KunUtvidelse)
                .Concat(_regler.Produkter.Where(p => p.KunUtvidelse))
            : _regler.Produkter.Where(p => !p.KunUtvidelse);
        return kandidater.FirstOrDefault(p => p.Treff.Any(o => Treffer(tekst!, o)));
    }

    private Funn LeggTil(string navn, string kategori, Risiko risiko, string hvorfor, string? hvor, string? detalj,
                         Produkt? regel = null, string? enkelt = null)
    {
        Funn? f;
        lock (_funn)
        {
            if (!_funn.TryGetValue(navn, out f))
                _funn[navn] = f = new Funn { Navn = navn, Kategori = kategori, Risiko = risiko, Hvorfor = hvorfor, Regel = regel, Enkelt = enkelt };
            f.Risiko = RisikoTekst.Hoyeste(f.Risiko, risiko);
        }
        if (hvor != null)
        {
            f.LeggTilHvor(hvor);
            // Et nettsted «finnes» ikke på PC-en; nettleseren er bare der det ble sett
            var t = TilstandFra(hvor);
            if (t != Tilstand.Finnes || !kategori.Contains("(nettsted)")) f.Merk(t);
        }
        if (detalj != null) f.Detalj(detalj);
        return f;
    }

    /// <summary>
    /// Om en oppstartsoppføring er slått av i Oppgavebehandling: StartupApproved\Run, Run32 eller StartupFolder.
    /// Første byte er partall når den er på og oddetall når den er av; da står tiden den ble slått av i byte 4–11.
    /// </summary>
    internal static bool SlattAv(RegistryKey rot, string liste, string navn, out DateTime? siden)
    {
        siden = null;
        try
        {
            using var k = rot.OpenSubKey($@"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\{liste}");
            if (k?.GetValue(navn) is not byte[] b || b.Length < 1 || (b[0] & 1) == 0) return false;
            if (b.Length >= 12 && BitConverter.ToInt64(b, 4) is var ft && ft > 0) try { siden = DateTime.FromFileTimeUtc(ft).ToLocalTime(); } catch { }
            return true;
        }
        catch { return false; }
    }

    private static Tilstand TilstandFra(string hvor) => hvor switch
    {
        "Kjører nå" or "Lytter på nettverksport" or "AI-server" => Tilstand.KjorerNa,
        "Kjørt før" => Tilstand.BruktFor,
        "Starter med Windows" or "Planlagt oppgave" or "Windows-tjeneste" => Tilstand.SattOpp,
        // Historikk og DNS sier bare at den har vært der
        "Windows' programhistorikk (Amcache)" or "Windows" => 0,
        _ => Tilstand.Finnes,
    };

    private Funn FraRegel(Produkt p, string hvor, string detalj)
    {
        var f = LeggTil(p.Navn, p.Kategori, RisikoTekst.Fra(p.Risiko), p.HvorforEnkelt ?? p.Hvorfor, hvor, detalj, p, p.Enkelt);
        if (p.Fare != null) f.Advarsel($"{p.Fare}: {p.Navn}.");
        return f;
    }

    internal static IEnumerable<string> Mapper(string sti) =>
        Tilgangslogg.Prov("Mappe", sti, () => Directory.EnumerateDirectories(sti).ToList(), new List<string>());

    private static IEnumerable<string> Filer(string sti) =>
        Tilgangslogg.Prov("Mappe", sti, () => Directory.EnumerateFiles(sti).ToList(), new List<string>());

    internal static JsonDocument? LesJson(string sti, ISet<string>? lovlige = null)
    {
        if (!(lovlige ?? LovligeFiler).Contains(Path.GetFileName(sti))) return null;
        try
        {
            var info = new FileInfo(sti);
            if (!info.Exists) { Tilgangslogg.Logg("Fil", sti, Utfall.IkkeFunnet); return null; }
            if (info.Length > 20 * 1024 * 1024) { Tilgangslogg.Logg("Fil", sti, Utfall.HoppetOver, "større enn 20 MB"); return null; }
            var doc = JsonDocument.Parse(File.ReadAllText(sti), new JsonDocumentOptions { AllowTrailingCommas = true, CommentHandling = JsonCommentHandling.Skip });
            Tilgangslogg.Logg("Fil", sti, Utfall.Lest);
            return doc;
        }
        catch (Exception e) { Tilgangslogg.Feil("Fil", sti, e); return null; }
    }

    private static string Kutt(string s, int maks) => s.Length <= maks ? s : s.Substring(0, maks - 1).TrimEnd() + "…";

    private static string? Str(JsonElement e, string navn) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(navn, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;

    private static IEnumerable<JsonElement> Liste(JsonElement e, string navn) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(navn, out var v) && v.ValueKind == JsonValueKind.Array
            ? v.EnumerateArray() : Enumerable.Empty<JsonElement>();

    // ---------- 1. Prosesser ----------
    private void Prosesser()
    {
        foreach (var p in Process.GetProcesses())
        {
            using (p)
            {
                var sti = ProsessSti.Hent(p);
                var r = FinnRegel($"{p.ProcessName} {sti}");
                FileVersionInfo? vi = null;
                if (sti != null && Plattform.ErWindows) try { vi = FileVersionInfo.GetVersionInfo(sti); } catch { }
                // Omdøpt AI-program: fila heter noe annet enn navnet produsenten ga den (OriginalFilename/InternalName)
                string? egentlig = null;
                if (r == null && vi != null)
                    foreach (var opp in new[] { vi.OriginalFilename, vi.InternalName })
                    {
                        if (string.IsNullOrWhiteSpace(opp) || Path.GetFileNameWithoutExtension(opp).Equals(Path.GetFileNameWithoutExtension(sti), StringComparison.OrdinalIgnoreCase)) continue;
                        if ((r = FinnRegel(opp)) != null) { egentlig = opp!.Trim(); break; }
                    }
                if (r == null) continue;
                var f = FraRegel(r, "Kjører nå", $"Program som kjører: {sti ?? p.ProcessName} (PID {p.Id})");
                f.Bruk = "Kjører nå.";
                f.Merk(Tilstand.KjorerNa);
                f.SettVersjon(vi?.ProductVersion ?? vi?.FileVersion, "programfila");
                if (egentlig != null)
                {
                    f.Risiko = Risiko.Rod;
                    f.Advarsel($"Kjører under et annet navn: {Path.GetFileName(sti)} heter {egentlig} i programfila.");
                    f.Detalj($"Omdøpt: {sti} · navnet i programfila er {egentlig}");
                }
                HuskMappe(sti, f);
                _aiPid[p.Id] = (f, p.ProcessName, sti);
            }
        }
    }

    // ---------- 2. Installerte programmer ----------
    private void Installert()
    {
        if (!Plattform.ErWindows) return;
        var steder = new (RegistryKey Rot, string Sti)[]
        {
            (Registry.LocalMachine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
            (Registry.LocalMachine, @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
            (Bruker.Hkcu, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
        };
        foreach (var (rot, sti) in steder)
        {
            using var k = Tilgangslogg.Nokkel(rot, sti);
            if (k == null) continue;
            foreach (var under in k.GetSubKeyNames())
            {
                using var app = k.OpenSubKey(under);
                var navn = app?.GetValue("DisplayName") as string;
                var r = FinnRegel(navn);
                if (r != null) FraRegel(r, "Installert program", $"Program: {navn}").SettVersjon(app?.GetValue("DisplayVersion") as string, "listen over installerte programmer");
            }
        }
        // Microsoft Store-apper for innlogget bruker
        using var pakker = Tilgangslogg.Nokkel(Bruker.Hkcu, @"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages");
        foreach (var pakke in pakker?.GetSubKeyNames() ?? Array.Empty<string>())
        {
            var r = FinnRegel(pakke.Replace('_', ' '));
            // Pakkenavnet er Navn_Versjon_Arkitektur__Utgiver
            if (r != null) FraRegel(r, "Installert app (Microsoft Store)", $"App: {pakke.Split('_')[0]}").SettVersjon(pakke.Split('_').ElementAtOrDefault(1), "Microsoft Store-pakken");
        }
    }

    // ---------- 3. Tjenester, oppstart og planlagte oppgaver ----------
    /// <summary>
    /// Fullt søk: programmet hver planlagt oppgave starter (System32\Tasks, krever som regel admin).
    /// Bare &lt;Command&gt; (exe-stien) brukes; argumentene leses aldri ut av fila.
    /// </summary>
    private void OppgaveFiler()
    {
        var rot = Utvid(@"%SystemRoot%\System32\Tasks");
        if (!Directory.Exists(rot)) return;
        int lest = 0;
        foreach (var fil in Plattform.Filer(rot, "*", 8).Select(f => f.FullName).Where(f => !f.Contains("\\Microsoft\\Windows\\")))
        {
            string tekst;
            try { tekst = File.ReadAllText(fil); lest++; }
            catch (Exception e) { Tilgangslogg.Feil("Fil", fil, e); continue; }
            foreach (Match m in Regex.Matches(tekst, @"<Command>([^<]{1,400})</Command>"))
            {
                var exe = Environment.ExpandEnvironmentVariables(WebUtility.HtmlDecode(m.Groups[1].Value).Trim().Trim('"'));
                var oppgave = fil.Substring(rot.Length).TrimStart('\\');
                var r = FinnRegel($"{oppgave} {exe}");
                if (r == null)
                {
                    // Tolk eller skript: argumentene leses i minnet (samme regel som kommandolinjer) og vises aldri
                    var navnUten = Path.GetFileNameWithoutExtension(Kommandolinje.Filnavn(exe));
                    if (!Kommandolinje.ErTolk(navnUten) && !Skriptendelser.Contains(Path.GetExtension(exe))) continue;
                    if (Kommandolinje.ErTolk(navnUten) && !Kommandolinje.Tillatt(_regler, out _)) continue;
                    var arg = Regex.Match(tekst.Substring(m.Index), @"^<Command>[^<]*</Command>\s*<Arguments>([^<]{0,4000})</Arguments>");
                    var g = OppsettKommando($"\"{exe}\" {(arg.Success ? WebUtility.HtmlDecode(arg.Groups[1].Value) : "")}", "Planlagt oppgave", $"Planlagt oppgave {oppgave}");
                    if (g != null && OppgaveSistKjort(oppgave) is { } n0) g.Detalj($"Oppgaven {oppgave} sist kjørt {Nar(n0, "oppgavelageret i Windows")}");
                    if (g != null) { var (k0, h0) = OppgaveKonto(tekst); KontoOgEier(g, k0, h0, m.Groups[1].Value.IndexOf('%') < 0 ? exe : null, "Oppgaven"); }
                    continue;
                }
                var sist = OppgaveSistKjort(oppgave);
                var f = FraRegel(r, "Planlagt oppgave", $"Planlagt oppgave: {oppgave} · starter {exe}{(sist is { } n ? $" · sist kjørt {Nar(n, "oppgavelageret i Windows")}" : "")}");
                f.Merknad("Startes av en planlagt oppgave i Windows.");
                if (sist != null) f.Tidspunkt(null, sist);
                var (konto, hoyeste) = OppgaveKonto(tekst);
                KontoOgEier(f, konto, hoyeste, m.Groups[1].Value.IndexOf('%') < 0 ? exe : null, "Oppgaven");
            }
        }
        Tilgangslogg.Logg("Mappe", rot, lest > 0 ? Utfall.Lest : Utfall.Nektet, lest > 0 ? $"{lest} oppgavefiler: bare programstien (Command), aldri argumentene" : "oppgavefilene krever administrator");
    }

    /// <summary>Kontoen en planlagt oppgave kjører som (Principal/UserId) og om den har høyeste rettigheter (RunLevel). Bare disse feltene leses.</summary>
    internal static (string? Konto, bool Hoyeste) OppgaveKonto(string xml)
    {
        var p = Regex.Match(xml, @"<Principal\b[^>]*>([\s\S]{0,2000}?)</Principal>");
        if (!p.Success) return (null, false);
        var bruker = Regex.Match(p.Groups[1].Value, @"<UserId>([^<]{1,200})</UserId>");
        var gruppe = Regex.Match(p.Groups[1].Value, @"<GroupId>([^<]{1,200})</GroupId>");
        var konto = bruker.Success ? WebUtility.HtmlDecode(bruker.Groups[1].Value).Trim() : gruppe.Success ? WebUtility.HtmlDecode(gruppe.Groups[1].Value).Trim() : null;
        return (konto, Regex.IsMatch(p.Groups[1].Value, @"<RunLevel>\s*HighestAvailable\s*</RunLevel>"));
    }

    /// <summary>Fullt søk: Run/RunOnce og avinstallering for andre brukere som er logget inn (registeret deres er lastet).</summary>
    private void AndreBrukeresOppstart()
    {
        foreach (var sid in Registry.Users.GetSubKeyNames())
        {
            if (!sid.StartsWith("S-1-5-21-", StringComparison.Ordinal) && !sid.StartsWith("S-1-12-1-", StringComparison.Ordinal)) continue;
            if (sid.EndsWith("_Classes", StringComparison.OrdinalIgnoreCase) || Bruker.Hkcu.Name.EndsWith(sid, StringComparison.OrdinalIgnoreCase)) continue;
            using var bruker = Registry.Users.OpenSubKey(sid);
            if (bruker == null || (Bruker.Hkcu == Registry.CurrentUser && SammeSomProsessen(sid))) continue;
            foreach (var sti in new[] { @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", @"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce" })
            {
                using var k = Tilgangslogg.Nokkel(bruker, sti);
                foreach (var verdi in k?.GetValueNames() ?? Array.Empty<string>())
                {
                    var r = FinnRegel($"{verdi} {k!.GetValue(verdi)}");
                    if (r != null) FraRegel(r, "Starter med Windows", $"Oppstart for annen bruker ({sid}): {verdi}").Merknad("Starter når en annen bruker logger inn.");
                }
            }
            using var avinst = Tilgangslogg.Nokkel(bruker, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall");
            foreach (var under in avinst?.GetSubKeyNames() ?? Array.Empty<string>())
            {
                using var u = avinst!.OpenSubKey(under);
                var navn = u?.GetValue("DisplayName") as string;
                var r = FinnRegel($"{navn} {u?.GetValue("InstallLocation")}");
                if (r != null) FraRegel(r, "Installert", $"Installert for annen bruker ({sid}): {navn ?? under}");
            }
        }
    }

    /// <summary>
    /// Fullt søk som administrator: registeret til brukere som ikke er logget inn (NTUSER.DAT), lest fra fila og tolket i
    /// minnet. Oppstart, installerte programmer og navnene på AI-nøkler i miljøvariablene. Ingenting lastes inn i Windows.
    /// </summary>
    private void AndreBrukeresRegisterfiler()
    {
        using var liste = Tilgangslogg.Nokkel(Registry.LocalMachine, @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList");
        if (liste == null) return;
        var lastet = new HashSet<string>(Registry.Users.GetSubKeyNames(), StringComparer.OrdinalIgnoreCase);
        foreach (var sid in liste.GetSubKeyNames())
        {
            if (!sid.StartsWith("S-1-5-21-", StringComparison.Ordinal) && !sid.StartsWith("S-1-12-1-", StringComparison.Ordinal)) continue;
            if (lastet.Contains(sid)) continue;   // logget inn: lest fra registeret over
            using var p = liste.OpenSubKey(sid);
            if (p?.GetValue("ProfileImagePath") is not string profil) continue;
            var fil = Path.Combine(Environment.ExpandEnvironmentVariables(profil), "NTUSER.DAT");
            if (!File.Exists(fil)) { Tilgangslogg.Logg("Fil", fil, Utfall.IkkeFunnet); continue; }
            byte[] bytes;
            try
            {
                using var fs = Admintilgang.AapneLes(fil);
                if (fs.Length > 256L * 1024 * 1024) { Tilgangslogg.Logg("Fil", fil, Utfall.HoppetOver, "større enn 256 MB"); continue; }
                bytes = new byte[fs.Length];
                int n = 0;
                while (n < bytes.Length) { int r = fs.Read(bytes, n, bytes.Length - n); if (r <= 0) break; n += r; }
            }
            catch (Exception e) { Tilgangslogg.Feil("Fil", fil, e); continue; }
            var hive = Hive.Fra(bytes);
            if (hive?.Rot is not { } rot) { Tilgangslogg.Logg("Fil", fil, Utfall.Feil, "ukjent format"); continue; }
            var hvem = Path.GetFileName(profil.TrimEnd('\\'));
            int treff = 0;
            foreach (var sti in new[] { @"Software\Microsoft\Windows\CurrentVersion\Run", @"Software\Microsoft\Windows\CurrentVersion\RunOnce" })
                if (hive.Finn(rot, sti) is { } k)
                    foreach (var (verdi, kommando) in hive.Verdier(k))
                    {
                        var r = FinnRegel($"{verdi} {kommando}");
                        if (r == null) continue;
                        treff++;
                        FraRegel(r, "Starter med Windows", $"Oppstart for {hvem} (ikke logget inn): {verdi}").Merknad("Starter når en annen bruker logger inn.");
                    }
            if (hive.Finn(rot, @"Software\Microsoft\Windows\CurrentVersion\Uninstall") is { } av)
                foreach (var u in hive.Under(av))
                {
                    var v = hive.Verdier(u);
                    v.TryGetValue("DisplayName", out var navn);
                    v.TryGetValue("InstallLocation", out var mappe);
                    var r = FinnRegel($"{navn} {mappe}");
                    if (r == null) continue;
                    treff++;
                    var f = FraRegel(r, "Installert", $"Installert for {hvem} (ikke logget inn): {navn ?? u.Navn}");
                    f.SettVersjon(v.TryGetValue("DisplayVersion", out var ver) ? ver : null, "listen over installerte programmer");
                }
            if (hive.Finn(rot, "Environment") is { } miljo)
            {
                var nokler = hive.Verdier(miljo).Keys.Where(n => NokkelNavn.IsMatch(n)).ToList();
                if (nokler.Count > 0)
                {
                    treff++;
                    NokkelFunn(nokler).Detalj($"Miljøvariabel for {hvem} (ikke logget inn): {string.Join(", ", nokler)} (verdien vises aldri)");
                }
            }
            Tilgangslogg.Logg("Fil", fil, Utfall.Lest, $"registeret til {hvem}, som ikke er logget inn: oppstart, installerte programmer og navn på AI-nøkler");
        }
    }

    private static bool SammeSomProsessen(string sid)
    {
        try { return string.Equals(System.Security.Principal.WindowsIdentity.GetCurrent().User?.Value, sid, StringComparison.OrdinalIgnoreCase); }
        catch { return false; }
    }

    private void Oppstart()
    {
        if (Plattform.ErWindows)
        {
            using (var tjenester = Tilgangslogg.Nokkel(Registry.LocalMachine, @"SYSTEM\CurrentControlSet\Services"))
            {
                foreach (var navn in tjenester?.GetSubKeyNames() ?? Array.Empty<string>())
                {
                    using var t = tjenester!.OpenSubKey(navn);
                    if (t == null) continue;
                    var visning = t.GetValue("DisplayName") as string;
                    var bilde = t.GetValue("ImagePath") as string;
                    var r = FinnRegel($"{navn} {visning} {bilde}");
                    if (r == null) continue;
                    var f = FraRegel(r, "Windows-tjeneste", $"Tjeneste: {visning ?? navn}");
                    if (t.GetValue("Start") is int start && start == 2) f.Merknad("Starter automatisk som tjeneste.");
                    // Drivere har ingen ObjectName; tjenester uten verdi kjører som LocalSystem
                    var type = t.GetValue("Type") is int ty ? ty : 0;
                    if ((type & 0x30) != 0) KontoOgEier(f, t.GetValue("ObjectName") as string ?? "LocalSystem", false, bilde != null && bilde.IndexOf('%') < 0 ? Programsti(bilde) : null, "Tjenesten");
                }
            }

            // Run-nøklene, og om oppføringen er slått av i Oppgavebehandling (StartupApproved)
            var run = new (RegistryKey Rot, string Sti, string? Godkjent)[]
            {
                (Bruker.Hkcu, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "Run"),
                (Registry.LocalMachine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "Run"),
                (Registry.LocalMachine, @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", "Run32"),
                (Bruker.Hkcu, @"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", null),
                (Registry.LocalMachine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", null),
            };
            foreach (var (rot, sti, godkjent) in run)
            {
                using var k = Tilgangslogg.Nokkel(rot, sti);
                foreach (var verdi in k?.GetValueNames() ?? Array.Empty<string>())
                {
                    var kommando = k!.GetValue(verdi) as string ?? "";
                    DateTime? avSiden = null;
                    bool av = godkjent != null && SlattAv(rot, godkjent, verdi, out avSiden);
                    var sted = av ? "Oppstart (slått av)" : "Starter med Windows";
                    var r = FinnRegel($"{verdi} {kommando}");
                    var f = r != null ? FraRegel(r, sted, $"Oppstart: {verdi}") : OppsettKommando(kommando, sted, $"Oppstart: {verdi}");
                    if (f == null) continue;
                    if (av) f.Merknad($"Oppstarten er slått av i Oppgavebehandling{(avSiden is { } t ? $" ({Nar(t, "StartupApproved i registeret")})" : "")}.");
                    else f.Merknad("Starter automatisk når PC-en slås på.");
                    // Miljøvariabler i HKLM peker på brukeren søket gjelder, ikke nødvendigvis eieren av oppføringen
                    KontoOgEier(f, null, false, rot == Registry.LocalMachine && kommando.IndexOf('%') >= 0 ? null : Programsti(kommando), "Oppstarten");
                }
            }

            // Planlagte oppgaver: bare navnene fra registeret (oppgavefilene krever ofte admin)
            using (var tre = Tilgangslogg.Nokkel(Registry.LocalMachine, @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree"))
                if (tre != null) Oppgaver(tre, "");
            if (Fullt)
            {
                OppgaveFiler();
                AndreBrukeresOppstart();
                if (Admintilgang.Aktiv) AndreBrukeresRegisterfiler();
            }
        }

        foreach (var mappe in new[] { @"%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup", @"%ProgramData%\Microsoft\Windows\Start Menu\Programs\StartUp" })
        {
            foreach (var fil in Filer(Utvid(mappe)))
            {
                var r = FinnRegel(Path.GetFileName(fil));
                if (r != null) FraRegel(r, "Starter med Windows", $"Oppstartsmappe: {Path.GetFileName(fil)}").Merknad("Starter automatisk når PC-en slås på.");
            }
        }
    }

    private void Oppgaver(RegistryKey k, string sti)
    {
        foreach (var navn in k.GetSubKeyNames())
        {
            using var under = k.OpenSubKey(navn);
            if (under == null) continue;
            var full = sti + "\\" + navn;
            var r = FinnRegel(full.Replace('\\', ' '));
            if (r != null) FraRegel(r, "Planlagt oppgave", $"Oppgave: {full}").Merknad("Har en planlagt oppgave i Windows.");
            if (sti.Count(c => c == '\\') < 4) Oppgaver(under, full);
        }
    }

    // ---------- 4. Kjente mapper, kommandoer, npm og kodeeditorer ----------
    private void Spor()
    {
        var path = (Environment.GetEnvironmentVariable("PATH") ?? "").Split(new[] { Path.PathSeparator }, StringSplitOptions.RemoveEmptyEntries);
        var endelser = Plattform.ErWindows ? new[] { ".exe", ".cmd", ".bat", ".ps1" } : new[] { "" };
        foreach (var r in _regler.Produkter)
        {
            foreach (var m in r.Mapper)
            {
                var sti = Utvid(m);
                if (Directory.Exists(sti)) FraRegel(r, "Mappe på disk", $"Mappe: {sti}").Svakt();
            }
            foreach (var kommando in r.Kommandoer)
            {
                var treff = path.SelectMany(d => endelser.Select(e => Path.Combine(d, kommando + e))).FirstOrDefault(File.Exists);
                if (treff != null) FraRegel(r, "Kommando i terminal", $"Kommando: {treff}");
            }
        }

        // Globale npm-pakker (der Claude Code, Codex og Gemini CLI vanligvis installeres)
        foreach (var d in Mapper(Utvid(@"%APPDATA%\npm\node_modules")))
        {
            var navn = Path.GetFileName(d);
            var pakker = navn.StartsWith("@") ? Mapper(d).Select(u => $"{navn}/{Path.GetFileName(u)}") : new[] { navn };
            foreach (var n in pakker)
            {
                var r = FinnRegel(n);
                if (r != null) FraRegel(r, "npm-pakke", $"npm-pakke: {Path.Combine(Utvid(@"%APPDATA%\npm\node_modules"), n)}");
            }
        }

        EditorUtvidelser();
    }

    internal void EditorUtvidelser()
    {
        foreach (var m in EditorMapper())
        {
            foreach (var d in Mapper(m))
            {
                var id = Regex.Replace(Path.GetFileName(d), @"-\d+(\.\d+)*.*$", "");
                var r = FinnRegel(id);
                if (r != null) FraRegel(r, "Utvidelse i kodeeditor", $"Editor-utvidelse: {d}");
                else UkjentEditorUtvidelse(d, id);
            }
        }
    }

    /// <summary>
    /// Utvidelsesmapper i kodeeditorer. VS Code og alle kopier av den (Cursor, Windsurf, Kiro, Trae, Antigravity, VSCodium …)
    /// legger utvidelser i %USERPROFILE%\.&lt;navn&gt;\extensions med fila extensions.json, så de finnes uten navneliste.
    /// JetBrains: %APPDATA%\JetBrains\&lt;produkt&gt;&lt;versjon&gt;\plugins. Kilder: github.com/microsoft/vscode (dataFolderName i product.json,
    /// extensions.json i utvidelsesmappa) og jetbrains.com/help/idea/directories-used-by-the-ide-to-store-settings-caches-plugins-and-logs.html
    /// </summary>
    internal static IEnumerable<string> EditorMapper()
    {
        var ut = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var m in new[] { @"%USERPROFILE%\.vscode\extensions", @"%USERPROFILE%\.vscode-insiders\extensions", @"%USERPROFILE%\.cursor\extensions", @"%USERPROFILE%\.windsurf\extensions" })
            ut.Add(Utvid(m));
        foreach (var d in Mapper(Utvid("%USERPROFILE%")))
        {
            if (!Path.GetFileName(d).StartsWith(".")) continue;
            var e = Path.Combine(d, "extensions");
            if (File.Exists(Path.Combine(e, "extensions.json"))) ut.Add(e);
        }
        foreach (var d in Mapper(Utvid(@"%APPDATA%\JetBrains")))
            if (Directory.Exists(Path.Combine(d, "plugins"))) ut.Add(Path.Combine(d, "plugins"));
        return ut;
    }

    /// <summary>
    /// Utvidelse uten regel: bare pakkenavnene i package.json sammenlignes med AI-pakkelista. Ingen kode leses eller kjøres.
    /// Ukjent AI er alltid rødt (regel fra Jørund 2026-10-26).
    /// </summary>
    private void UkjentEditorUtvidelse(string mappe, string id)
    {
        var fil = new FileInfo(Path.Combine(mappe, "package.json"));
        if (!fil.Exists) return;
        if (fil.Length > 1 << 20) { Tilgangslogg.Tell("Fil", Utfall.HoppetOver, sted: fil.FullName, detalj: "package.json større enn 1 MB"); return; }
        string tekst;
        try { tekst = File.ReadAllText(fil.FullName); } catch (Exception e) { Tilgangslogg.Feil("Fil", fil.FullName, e); return; }
        Tilgangslogg.Tell("Fil", Utfall.Lest, sted: fil.FullName, detalj: "editor-utvidelse: bare pakkenavn");
        var (pakker, agent) = AiPakker(AvhengighetNavn("package.json", tekst), NodeAi, false);
        pakker.RemoveWhere(p => p is "ai" or "agents");
        if (pakker.Count == 0) return;
        var f = LeggTil($"{Kutt(id, 40)} (editor-utvidelse)", "Skygge-AI", Risiko.Rod,
            "Ukjent AI-utvidelse. Vi vet ikke hvem som lager den eller hvor dataene havner.",
            "Utvidelse i kodeeditor", $"Editor-utvidelse: {mappe}");
        f.Detalj("AI-biblioteker i utvidelsen: " + string.Join(", ", pakker.Take(8)));
        if (agent) f.Advarsel("Har med biblioteker for AI-agenter som kan handle på egen hånd.");
    }

    // ---------- 5. Åpne porter ----------
    private void Porter()
    {
        var lyttere = TcpTabell.Hent();
        foreach (var r in _regler.Produkter.Where(p => p.Porter.Count > 0))
        {
            foreach (var l in lyttere.Where(l => r.Porter.Contains(l.Port)))
            {
                string prosess;
                try { using var p = Process.GetProcessById(l.Pid); prosess = p.ProcessName; } catch { continue; }
                // Generiske porter (8080, 5001 osv.) teller bare hvis prosessen ligner på verktøyet
                if (FinnRegel(prosess)?.Navn != r.Navn) continue;
                bool apen = l.Adresse.Equals(IPAddress.Any) || l.Adresse.Equals(IPAddress.IPv6Any);
                var f = FraRegel(r, "Lytter på nettverksport", $"Nettverksport {l.Port} på {l.Adresse} ({prosess})");
                if (apen)
                {
                    f.Risiko = Risiko.Rod;
                    f.Advarsel("Er åpen mot nettverket. Andre på samme nett kan bruke den uten passord.");
                    f.Detalj($"Port {l.Port} er åpen mot nettverket ({l.Adresse}).");
                }
                else f.Merknad($"Port {l.Port} lytter bare lokalt (OK).");
            }
        }
    }

    // ---------- 7. Nettleserutvidelser ----------
    internal static readonly (string Navn, string Sti)[] Chromium =
    {
        ("Chrome", @"%LOCALAPPDATA%\Google\Chrome\User Data"),
        ("Edge", @"%LOCALAPPDATA%\Microsoft\Edge\User Data"),
        ("Brave", @"%LOCALAPPDATA%\BraveSoftware\Brave-Browser\User Data"),
        ("Vivaldi", @"%LOCALAPPDATA%\Vivaldi\User Data"),
        ("Opera", @"%APPDATA%\Opera Software"),
    };

    private void Nettlesere()
    {
        var kode = new List<(string Hvor, string? Navn, string Mappe)>();
        foreach (var (nettleser, rotSti) in ChromiumRotter())
        {
            foreach (var profil in Mapper(Utvid(rotSti)))
            {
                var utv = Path.Combine(profil, "Extensions");
                if (!Directory.Exists(utv)) continue;
                foreach (var idMappe in Mapper(utv))
                {
                    var ver = Mapper(idMappe).OrderByDescending(x => x, StringComparer.Ordinal).FirstOrDefault();
                    if (ver == null) continue;
                    using var doc = LesJson(Path.Combine(ver, "manifest.json"));
                    if (doc == null) continue;
                    var m = doc.RootElement;
                    var lokale = Str(m, "default_locale") ?? "en";
                    var navn = Oversett(ver, lokale, Str(m, "name"));
                    var besk = Oversett(ver, lokale, Str(m, "description"));
                    var tilg = Liste(m, "permissions").Concat(Liste(m, "host_permissions"))
                        .Concat(Liste(m, "content_scripts").SelectMany(cs => Liste(cs, "matches")))
                        .Where(e => e.ValueKind == JsonValueKind.String).Select(e => e.GetString()!);
                    Maal("Nettleserutvidelser: vurdering", () => VurderUtvidelse($"{nettleser} ({Path.GetFileName(profil)})", navn, besk, tilg, idMappe, Str(m, "version")));
                    kode.Add(($"{nettleser} ({Path.GetFileName(profil)})", navn, ver));
                }
            }
        }

        // AI-adresser i koden: filene leses flere om gangen på tvers av utvidelsene (hver fil venter på disk og antivirus), funnene lages i samme rekkefølge
        Maal("Nettleserutvidelser: AI-adresser i koden", () =>
        {
            var treff = AiAdresserIKode(kode.Select(k => (k.Navn, k.Mappe)).ToList());
            for (int i = 0; i < kode.Count; i++) LeggTilAiAdresser(kode[i].Hvor, kode[i].Navn, kode[i].Mappe, treff[i]);
        });

        foreach (var (ffNavn, profil) in FirefoxProfiler())
        {
            using var doc = LesJson(Path.Combine(profil, "extensions.json"));
            if (doc == null) continue;
            foreach (var a in Liste(doc.RootElement, "addons"))
            {
                if (Str(a, "type") != "extension" || Str(a, "location") != "app-profile") continue;
                a.TryGetProperty("defaultLocale", out var dl);
                var tilg = a.TryGetProperty("userPermissions", out var up) ? Liste(up, "origins").Select(e => e.GetString() ?? "") : Enumerable.Empty<string>();
                VurderUtvidelse($"{ffNavn} ({Path.GetFileName(profil)})", Str(dl, "name"), Str(dl, "description"), tilg,
                    Path.Combine(profil, "extensions", (Str(a, "id") ?? "") + ".xpi"), Str(a, "version"));
            }
        }
        Maal("Nettleserutvidelser: broer", NettleserBroer);
    }

    /// <summary>Slår opp __MSG_navn__ i utvidelsens språkfil.</summary>
    private static string? Oversett(string mappe, string lokale, string? tekst)
    {
        if (tekst == null) return null;
        var m = Regex.Match(tekst, "^__MSG_(.+)__$");
        if (!m.Success) return tekst;
        // lokale kommer fra utvidelsens egen manifest.json og er ikke til å stole på. Tillat bare vanlige språkkoder,
        // så den ikke kan peke ut av mappa (f.eks. "..\\..\\") med Path.Combine.
        if (string.IsNullOrEmpty(lokale) || !Regex.IsMatch(lokale, @"^[A-Za-z0-9_-]{1,35}$")) return tekst;
        using var doc = LesJson(Path.Combine(mappe, "_locales", lokale, "messages.json"));
        if (doc == null || doc.RootElement.ValueKind != JsonValueKind.Object) return tekst;
        foreach (var p in doc.RootElement.EnumerateObject())
            if (string.Equals(p.Name, m.Groups[1].Value, StringComparison.OrdinalIgnoreCase))
                return Str(p.Value, "message") ?? tekst;
        return tekst;
    }

    private void VurderUtvidelse(string hvor, string? navn, string? beskrivelse, IEnumerable<string> tilganger, string mappe, string? versjon = null)
    {
        if (string.IsNullOrWhiteSpace(navn)) return;
        bool alleSider = tilganger.Any(t => t == "<all_urls>" || Regex.IsMatch(t, @"^(\*|https?)://\*/\*$"));
        var nettleser = hvor.Split(' ')[0];
        var visning = $"{Kutt(navn!, 40)} ({nettleser}-utvidelse)";
        Funn f;
        var r = FinnRegel(navn, utvidelse: true);
        var tekst0 = $" {navn} {beskrivelse} ".ToLowerInvariant();
        UtvidelseMisbruk(hvor, navn!, tilganger, mappe, erAi: r != null || _regler.UkjentUtvidelseOrd.Any(tekst0.Contains));
        if (r != null)
            f = LeggTil(visning, r.Kategori, RisikoTekst.Fra(r.Risiko), r.HvorforEnkelt ?? r.Hvorfor, $"Utvidelse i {hvor}", $"{hvor}: {mappe}", r, r.Enkelt);
        else
        {
            var tekst = $" {navn} {beskrivelse} ".ToLowerInvariant();
            if (!_regler.UkjentUtvidelseOrd.Any(tekst.Contains)) return;
            f = LeggTil(visning, "Nettleser-AI", Risiko.Rod,
                "Ukjent AI-utvidelse. Vi vet ikke hvem som lager den eller hvor dataene havner.",
                $"Utvidelse i {hvor}", $"{hvor}: {mappe}");
            f.Svakt();   // bare et ord i navnet: Mulig spor til noe annet bekrefter det
        }
        f.SettVersjon(versjon, "utvidelsens manifest");
        if (TvungneUtvidelser().Contains(Path.GetFileName(mappe)))
            f.Merknad("Lagt inn av IT-regel (ExtensionInstallForcelist). Brukeren kan ikke fjerne den.");
        if (alleSider)
        {
            f.Risiko = Risiko.Rod;
            f.Advarsel("Kan se alt på alle nettsider du besøker, også nettbanken.");
        }
    }

    // ---------- 8. Innebygd AI i nettleseren ----------
    private static long MappeStorrelse(string sti)
    {
        try
        {
            return Plattform.Filer(sti).Sum(f => f.Length);
        }
        catch { return 0; }
    }

    private static (int Verdi, string Hvor)? LesPolicy(string nokkel, string verdi)
    {
        if (!Plattform.ErWindows) return null;
        foreach (var (rot, navn) in new[] { (Registry.LocalMachine, "HKLM"), (Bruker.Hkcu, "HKCU") })
        {
            using var k = Tilgangslogg.Nokkel(rot, nokkel);
            if (k?.GetValue(verdi) is int v) return (v, navn);
        }
        return null;
    }
}
