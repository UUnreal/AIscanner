using System.Reflection;
using System.Runtime.InteropServices;

// P/Invoke til Windows-biblioteker søker bare i System32, ikke i mappa programmet ligger i
[assembly: DefaultDllImportSearchPaths(DllImportSearchPath.System32)]

namespace AISkanner.App;

internal static class Program
{
    // Bare System32: verken programmappa (nedlastingsmappa) eller arbeidsmappa.
    private const uint LOAD_LIBRARY_SEARCH_SYSTEM32 = 0x00000800;

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetDefaultDllDirectories(uint flags);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool SetDllDirectory(string? sti);

    /// <summary>Tid fra programmet startet til skjermen var klar. Vises i bunnlinjen, så oppstarten kan måles.</summary>
    internal static readonly System.Diagnostics.Stopwatch Klokke = System.Diagnostics.Stopwatch.StartNew();
    internal static long? OppstartMs;
    /// <summary>Tid fra start for hvert steg i oppstarten. Skrives ut av --vindutest, så byggeløypa måler hvor tiden går.</summary>
    internal static readonly List<string> Faser = new();
    internal static void Fase(string navn) { lock (Faser) Faser.Add($"{navn} {FraStart()} ms"); }
    internal static long FraStart()
    {
        try { using var p = System.Diagnostics.Process.GetCurrentProcess(); return Math.Max(Klokke.ElapsedMilliseconds, (long)(DateTime.Now - p.StartTime).TotalMilliseconds); }
        catch { return Klokke.ElapsedMilliseconds; }
    }

    /// <summary>
    /// Ingen AISkanner.exe.config i mappa (med skjulte filendelser ser den ut som en ekstra AISkanner.exe). Alle
    /// bibliotekene ligger inne i AISkanner.exe og lastes fra minnet når .NET spør etter dem, uansett versjon (det
    /// .config-fila gjorde med bindingRedirect). Biblioteker som ligger ved siden av programmet brukes aldri: en falsk
    /// DLL i nedlastingsmappa kan ikke kapre programmet.
    /// </summary>
    static Program()
    {
#if !DEBUG
        // .NET laster en DLL ved siden av programmet før den innebygde. Ligger det en med samme navn der (en falsk DLL i
        // nedlastingsmappa, eller rester av en gammel zip-mappe), starter ikke programmet.
        var mappe = AppDomain.CurrentDomain.BaseDirectory;
        var funnet = typeof(Program).Assembly.GetManifestResourceNames()
            .Where(n => n.StartsWith("lib.", StringComparison.Ordinal) && !n.StartsWith("lib.native.", StringComparison.Ordinal))
            .Select(n => n.Substring(4)).Where(n => File.Exists(Path.Combine(mappe, n))).ToList();
        if (funnet.Count > 0)
        {
            if (UtenVinduArg(Environment.GetCommandLineArgs())) { try { Console.Error.WriteLine("Fremmede DLL-er ved siden av AISkanner.exe: " + string.Join(", ", funnet)); } catch { } Environment.Exit(3); }
            MessageBox.Show("AI-skanner starter ikke fordi disse filene ligger ved siden av AISkanner.exe og kunne blitt kjørt i stedet for programmets egne:\r\n\r\n" +
                string.Join("\r\n", funnet) + "\r\n\r\nFlytt AISkanner.exe til en tom mappe, eller slett filene.\r\nMappe: " + mappe,
                "AI-skanner", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            Environment.Exit(3);
        }
#endif
        AppDomain.CurrentDomain.AssemblyResolve += AnnenVersjon;
    }

    private static readonly Dictionary<string, Assembly> Innbakt = new(StringComparer.OrdinalIgnoreCase);
    internal static readonly List<string> Omdirigert = new();

    private static Assembly? AnnenVersjon(object? _, ResolveEventArgs e)
    {
        try
        {
            var navn = new AssemblyName(e.Name).Name;
            if (string.IsNullOrEmpty(navn) || navn!.IndexOfAny(new[] { '\\', '/', ':' }) >= 0) return null;
            lock (Innbakt)
            {
                if (Innbakt.TryGetValue(navn, out var kjent)) return kjent;
                using var r = typeof(Program).Assembly.GetManifestResourceStream("lib." + navn + ".dll");
                if (r == null) return null;
                var ms = new MemoryStream(); r.CopyTo(ms);
                return Innbakt[navn] = Assembly.Load(ms.ToArray());
            }
        }
        catch (Exception x) { lock (Omdirigert) Omdirigert.Add($"{e.Name}: {x.GetType().Name}: {x.Message}"); return null; }
    }

    // Holdes åpen så lenge programmet kjører: ingen kan bytte ut WebView2Loader.dll etter at den er sjekket
    private static FileStream? _laster;

    /// <summary>
    /// WebView2Loader.dll (Microsofts lasterfil, 166 KB) kan ikke lastes fra minnet. Den ligger inne i AISkanner.exe og
    /// skrives til en ny mappe med tilfeldig navn inne i vindusmappa (%LOCALAPPDATA%\AISkanner\Vindu-pid), som slettes
    /// ved neste start. Fila sjekkes byte for byte og holdes låst mot endring og sletting, så et program som kjører som
    /// vanlig bruker ikke kan bytte den ut og få den kjørt når AI-skanneren kjører som administrator.
    /// </summary>
    internal static void Laster(string vindu)
    {
        using var r = typeof(Program).Assembly.GetManifestResourceStream("lib.native.WebView2Loader.dll");
        if (r == null) return;
        var dll = new byte[r.Length];
        for (int n = 0, i; n < dll.Length; n += i) if ((i = r.Read(dll, n, dll.Length - n)) == 0) throw new EndOfStreamException();
        // Ny mappe med tilfeldig navn, og fila må være ny: ingen kan legge en DLL der på forhånd
        var mappe = Path.Combine(vindu, Path.GetRandomFileName());
        Directory.CreateDirectory(mappe);
        var sti = Path.Combine(mappe, "WebView2Loader.dll");
        using (var f = new FileStream(sti, FileMode.CreateNew, FileAccess.Write, FileShare.None)) f.Write(dll, 0, dll.Length);
        _laster = new FileStream(sti, FileMode.Open, FileAccess.Read, FileShare.Read);
        var lest = new byte[dll.Length + 1];
        int antall = 0;
        for (int i; antall < lest.Length && (i = _laster.Read(lest, antall, lest.Length - antall)) > 0;) antall += i;
        if (antall != dll.Length || !dll.SequenceEqual(lest.Take(antall))) throw new IOException("WebView2Loader.dll ble endret etter at den ble skrevet.");
        // Lastes fra den ekte stien til fila som er sjekket og låst, ikke via en mappe noen kan ha byttet med en lenke
        var ekte = new System.Text.StringBuilder(1024);
        var lengde = GetFinalPathNameByHandleW(_laster.SafeFileHandle, ekte, (uint)ekte.Capacity, 0);
        if (lengde == 0 || lengde >= ekte.Capacity || ekte.ToString().StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase)) throw new IOException("Fant ikke stien til WebView2Loader.dll.");
        Microsoft.Web.WebView2.Core.CoreWebView2Environment.SetLoaderDllFolderPath(Path.GetDirectoryName(ekte.ToString().Replace(@"\\?\", ""))!);
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint GetFinalPathNameByHandleW(Microsoft.Win32.SafeHandles.SafeFileHandle fil, System.Text.StringBuilder sti, uint lengde, uint flagg);

    [STAThread]
    private static void Main(string[] args)
    {
        UtenVindu = UtenVinduArg(args);   // først, så ingen feil i oppstarten viser en melding når Intune kjører uten bruker
        // Byggeløypa: laster bibliotekene og kjører kontrollen uten vindu, i mappa slik brukeren får den
        // UTF-8 ut, ellers blir æøå til � i CI-merknadene
        if (args.Contains("--lastetest") || args.Contains("--ytelse") || args.Contains("--vindutest"))
            Console.SetOut(new StreamWriter(Console.OpenStandardOutput(), new System.Text.UTF8Encoding(false)) { AutoFlush = true });
        if (args.Contains("--lastetest")) { Environment.Exit(Lastetest()); return; }
        if (args.Contains("--ytelse")) { Environment.Exit(Ytelse(args.Contains("--fullt"))); return; }

        // Programmet skal aldri forsvinne uten å si hvorfor. Feil vises i en melding som kan kopieres (Ctrl+C).
        AppDomain.CurrentDomain.UnhandledException += (_, e) => VisFeil(e.ExceptionObject as Exception);
        Application.SetUnhandledExceptionMode(UnhandledExceptionMode.CatchException);
        Application.ThreadException += (_, e) => VisFeil(e.Exception);

        // Sikkerhet: systembiblioteker (winsqlite3, iphlpapi, wintrust, dnsapi) lastes bare fra System32, aldri fra
        // programmappa eller arbeidsmappa. Hindrer DLL-kapring der en falsk DLL i nedlastingsmappa blir kjørt.
        // WebView2Loader.dll lastes med full sti (Laster), så den trenger ikke søk.
        try { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32); } catch { }
        try { SetDllDirectory(""); } catch { }   // ta arbeidsmappa helt ut av søket (eldre Windows uten kallet over)

        // Sikkerhet: en ondsinnet YARA-regel (ai-modeller.yar ved siden av programmet) kan ikke henge
        // programmet med et regex som aldri blir ferdig. Alle regex får en øvre tidsgrense.
        try { AppDomain.CurrentDomain.SetData("REGEX_DEFAULT_MATCH_TIMEOUT", TimeSpan.FromSeconds(2)); } catch { }

        // Søket gjelder brukeren som er logget inn, også når IT godkjente admin med sin egen konto
        Fase("Main");
        Bruker.Velg();
        Fase("bruker valgt");

        // Flåtemodus (IT, for eksempel Intune): søk uten vindu og skriv rapporten til mappa IT har gitt, eller slå sammen rapportene der
        if (UtenVindu)
        {
            var ut = Verdi(args, "--ut"); var sm = Verdi(args, "--sla-sammen");
            if (ut == null && sm == null) { Feilut("Bruk: AISkanner.exe --ut <mappe> [--fullt]  eller  AISkanner.exe --sla-sammen <mappe>"); Environment.Exit(3); return; }
            Environment.Exit(ut != null ? Flaatesok(ut, args.Contains("--fullt")) : SlaSammen(sm!)); return;
        }

        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);
        if (args.Contains("--lisens")) { MessageBox.Show(Lisens.Tekst(), "AI-skanner: lisens (MIT)", MessageBoxButtons.OK, MessageBoxIcon.Information); return; }
        if (args.Contains("--kontroll")) { try { VisKontroll(args.Contains("--en")); } catch (Exception e) { VisFeil(e); } return; }
        try { Kjor(args); }
        catch (Exception e) { VisFeil(e); }
    }

    // Egen metode: hvis en DLL mangler, feiler den her (når vinduet lages), etter at feilmeldingen er klar.
    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.NoInlining)]
    private static void Kjor(string[] args) => Application.Run(new Hovedvindu(args));

    // «AISkanner.exe --kontroll»: lager kjente spor i en midlertidig mappe, sjekker at hver alarm slår ut,
    // sletter mappa og viser resultatet (Ctrl+C kopierer). Ingenting lagres.
    private static void VisKontroll(bool engelsk)
    {
        var tekst = Skanner.Kontroll(Regelsett.Last());
        if (engelsk) tekst = string.Join("\r\n", tekst.Split(new[] { "\r\n", "\n" }, StringSplitOptions.None).Select(l => Engelsk.Til(l)));
        var feil = tekst.Contains("FEIL");
        MessageBox.Show(tekst + "\r\n" + (engelsk ? "Press Ctrl+C to copy." : "Trykk Ctrl+C for å kopiere."),
            engelsk ? "AI Scanner: alarm check" : "AI-skanner: kontroll av alarmene", MessageBoxButtons.OK,
            feil ? MessageBoxIcon.Warning : MessageBoxIcon.Information);
    }

    /// <summary>Måler et helt søk i .NET Framework 4.8 (det brukeren kjører) og skriver tiden per sjekk. Brukes av CI.</summary>
    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.NoInlining)]
    private static int Ytelse(bool fullt)
    {
        var sok = new Skanner(Regelsett.Last()) { LytteSekunder = 0, Fullt = fullt };
        Task.Run(() => sok.KjorAsync()).GetAwaiter().GetResult();
        foreach (var t in sok.Tider.OrderByDescending(t => t.Value)) Console.WriteLine($"{t.Value.TotalSeconds,7:0.00} s  {t.Key}");
        Console.WriteLine($"Mapper gått gjennom: {sok.MapperLest}, filhoder lest: {ModellFormat.Filhoder}");
        return 0;
    }

    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.NoInlining)]
    private static int Lastetest()
    {
        try
        {
            var tekst = Skanner.Kontroll(Regelsett.Last());
            var feil = tekst.Contains("FEIL");
            Console.WriteLine(tekst.Split('\n').LastOrDefault(l => l.Trim().Length > 0)?.Trim());
            if (feil) Console.WriteLine(string.Join("\n", tekst.Split('\n').Where(l => l.Contains("FEIL"))));

            // SQLite fra Windows (winsqlite3.dll i System32), slik nettleserhistorikken leses
            var tom = Path.GetTempFileName();
            try
            {
                long svar = 0;
                using (var db = new WinSqlite(tom)) db.Les("SELECT 41 + ?", 1, r => svar = r.Tall(0));
                Console.WriteLine($"SQLite: {(svar == 42 ? "OK" : "FEIL")}");
                feil |= svar != 42;
            }
            finally { try { File.Delete(tom); } catch { } }

            // Et helt søk i .NET Framework 4.8 (det brukeren kjører) og med kort lytting: ingen sjekk skal krasje
            var sok = new Skanner(Regelsett.Last()) { LytteSekunder = 2 };
            var funn = Task.Run(() => sok.KjorAsync()).GetAwaiter().GetResult();
            var stoppet = (Tilgangslogg.Aktiv?.Oppforinger ?? (IReadOnlyCollection<Tilgang>)Array.Empty<Tilgang>())
                .Where(t => t.Hva == "Sjekk" && t.Utfall == Utfall.Feil).Select(t => $"{t.Mal}: {t.Detalj}").ToList();
            Console.WriteLine($"Søk: {sok.Tider.Sum(t => t.Value.TotalSeconds):0.0} s i sum, {(stoppet.Count == 0 ? "ingen sjekk stoppet" : "stoppet: " + string.Join(" | ", stoppet))}");
            Console.WriteLine("Rapport: " + (Rapport.Tekst(funn, sok).Length > 0 ? "OK" : "FEIL") + ", CSV: " + (Rapport.Csv(funn).Length > 0 ? "OK" : "FEIL"));
            feil |= stoppet.Count > 0;
            Console.WriteLine(sok.SrumStatus ?? "SRUM: ikke lest");
            feil |= sok.SrumStatus == null || sok.SrumStatus.StartsWith("SRUM: feil") || System.Text.RegularExpressions.Regex.IsMatch(sok.SrumStatus, @"SRUM: 0 | 0 programmer|id-tabellen finnes ikke");
            // Ingen funn uten kilde, og skannerens egen aktivitet er aldri bevis
            var utenKilde = Kildesjekk.Mangler(funn);
            Console.WriteLine(utenKilde.Count == 0 ? "Kilder: hvert funn har kilde" : "Kilder FEIL: " + string.Join(" | ", utenKilde));
            feil |= utenKilde.Count > 0;

            // UDP fra Windows' nettverkshendelser: ett testdatagram til en dokumentasjonsadresse (TEST-NET-1, rutes ikke) skal sees
            // med riktig program, adresse og port. Bare i testen; programmet selv sender aldri noe slikt.
            using (var etw = NettEtw.Start(out var etwGrunn))
            {
                if (etw == null) { Console.WriteLine("UDP-hendelser: FEIL, " + etwGrunn); feil = true; }
                else
                {
                    using (var u = new System.Net.Sockets.UdpClient())
                        for (int i = 0; i < 3; i++) { u.Send(new byte[32], 32, "192.0.2.1", 3478); Thread.Sleep(300); }
                    NettEtw.Strom? sett = null;
                    for (int i = 0; i < 20 && sett == null; i++)
                    {
                        Thread.Sleep(250);
                        sett = etw.Strommer().FirstOrDefault(s => s.Ip.ToString() == "192.0.2.1");
                    }
                    var egenPid = System.Diagnostics.Process.GetCurrentProcess().Id;
                    bool riktig = sett != null && sett.Port == 3478 && sett.Pid == egenPid && sett.Ut >= 32;
                    Console.WriteLine($"UDP-hendelser: {(riktig ? "OK" : "FEIL")}, {etw.Hendelser} UDP-hendelser, {etw.Strommer().Count} strømmer" +
                        (sett != null ? $", testdatagram sett: pid {sett.Pid} (egen {egenPid}), port {sett.Port}, {sett.Ut} byte ut" : ", testdatagrammet ble ikke sett"));
                    feil |= !riktig;
                }
            }

            // WebView2: begge DLL-ene (fra minnet) og WebView2Loader.dll (skrevet til en mappe som slettes) lastes
            var lastermappe = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "AISkanner", $"Vindu-{System.Diagnostics.Process.GetCurrentProcess().Id}");
            Laster(lastermappe);
            using (var vindu = new Microsoft.Web.WebView2.WinForms.WebView2()) { }
            try { Console.WriteLine("WebView2: " + Microsoft.Web.WebView2.Core.CoreWebView2Environment.GetAvailableBrowserVersionString()); }
            catch (Microsoft.Web.WebView2.Core.WebView2RuntimeNotFoundException) { Console.WriteLine("WebView2: lasteren virker, Edge WebView2 Runtime er ikke installert"); }

            Console.WriteLine(feil ? "LASTETEST FEIL" : "LASTETEST OK");
            return feil ? 1 : 0;
        }
        catch (Exception e) { Console.WriteLine("LASTETEST FEIL\n" + e); return 2; }
        finally { lock (Omdirigert) foreach (var o in Omdirigert) Console.WriteLine("Annen versjon: " + o); }
    }

    private static bool UtenVindu;

    private static bool UtenVinduArg(string[] args) => args.Contains("--ut") || args.Contains("--sla-sammen");

    private static void Feilut(string s) { try { Console.Error.WriteLine(s); } catch { } }

    private static string? Verdi(string[] args, string navn) => Array.IndexOf(args, navn) is var i && i >= 0 && i + 1 < args.Length && !args[i + 1].StartsWith("--") ? args[i + 1] : null;

    /// <summary>«--ut mappe»: helt søk uten vindu, rapporten (JSON) skrives som &lt;PC&gt;-&lt;tid&gt;.json. 0 = skrevet, 3 = feil. Ingen melding vises.</summary>
    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.NoInlining)]
    private static int Flaatesok(string mappe, bool fullt)
    {
        try
        {
            if (!Directory.Exists(mappe)) { Feilut($"Mappa finnes ikke: {mappe}"); return 3; }
            var sok = new Skanner(Regelsett.Last()) { Fullt = fullt };
            var funn = Task.Run(() => sok.KjorAsync()).GetAwaiter().GetResult();
            Console.WriteLine(Flaate.Skriv(mappe, Rapport.Json(funn, sok)));
            return 0;
        }
        catch (Exception e) { Feilut(e.Message); return 3; }
    }

    /// <summary>«--sla-sammen mappe»: leser rapportene i mappa og skriver samlet-&lt;tid&gt;.csv der. 0 = skrevet, 3 = feil.</summary>
    private static int SlaSammen(string mappe)
    {
        try
        {
            var (csv, pcer) = Flaate.SlaSammen(mappe);
            var fil = Path.Combine(Path.GetFullPath(mappe), $"samlet-{DateTime.Now:yyyyMMdd-HHmmss}.csv");
            File.WriteAllText(fil, csv, new System.Text.UTF8Encoding(false));
            Console.WriteLine($"{fil} ({pcer} PC-er)");
            return 0;
        }
        catch (Exception e) { Feilut(e.Message); return 3; }
    }

    private static void VisFeil(Exception? e)
    {
        if (UtenVindu) { Feilut(e?.ToString() ?? "ukjent feil"); Environment.Exit(3); }
        try
        {
            var tekst = "AI-skanner kunne ikke starte eller stoppet med en feil.\r\n\r\n" +
                        "Trykk Ctrl+C for å kopiere denne meldingen og send den til IT eller utvikleren.\r\n\r\n" +
                        $"Versjon: {typeof(Program).Assembly.GetName().Version}\r\nMappe: {AppDomain.CurrentDomain.BaseDirectory}\r\n\r\n{e}";
            MessageBox.Show(tekst, "AI-skanner: feil", MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
        catch { }
    }
}
