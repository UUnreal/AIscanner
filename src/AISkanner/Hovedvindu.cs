using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.WinForms;

namespace AISkanner.App;

/// <summary>
/// Vinduet. Skjermbildene er HTML (ui/index.html) vist i WebView2, så designet kan se ut som en iPhone-app.
/// Siden er bygd inn i programmet, laster ingenting fra nett og kan ikke navigere bort.
/// </summary>
public sealed class Hovedvindu : Form
{
    // «Public beta» i tittel, topplinje og Om til Microsoft har signert programmet. Store-utgaven er signert av Microsoft og får ikke merket.
    // Sett til false for å fjerne merket overalt.
    internal const bool PublicBeta = true;
    private static bool VisBeta => PublicBeta && !ErPakke();

    private readonly WebView2 _web = new() { Dock = DockStyle.Fill };
    // Reglene lastes i bakgrunnen mens vinduet og WebView2 starter, så de ikke forsinker oppstarten
    private readonly Task<Regelsett> _reglerLast = Task.Run(() => Regelsett.Last());
    private Regelsett _regler => _reglerLast.GetAwaiter().GetResult();
    private List<Funn> _resultat = new();
    private Skanner? _skanner;
    private bool _soker;
    private CancellationTokenSource? _lyttStopp;
    // Språk: følger Windows til brukeren trykker på et flagg. Lagres ikke mellom kjøringer.
    private bool _engelsk = System.Globalization.CultureInfo.CurrentUICulture.TwoLetterISOLanguageName is not ("nb" or "nn" or "no");
    // Revisjonslogg: av til brukeren velger Ja på startskjermen. Da skrives én ny fil per søk, aldri over en gammel.
    private bool _revisjon;
    private bool _fullt;
    private string? _revisjonSti;
    private bool _vist;
    // Lys eller mørk følger brukerens valg i vinduet (siden starter lyst), ikke Windows. Valget følger med til administrator-vinduet.
    private bool _mork;
    private double _sekunder;
    private readonly string[] _args;

    private static readonly JsonSerializerOptions Json = new() { PropertyNamingPolicy = JsonNamingPolicy.CamelCase };

    /// <param name="args">--sok: startet på nytt som administrator for å måle datamengde, så søk med en gang.</param>
    public Hovedvindu(string[] args)
    {
        _args = args;
        // Valgene følger med når programmet startes på nytt som administrator
        _revisjon = args.Contains("--revisjon");
        _fullt = args.Contains("--fullt");
        _mork = args.Contains("--mork");
        if (args.Contains("--en")) _engelsk = true;
        else if (args.Contains("--no")) _engelsk = false;
        // Store-utgaven heter findhiddenai i Start og i Store. Samme navn i tittellinjen, så navnet stemmer overalt.
        Text = (ErPakke() ? "findhiddenai · AI-skanner" : "AI-skanner") + (VisBeta ? " · Public beta" : "");
        using (var ikon = typeof(Hovedvindu).Assembly.GetManifestResourceStream("AISkanner.ikon.ico")) if (ikon != null) Icon = new Icon(ikon);
        ClientSize = new Size(980, 760);
        MinimumSize = new Size(560, 600);
        StartPosition = FormStartPosition.CenterScreen;
        // Startet på nytt som administrator: samme plass og størrelse som vinduet før, så det ser ut som ett vindu
        var vi = Array.IndexOf(args, "--vindu");
        if (vi >= 0 && vi + 1 < args.Length && args[vi + 1].Split(',') is { Length: 5 } d
            && d.Take(4).All(x => int.TryParse(x, out _)))
        {
            var r = new Rectangle(int.Parse(d[0]), int.Parse(d[1]), int.Parse(d[2]), int.Parse(d[3]));
            if (Screen.AllScreens.Any(sk => sk.WorkingArea.IntersectsWith(r)))
            {
                StartPosition = FormStartPosition.Manual;
                Bounds = r;
                if (d[4] == "max") WindowState = FormWindowState.Maximized;
            }
        }
        // Samme bakgrunn som siden, så vinduet aldri viser en annen farge (sort) før siden er tegnet.
        // Før 2.60.9 fulgte vinduet Windows' mørke modus mens siden startet lyst: det ga et sort glimt.
        BackColor = Bakgrunn(_mork);
        _web.DefaultBackgroundColor = BackColor;
        Controls.Add(_web);
        Load += async (_, _) => await StartAsync();
        // Systemkurven bare i Store-utgaven (som Store-apper): X legger vinduet der. Exe-fila lukker helt på X, så den kan
        // slettes med en gang (last ned, kjør, slett). --kurv: byggeløypa tester kurven med exe-fila.
        if ((ErPakke() || args.Contains("--kurv")) && !args.Contains("--vindutest"))
        {
            _kurv = Kurv.Ikon(Icon, Text.Length > 63 ? Text.Substring(0, 63) : Text, () => _engelsk, VisFraKurv, Avslutt);
            // Ny start av programmet: hent fram vinduet (lyttes på når vinduet finnes, så ingen beskjed går tapt)
            HandleCreated += (_, _) =>
            {
                if (Kurv.Vis is { } vis && _visVent == null)
                    _visVent = ThreadPool.RegisterWaitForSingleObject(vis, (_, _) => { try { BeginInvoke(new Action(VisFraKurv)); } catch (InvalidOperationException) { } }, null, -1, false);
            };
        }
        // Byggeløypa: kommer ikke «klar» fra siden innen 60 sekunder, er vinduet tomt eller hengt
        if (args.Contains("--vindutest"))
        {
            var frist = new System.Windows.Forms.Timer { Interval = 60000 };
            frist.Tick += (_, _) => { Console.WriteLine("VINDUTEST FEILET: siden sa aldri klar (skript blokkert eller feil)"); Environment.Exit(1); };
            frist.Start();
        }
    }

    private async Task StartAsync()
    {
        try
        {
            // WebView2 må ha en mappe mens vinduet er åpent. Den er ny for hver kjøring og slettes når programmet lukkes,
            // så programmet lagrer ingenting mellom søk.
            // Rester etter tidligere kjøringer slettes i bakgrunnen; det kan være mange filer og skal ikke holde igjen vinduet
            // Som administrator ryddes ikke rester: mappa kan brukeren endre, og en sletting som administrator der er risikabel
            if (!Nettverk.ErAdmin()) _ = Task.Run(() => RyddVindusdata(alle: true));
            var data = Path.Combine(Rot, $"Vindu-{System.Diagnostics.Process.GetCurrentProcess().Id}");
            Program.Fase("vindu lastet");
            Program.Laster(data);
            Program.Fase("WebView2Loader skrevet");
            var miljo = await CoreWebView2Environment.CreateAsync(null, data);
            Program.Fase("WebView2-miljø");
            await _web.EnsureCoreWebView2Async(miljo);
            Program.Fase("WebView2 klar");
        }
        catch (WebView2RuntimeNotFoundException)
        {
            Vis();
            MessageBox.Show(this,
                "Denne PC-en mangler Microsoft Edge WebView2, som AI-skanneren trenger for å vise vinduet.\n\n" +
                "Last den ned gratis fra Microsoft: https://developer.microsoft.com/microsoft-edge/webview2/",
                "AI-skanner", MessageBoxButtons.OK, MessageBoxIcon.Information);
            Avslutt();
            return;
        }
        catch (Exception x) when (!IsDisposed)
        {
            // Annen feil i WebView2 (låst fil, tilgang nektet, ødelagt installasjon): forklar og lukk, aldri et tomt vindu
            Vis();
            MessageBox.Show(this, "AI-skanneren kunne ikke åpne vinduet (WebView2): " + x.Message, "AI-skanner", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            Avslutt();
            return;
        }
        if (IsDisposed) return;

        var w = _web.CoreWebView2;
        // Siden følger samme tema som vinduet, også om WebView2 ville valgt noe annet
        try { w.Profile.PreferredColorScheme = CoreWebView2PreferredColorScheme.Light; } catch { }
        w.Settings.AreDevToolsEnabled = false;
        w.Settings.AreDefaultContextMenusEnabled = false;
        w.Settings.AreDefaultScriptDialogsEnabled = false;
        w.Settings.AreBrowserAcceleratorKeysEnabled = false;
        w.Settings.IsStatusBarEnabled = false;
        w.Settings.IsZoomControlEnabled = false;
        w.Settings.IsPasswordAutosaveEnabled = false;
        w.Settings.IsGeneralAutofillEnabled = false;
        w.Settings.AreHostObjectsAllowed = false;
        // Siden får aldri forlate seg selv eller åpne nye vinduer
        bool forste = true;
        w.NavigationStarting += (_, e) => { if (!forste) e.Cancel = true; forste = false; };
        w.NewWindowRequested += (_, e) => e.Handled = true;
        // En feil i én melding fra siden skal gi en forklaring, ikke krasjvinduet
        w.WebMessageReceived += async (_, e) =>
        {
            try { await MottaAsync(e.WebMessageAsJson); }
            catch (Exception x) when (x is IOException or UnauthorizedAccessException or InvalidOperationException or System.Security.SecurityException)
            {
                MessageBox.Show(this, (_engelsk ? "This could not be done: " : "Dette kunne ikke gjøres: ") + x.Message, "AI-skanner", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            }
        };
        // Siden får vite om vi kjører som administrator, så startknappene viser riktig valg
        w.NavigationCompleted += (_, _) =>
        {
            // Fra Windows startet prosessen (også lasting av .NET) til vinduet er klart
            Program.OppstartMs ??= Program.FraStart();
            Program.Fase("side lastet");
            Send(new { type = "modus", admin = Nettverk.ErAdmin(), sprak = _engelsk ? "en" : "no", revisjon = _revisjon, fullt = _fullt, mork = _mork, beta = VisBeta, pakke = ErPakke(), oppstartMs = Program.OppstartMs });
            if (_args.Contains("--sok")) Send(new { type = "start" });
        };

        using var s = Assembly.GetExecutingAssembly().GetManifestResourceStream("AISkanner.ui.index.html")!;
        using var r = new StreamReader(s, Encoding.UTF8);
        var html = await r.ReadToEndAsync();
        // Linjeskift som nettleseren ser dem (\n). Bygges exe-en fra en Windows-utsjekk har fila \r\n, og da stemmer ikke
        // hashen under med skriptet nettleseren hasher: alle skript blokkeres og vinduet blir tomt (2.60.2 og 2.60.3).
        html = html.Replace("\r\n", "\n").Replace('\r', '\n');
        // Bare de to skriptene i selve fila får kjøre (hash i CSP i stedet for 'unsafe-inline'), så tekst som ved en feil blir HTML aldri kan kjøre skript
        using (var sha = System.Security.Cryptography.SHA256.Create())
            html = html.Replace("script-src 'unsafe-inline'", "script-src " + string.Join(" ", System.Text.RegularExpressions.Regex.Matches(html, "<script>(.*?)</script>", System.Text.RegularExpressions.RegexOptions.Singleline)
                .Cast<System.Text.RegularExpressions.Match>().Select(m => $"'sha256-{Convert.ToBase64String(sha.ComputeHash(Encoding.UTF8.GetBytes(m.Groups[1].Value)))}'")));
        w.NavigateToString(html);
    }

    private static readonly string Rot = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "AISkanner");

    // Vinduet holdes usynlig (DWM-skjult) til siden er tegnet. Ellers ser man først et tomt vindu og så innholdet,
    // som ser ut som to vinduer. Skjult vindu tegnes likevel, så WebView2 starter som før.
    [System.Runtime.InteropServices.DllImport("dwmapi.dll")]
    private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int verdi, int storrelse);
    private const int DWMWA_CLOAK = 13;
    private bool _skjult;

    protected override void OnHandleCreated(EventArgs e)
    {
        base.OnHandleCreated(e);
        int paa = 1;
        // Vinduet vises med en gang i sidens bakgrunnsfarge, så brukeren ser at programmet starter (nettleserdelen kan
        // bruke flere sekunder første gang etter oppstart av PC-en). Skjules bare når programmet startes på nytt som
        // administrator: da står det gamle vinduet til det nye er tegnet, så brukeren aldri ser to vinduer.
        if (_args.Contains("--klar"))
            try { _skjult = DwmSetWindowAttribute(Handle, DWMWA_CLOAK, ref paa, sizeof(int)) == 0; } catch { }
        // Mørk tittellinje når Windows er i mørk modus (Windows 10 20H1 og nyere)
        if (_mork) MorkTittel();
        // Sikkerhetsnett: vises uansett etter 3 s, så vinduet aldri blir borte
        if (_skjult) _ = Task.Delay(3000).ContinueWith(_ => { try { BeginInvoke(new Action(Vis)); } catch { } });
    }

    private const int DWMWA_USE_IMMERSIVE_DARK_MODE = 20;

    [System.Runtime.InteropServices.DllImport("user32.dll")]
    private static extern bool SetForegroundWindow(IntPtr hWnd);

    [System.Runtime.InteropServices.DllImport("user32.dll")]
    private static extern bool AllowSetForegroundWindow(int prosess);

    private void Vis()
    {
        if (IsDisposed) return;
        if (_skjult)
        {
            _skjult = false;
            int av = 0;
            try { DwmSetWindowAttribute(Handle, DWMWA_CLOAK, ref av, sizeof(int)); } catch { }
            // Foran, ikke bak andre vinduer, og det gamle vinduet (før administrator) lukkes først nå
            try { Activate(); SetForegroundWindow(Handle); } catch { }
            var ki = Array.IndexOf(_args, "--klar");
            if (ki >= 0 && ki + 1 < _args.Length && System.Text.RegularExpressions.Regex.IsMatch(_args[ki + 1], @"^AISkanner-klar-\d+$"))
                try { using var e = EventWaitHandle.OpenExisting(_args[ki + 1]); e.Set(); } catch { }
        }
        // Innholdet tones inn først når vinduet er synlig
        try { Send(new { type = "vist" }); } catch { }
    }

    private static Color Bakgrunn(bool mork) => mork ? Color.FromArgb(16, 18, 22) : Color.FromArgb(238, 241, 246);   // --bg i siden (#101216 / #eef1f6)

    /// <summary>Tittellinjen og bakgrunnen følger valget Lys/Mørk i vinduet.</summary>
    private void MorkTittel()
    {
        int v = _mork ? 1 : 0;
        try { DwmSetWindowAttribute(Handle, DWMWA_USE_IMMERSIVE_DARK_MODE, ref v, sizeof(int)); } catch { }
    }

    private System.Diagnostics.Stopwatch? _lukket;
    private NotifyIcon? _kurv;
    private RegisteredWaitHandle? _visVent;
    private bool _avslutt;

    /// <summary>Avslutter helt (Avslutt i kurvmenyen, feil ved oppstart, administrator-starten tar over).</summary>
    private void Avslutt()
    {
        _avslutt = true;
        if (!IsDisposed) Close();
    }

    protected override void OnFormClosing(FormClosingEventArgs e)
    {
        // X (og Alt+F4) legger vinduet i systemkurven. Avslutt i menyen, utlogging og Windows som stenger avslutter.
        if (_kurv != null && !_avslutt && e.CloseReason == CloseReason.UserClosing)
        {
            e.Cancel = true;
            SkjulIKurv();
            return;
        }
        base.OnFormClosing(e);
    }

    private void SkjulIKurv()
    {
        Hide();
        Stille();
    }

    /// <summary>
    /// Skjult vindu er stille: ingen målinger hvert sekund og ingen vakt. Et søk eller en lytting som pågår fullføres
    /// først (brukeren startet det), så blir det stille. Resultatet ligger bare i minnet.
    /// </summary>
    private void Stille()
    {
        if (Visible || _avslutt || IsDisposed || _soker || _skanner?.LytterNa == true) return;
        _nettverk?.Klokke.Stop();
        foreach (var f in _folg.Values) f.Klokke.Stop();
        StoppVakt();
        // Nettleserdelen sover til vinduet vises igjen (mindre minne og ingen CPU)
        _ = Sov();
        async Task Sov() { try { if (_web.CoreWebView2 is { } w) await w.TrySuspendAsync(); } catch (Exception x) when (x is InvalidOperationException or COMException) { } }
    }

    private void VisFraKurv()
    {
        if (IsDisposed || _avslutt) return;
        Vaakn();
        Show();
        if (WindowState == FormWindowState.Minimized) WindowState = FormWindowState.Normal;
        try { Activate(); SetForegroundWindow(Handle); } catch { }
        _nettverk?.Klokke.Start();
        foreach (var f in _folg.Values) f.Klokke.Start();
        // Vakten starter igjen fra nå; siden viser klokkeslettet den startet
        if (_skanner != null && !_soker) StartVakt();
    }

    private void Vaakn()
    {
        try { if (_web.CoreWebView2 is { IsSuspended: true } w) w.Resume(); } catch (Exception x) when (x is InvalidOperationException or COMException) { }
    }

    /// <summary>Vakt følger AI-agentene mens vinduet vises (bare i minnet). Kobles til søket som vises.</summary>
    private void StartVakt()
    {
        if (_vaktStart != null || _skanner is not { } s) return;
        var start = _vaktStart = Task.Run(() => Vakt.Start(s, Kommandolinje.Tillatt(_regler, out _), Array.Empty<string>()));
        _ = start.ContinueWith(t =>
        {
            // Stoppet før den kom i gang: StoppVakt avslutter den (også når vinduet er lukket og denne aldri kjører)
            if (!ReferenceEquals(_vaktStart, t)) return;
            _vakt = t.Result;
            if (_skanner != null) _skanner.Vakt = _vakt;
        }, CancellationToken.None, TaskContinuationOptions.OnlyOnRanToCompletion, TaskScheduler.FromCurrentSynchronizationContext());
    }

    private void StoppVakt()
    {
        var start = _vaktStart;
        _vaktStart = null;
        _vakt?.Dispose(); _vakt = null;
        if (_skanner != null) _skanner.Vakt = null;
        if (start is { IsCompleted: false }) start.ContinueWith(t => t.Result.Dispose(), TaskContinuationOptions.OnlyOnRanToCompletion);
    }

    protected override void OnFormClosed(FormClosedEventArgs e)
    {
        // Vinduet forsvinner med en gang. Oppryddingen under (nettleserdelen avslutter, vindusdata slettes) skjer etterpå,
        // usynlig, i stedet for at et frosset vindu står på skjermen i opptil 3 sekunder.
        try { Hide(); } catch { }
        _visVent?.Unregister(null); _visVent = null;
        if (_kurv != null) { _kurv.Visible = false; _kurv.Dispose(); _kurv = null; }
        // Navnet slippes før oppryddingen (opptil 2 s), så en ny start rett etter Avslutt åpner et nytt vindu
        Kurv.Slipp();
        _lyttStopp?.Cancel();
        StoppAlleFolg();
        StoppNettverk();
        StoppVakt();
        base.OnFormClosed(e);
        // Venter på at nettleserdelen faktisk har avsluttet (høyst 2 s), og rydder så én gang. WebView2Loader.dll er lastet
        // i denne prosessen og kan ikke slettes før den avslutter; den mappa ryddes ved neste start. (Før: prøvde i 3 s hver gang.)
        int nettleser = 0;
        try { nettleser = (int)(_web.CoreWebView2?.BrowserProcessId ?? 0); } catch { }
        _web.Dispose();
        if (nettleser > 0) try { using var p = System.Diagnostics.Process.GetProcessById(nettleser); p.WaitForExit(2000); } catch { }
        RyddVindusdata(alle: false);
        if (_lukket != null) Console.WriteLine($"VINDUTEST LUKKING: {_lukket.ElapsedMilliseconds} ms til vindusdata var ryddet");
    }

    /// <summary>Sletter vindusdata. alle: også rester etter tidligere kjøringer som ble avbrutt. Returnerer true når alt er borte.</summary>
    private static bool RyddVindusdata(bool alle)
    {
        try
        {
            if (!Directory.Exists(Rot)) return true;
            var egen = $"Vindu-{System.Diagnostics.Process.GetCurrentProcess().Id}";
            foreach (var d in Directory.GetDirectories(Rot))
            {
                var navn = Path.GetFileName(d);
                if (!alle && navn != egen) continue;
                if (alle && navn == egen) continue;
                if (navn.StartsWith("Vindu-") || navn.StartsWith("WebView2"))
                    try { Directory.Delete(d, true); } catch { }
            }
            // Rotmappa slettes bare ved lukking. Ved oppstart kan WebView2 holde på å lage vår egen mappe i den.
            if (!alle && Directory.GetFileSystemEntries(Rot).Length == 0) Directory.Delete(Rot);
            return !Directory.Exists(Path.Combine(Rot, egen));
        }
        catch { return false; }
    }

    // Byggeløypa (--vindutest): sidens skript kjørte, startskjermen er synlig, og et skjermbilde av vinduet
    // (vindutest.png i arbeidsmappa) lastes opp som bevis. Avslutter programmet med 0 (OK) eller 1.
    private async Task Vindutest()
    {
        try
        {
            await Task.Delay(1500);
            var js = await _web.CoreWebView2.ExecuteScriptAsync("document.documentElement.classList.contains('js') && document.documentElement.classList.contains('vist') && !!document.querySelector('.storTittel')?.offsetHeight");
            using (var fil = File.Create(Path.Combine(Environment.CurrentDirectory, "vindutest.png")))
                await _web.CoreWebView2.CapturePreviewAsync(Microsoft.Web.WebView2.Core.CoreWebView2CapturePreviewImageFormat.Png, fil);
            if (js != "true") { Console.WriteLine($"VINDUTEST FEILET: startskjermen er ikke synlig ({js})"); Environment.Exit(1); }
            // Vinduets bakgrunn (det som vises før siden er tegnet) må ha samme farge som siden, ellers blinker vinduet (sort glimt i 2.60.8)
            var bg = await _web.CoreWebView2.ExecuteScriptAsync("getComputedStyle(document.documentElement).backgroundColor");
            var vindu = $"\"rgb({BackColor.R}, {BackColor.G}, {BackColor.B})\"";
            if (bg != vindu) { Console.WriteLine($"VINDUTEST FEILET: vinduet er {vindu} før siden tegnes, siden er {bg} (glimt ved oppstart)"); Environment.Exit(1); }
            Console.WriteLine($"VINDUTEST: samme bakgrunn i vindu og side {bg}");
            // Mørk: tittellinje og vindu følger valget i siden
            await _web.CoreWebView2.ExecuteScriptAsync("document.querySelector('#tema [data-t=mork]').click()");
            await Task.Delay(500);
            bg = await _web.CoreWebView2.ExecuteScriptAsync("getComputedStyle(document.documentElement).backgroundColor");
            vindu = $"\"rgb({BackColor.R}, {BackColor.G}, {BackColor.B})\"";
            if (bg != vindu) { Console.WriteLine($"VINDUTEST FEILET: mørk side {bg}, vinduet {vindu}"); Environment.Exit(1); }
            Console.WriteLine($"VINDUTEST: mørk følger med {bg}");
            await _web.CoreWebView2.ExecuteScriptAsync("document.querySelector('#tema [data-t=lys]').click()");
            await Task.Delay(300);
            // Søkeskjermen med testdata (ingen skanning): radene skal tegnes, og et skjermbilde lagres som bevis
            await _web.CoreWebView2.ExecuteScriptAsync("vis('soker');for(const t of [1,2])setTimeout(()=>motta({type:'fremdrift',mapper:t*4000,sekunder:t,fullt:true,sted:'C:\\\\Windows\\\\System32',steg:[{navn:'Test A',s:1,n:t*900},{navn:'Test B',s:t-1,n:40}]}),t*400)");
            await Task.Delay(2000);
            js = await _web.CoreWebView2.ExecuteScriptAsync("document.querySelectorAll('#fremdrift li:not(.ut)').length > 0 && !!document.querySelector('.sokTittel')?.offsetHeight");
            using (var fil = File.Create(Path.Combine(Environment.CurrentDirectory, "vindutest-sok.png")))
                await _web.CoreWebView2.CapturePreviewAsync(Microsoft.Web.WebView2.Core.CoreWebView2CapturePreviewImageFormat.Png, fil);
            lock (Program.Faser) Console.WriteLine("VINDUTEST OPPSTART: " + string.Join(" · ", Program.Faser));
            Console.WriteLine(js == "true" ? "VINDUTEST OK" : $"VINDUTEST FEILET: søkeskjermen er ikke synlig ({js})");
            // Lukker som brukeren gjør (X), så byggeløypa også måler hvor lang tid lukkingen tar
            Environment.ExitCode = js == "true" ? 0 : 1;
            _lukket = System.Diagnostics.Stopwatch.StartNew();
            Close();
        }
        catch (Exception x) { Console.WriteLine($"VINDUTEST FEILET: {x.Message}"); Environment.Exit(1); }
    }

    private void Send(object melding)
    {
        Vaakn();
        _web.CoreWebView2?.PostWebMessageAsJson(JsonSerializer.Serialize(melding, Json));
    }

    private async Task MottaAsync(string json)
    {
        using var doc = JsonDocument.Parse(json);
        var m = doc.RootElement;
        var type = m.TryGetProperty("type", out var t) ? t.GetString() : null;
        // Siden har tegnet ferdig startskjermen (riktig språk og admin-valg): vis vinduet, så toner innholdet inn
        if (type == "klar")
        {
            // Byggeløypa: skriptene kjørte og startskjermen er tegnet, altså er vinduet ikke tomt
            Program.Fase("startskjerm tegnet");
            Vis();
            if (_args.Contains("--vindutest")) await Vindutest();
            return;
        }
        if (type == "tema")
        {
            _mork = m.TryGetProperty("mork", out var mk) && mk.ValueKind == JsonValueKind.True;
            BackColor = Bakgrunn(_mork);
            _web.DefaultBackgroundColor = BackColor;
            MorkTittel();
            return;
        }
        if (type is "sok" or "admin" && m.TryGetProperty("revisjon", out var rv)) _revisjon = rv.ValueKind == JsonValueKind.True;
        if (type is "sok" or "admin" && m.TryGetProperty("fullt", out var fu)) _fullt = fu.ValueKind == JsonValueKind.True;
        if (type == "sok" && !_soker)
        {
            // Historikk er alltid med. Bare IT kan slå den av med --uten-historikk.
            await SokAsync(!_args.Contains("--uten-historikk"));
        }
        // Mens lyttingen fullføres i bakgrunnen endres funnene: lagring og språkbytte venter til den er ferdig
        else if (type == "lagre" && _skanner?.LytterNa == true)
            MessageBox.Show(this, _engelsk ? "The scan is still listening to the network. Save when it is done." : "Søket lytter fortsatt på nettverket. Lagre når det er ferdig.", "AI-skanner", MessageBoxButtons.OK, MessageBoxIcon.Information);
        else if (type == "lagre") Lagre();
        else if (type == "logg" && _skanner != null && !_soker) SendLogg();
        else if (type == "admin" && !_soker)
        {
            // Allerede administrator: søk med en gang. Ellers starter programmet på nytt via Windows sin godkjenning (UAC).
            if (Nettverk.ErAdmin()) await SokAsync(!_args.Contains("--uten-historikk"));
            else StartSomAdmin(!_args.Contains("--uten-historikk"));
        }
        else if (type == "vis" && m.TryGetProperty("sti", out var sti)) VisIUtforsker(sti.GetString());
        else if (type == "folg" && m.TryGetProperty("id", out var fid) && fid.TryGetInt32(out var id))
        {
            if (m.TryGetProperty("pa", out var pa) && pa.ValueKind == JsonValueKind.True) StartFolg(id);
            else StoppFolg(id);
        }
        else if (type == "prosess" && m.TryGetProperty("pid", out var ppid) && ppid.TryGetInt32(out var pid)) await SendProsessAsync(pid);
        else if (type == "nettverk")
        {
            if (m.TryGetProperty("pa", out var npa) && npa.ValueKind == JsonValueKind.True) StartNettverk();
            else StoppNettverk();
        }
        else if (type == "sprak" && m.TryGetProperty("sprak", out var sp))
        {
            // Bytter språk uten nytt søk: samme funn sendes på nytt, oversatt
            _engelsk = sp.GetString() == "en";
            if (_skanner?.LytterNa == true) return;
            if (_vist && !_soker) SendResultat(behold: true);
            if (_vist && !_soker && m.TryGetProperty("logg", out var lg) && lg.ValueKind == JsonValueKind.True) SendLogg();
        }
    }

    private async Task SokAsync(bool historikk)
    {
        _soker = true;
        _lyttStopp?.Cancel();
        StoppAlleFolg();
        StoppNettverk();
        try
        {
            var klokke = System.Diagnostics.Stopwatch.StartNew();
            _skanner = new Skanner(_regler, historikk) { MedAgentlogger = !_args.Contains("--uten-agentlogger"), LytteSekunder = LytteSekunder(_args), LyttIBakgrunnen = true, Fullt = _fullt };
            _revisjonSti = null;
            // Fullt søk tar minutter: siden får vite hvor mange mapper som er gått gjennom og hvor lang tid som er brukt
            var aktiv = _skanner;
            using var fremdrift = new System.Windows.Forms.Timer { Interval = 1000 };
            // Hver sjekk med det den har lest så langt (samme tall som i Datagrunnlag), mens søket går
            fremdrift.Tick += (_, _) =>
            {
                var antall = aktiv.Logg.Antall.GroupBy(x => x.Sjekk).ToDictionary(g => g.Key, g => g.Sum(x => x.Antall));
                Send(new { type = "fremdrift", mapper = aktiv.MapperLest, sekunder = (int)klokke.Elapsed.TotalSeconds, fullt = aktiv.Fullt, sted = aktiv.Logg.Sist,
                    steg = aktiv.Steg.OrderBy(k => k.Key).Select(k => new { navn = _engelsk ? Engelsk.Til(k.Key) : k.Key, s = k.Value, n = antall.TryGetValue(k.Key, out var a) ? a : 0 }) });
            };
            fremdrift.Start();
            // Vakt: følger AI-agentene live fra første søk til vinduet lukkes (bare i minnet)
            // Startes i bakgrunnen, så søket ikke venter på den
            if (_vakt != null) aktiv.Vakt = _vakt;
            else StartVakt();
            _resultat = await Task.Run(() => _skanner.KjorAsync());
            _ = LagLogg();
            fremdrift.Stop();
            _sekunder = klokke.Elapsed.TotalSeconds;
            _vist = true;
            // Lytter vi fortsatt på nettverket, skrives revisjonsloggen når lyttingen er ferdig, med alt som ble sett
            if (_revisjon && !_skanner.LytterNa) SkrivRevisjon(null);
            SendResultat(behold: false);
        }
        catch (Exception e)
        {
            if (_revisjon && _skanner != null) SkrivRevisjon(e.Message);
            Send(new { type = "feil", tekst = (_engelsk ? "The scan stopped: " : "Søket stoppet: ") + e.Message });
            return;
        }
        finally { _soker = false; }
        var skanner = _skanner!;
        if (skanner.LytterNa) _ = LyttFerdigAsync(skanner);
        else Stille();
    }

    /// <summary>
    /// Resultatet er vist; lyttevinduet går videre. Vinduet får sekundene som er igjen, og så funnene på nytt med
    /// alt nettverket viste i hele vinduet. Et nytt søk stopper lyttingen fra forrige.
    /// </summary>
    private async Task LyttFerdigAsync(Skanner skanner)
    {
        var stopp = _lyttStopp = new CancellationTokenSource();
        try
        {
            var liste = await skanner.FullforLyttingAsync(new Progress<int>(s => { if (_skanner == skanner && !_soker) Send(new { type = "lytter", igjen = s }); }), stopp.Token);
            if (liste == null || _skanner != skanner || _soker) return;
            _resultat = liste;
            _ = LagLogg();
            if (_revisjon) SkrivRevisjon(null);
            SendResultat(behold: true);
        }
        catch (OperationCanceledException) { }
        catch (Exception e)
        {
            System.Diagnostics.Debug.WriteLine($"Lytting feilet: {e.Message}");
            if (_skanner == skanner && !_soker) { if (_revisjon) SkrivRevisjon(null); SendResultat(behold: true); }
        }
        finally { Stille(); }
    }

    /// <summary>Sender funnene til vinduet på valgt språk. Brukes etter søket og når brukeren bytter språk.</summary>
    private void SendResultat(bool behold)
    {
        string? T(string? s) => _engelsk ? Engelsk.Til(s) : s;
        var farlige = new HashSet<string>(_regler.HoyrisikoLand, StringComparer.OrdinalIgnoreCase);
        long sendt = _resultat.SelectMany(f => f.Trafikk).Sum(m => m.Ut ?? 0);
        Send(new
        {
            type = "resultat",
            behold,
            info = new
            {
                sekunder = _sekunder,
                dataMalt = _skanner!.DataMalt,
                maleSekunder = _skanner.MaleSekunder,
                sendtTekst = T(Rapport.Storrelse(sendt)),
                enhet = Enhet.Tekst(),
                sjekker = _skanner.Sjekker.Select(x => new { navn = T(x.Navn), tekst = T(x.Tekst), niva = x.Niva, linjer = x.Linjer }),
                kjort = _skanner.Startet is { } st ? st.ToString("d. MMM yyyy 'kl.' HH:mm", System.Globalization.CultureInfo.GetCultureInfo("nb-NO")) : null,
                admin = Nettverk.ErAdmin(),
                fullt = _skanner.Fullt,
                bruker = Bruker.Navn,
                kjortAv = Bruker.KjortAv,
                brukerFeil = Bruker.Feil == null ? null : T(Bruker.Feil),
                revisjon = _revisjonSti,
                revisjonFeil = _revisjon && _revisjonSti == null && !_skanner.LytterNa,
                lytter = _skanner.LytterNa,
                lytteSekunder = _skanner.LytteSekunder,
                telling = Oversikt.Telling(_resultat) is var t ? new { totalt = t.Totalt, modeller = t.Modeller, nettsteder = t.Nettsteder, utvidelser = t.Utvidelser, apper = t.Apper, innebygd = t.Innebygd, spor = t.Spor, itregler = t.ItRegler, hoy = t.Hoy, middels = t.Middels, lav = t.Lav, ukjent = t.Ukjent, modellNavn = Oversikt.ModellNavn(_resultat).Select(n => T(n)).ToList() } : null,
            },
            funn = _resultat.Select((f, id) => new
            {
                id,
                // «ukjent», «rod», «gul» eller «gronn»: samme gruppe som opptellingen øverst
                risiko = Oversikt.Risikogruppe(f),
                gruppe = f.Gruppe,
                forst = f.Forst != null && f.Sist != null && f.Forst.Value.Date != f.Sist.Value.Date ? T(Skanner.Tid(f.Forst)) : null,
                sist = f.Sist == null ? null : (DateTime.Now - f.Sist.Value).TotalMinutes < 2 ? T("nå") : T(Skanner.Tid(f.Sist)),
                naa = f.Sist != null && (DateTime.Now - f.Sist.Value).TotalMinutes < 2,
                navn = T(f.Navn),
                kortnavn = T(Oversikt.Navn(f)),
                versjon = T(f.Versjon),
                oppslag = f.Oppslag.ToList(),
                versjonKilde = T(f.VersjonKilde),
                status = T(Oversikt.Status(f)),
                tilstander = Oversikt.Tilstander(f).Select(x => T(x)).ToList(),
                bevisniva = T(Oversikt.Bevis(f)),
                bevistype = T(f.Bevistype),
                eniva = f.Eniva,
                rolle = T(f.Rolle),
                igjen = T(f.Igjen),
                drift = T(f.Drift),
                begrensning = T(f.Begrensning),
                opphavKilde = T(f.OpphavKilde),
                spor = f.Spor,
                godkjenning = T(f.Godkjenning),
                punkt = T(Oversikt.Punkt(f)),
                lokasjon = T(Oversikt.Lokasjon(f)),
                type = T(f.Type),
                grunn = T(f.RisikoGrunn),
                // Kjent risiko (OWASP, MITRE ATLAS) ut fra det funnet viser. Kodene er like på norsk og engelsk
                rammeverk = Rammeverk.For(f) is { Count: > 0 } rv ? new { kort = Rammeverk.Kort(rv), alle = rv } : null,
                kommerFra = f.OpprinnelseLand == null ? null : T(IpLand.Navn(f.OpprinnelseLand)),
                selskap = T(f.Opprinnelse),
                kommerFraFarlig = f.OpprinnelseLand != null && farlige.Contains(f.OpprinnelseLand),
                senderTil = Risikoregler.SenderTil(f).Select(k => new { land = T(IpLand.Navn(k)), kode = k, farlig = farlige.Contains(k), sett = f.Trafikk.Any(m => m.Land == k || m.EierLand == k) }),
                ingenLand = T(Risikoregler.IngenLand(f)),
                lokalt = Risikoregler.IngenLand(f).StartsWith("Ingen", StringComparison.Ordinal),
                kort = T(f.Kort),
                folgbar = _skanner.KanFolges(f),
                merk = f.Advarsler.Skip(1).Concat(f.Merknader).Select(T).ToList(),
                steder = f.Detaljer.Select(T).ToList(),
                trafikk = f.Trafikk.Select(m => new
                {
                    adresse = m.Adresse,
                    tjeneste = T(m.Tjeneste),
                    landKode = m.Land,
                    cdn = m.Cdn,
                    ip = m.Ip.Select(x => new { ip = x.Ip, kode = x.Land, cdn = x.Cdn, eier = x.Eier, land = T(x.Cdn != null ? $"skjult bak {x.Cdn}" : IpLand.Navn(x.Land)), farlig = x.Land != null && farlige.Contains(x.Land) }),
                    tilLand = m.Land == "LAN" ? null : T(IpLand.Navn(m.EierLand ?? (m.Land == "CDN" ? null : m.Land))),
                    land = T(m.Land == "CDN" ? $"Skjult bak {m.Cdn ?? "CDN"}" : IpLand.Navn(m.Land)),
                    farlig = (m.Land != null && farlige.Contains(m.Land)) || (m.EierLand != null && farlige.Contains(m.EierLand)),
                    antall = m.Antall,
                    kilde = m.KildeIp,
                    proto = m.Protokoller.Select(T),
                    prosesser = m.Prosesser.Select(x => new { pid = x.Pid, fil = x.Fil }),
                    data = m.Ut == null ? null : T($"↑ {Rapport.Storrelse(m.Ut.Value)}  ↓ {Rapport.Storrelse(m.Inn ?? 0)}"),
                }),
            }),
        });
    }

    /// <summary>Åpner Utforsker med fila eller mappa markert. Bare stier som faktisk står i et funn godtas.</summary>
    private void VisIUtforsker(string? sti)
    {
        if (string.IsNullOrWhiteSpace(sti)) return;
        // Bare lokale, hele stier: ingen nettverksstier (\\server lekker innlogging), ingen anførselstegn (ekstra argumenter til Utforsker)
        if (sti!.Length < 4 || sti.StartsWith(@"\\") || sti.IndexOf('"') >= 0 || !Path.IsPathRooted(sti) || sti[1] != ':') return;
        if (sti != _revisjonSti && !_visbare.Contains(sti!) && !_resultat.Any(f => f.Detaljer.Any(d => d.Contains(sti!)))) return;
        sti = sti!.Trim();
        if (!File.Exists(sti) && !Directory.Exists(sti)) sti = Path.GetDirectoryName(sti);
        if (sti == null || (!File.Exists(sti) && !Directory.Exists(sti))) return;
        // Full sti til Windows' egen Utforsker, så en falsk explorer.exe i programmappa eller arbeidsmappa ikke kan kjøres i stedet.
        var explorer = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "explorer.exe");
        if (!File.Exists(explorer)) return;
        System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(explorer, $"/select,\"{sti}\"") { UseShellExecute = false });
    }

    /// <summary>
    /// Datamengde kan bare måles av administrator. Starter programmet på nytt med Windows' vanlige spørsmål om tillatelse (UAC).
    /// </summary>
    private void StartSomAdmin(bool historikk)
    {
        if (Nettverk.ErAdmin() || _soker) return;
        EventWaitHandle? klar = null;
        try
        {
            // Det nye vinduet legger seg på samme plass og sier fra når det vises. Først da lukkes dette, så brukeren aldri
            // ser to vinduer eller et tomt øyeblikk.
            var klarNavn = $"AISkanner-klar-{System.Diagnostics.Process.GetCurrentProcess().Id}";
            klar = new EventWaitHandle(false, EventResetMode.ManualReset, klarNavn);
            var b = WindowState == FormWindowState.Normal ? Bounds : RestoreBounds;
            var vindu = $" --vindu {b.X},{b.Y},{b.Width},{b.Height},{(WindowState == FormWindowState.Maximized ? "max" : "normal")} --klar {klarNavn}";
            try { AllowSetForegroundWindow(-1); } catch { }
            System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(Application.ExecutablePath, "--sok" + vindu + (historikk ? "" : " --uten-historikk") + (_args.Contains("--uten-agentlogger") ? " --uten-agentlogger" : "") + (Array.IndexOf(_args, "--lytt") is var li && li >= 0 && li + 1 < _args.Length ? $" --lytt {LytteSekunder(_args)}" : "") + (_revisjon ? " --revisjon" : "") + (_fullt ? " --fullt" : "") + (_mork ? " --mork" : "") + (_engelsk ? " --en" : " --no"))
            {
                UseShellExecute = true,
                Verb = "runas",
            });
            // Venter i bakgrunnen, så vinduet ikke henger. Kommer det nye vinduet aldri (feil ved oppstart), blir dette stående.
            ThreadPool.RegisterWaitForSingleObject(klar, (_, tidenGikk) => { if (!tidenGikk) try { BeginInvoke(new Action(Avslutt)); } catch { } klar!.Dispose(); }, null, TimeSpan.FromSeconds(60), true);
        }
        catch (System.ComponentModel.Win32Exception x)
        {
            klar?.Dispose();
            // 1223: brukeren sa nei i Windows sin godkjenning. Ellers stoppet Windows selv starten, f.eks. i Store-utgaven (MSIX),
            // der Windows ikke lar programmet starte seg selv som administrator.
            Send(new { type = "feil", tekst = x.NativeErrorCode == 1223
                ? (_engelsk ? "Admin was not approved. Scan as user, or try again." : "Admin ble ikke godkjent. Søk som bruker, eller prøv igjen.")
                : ErPakke()
                    ? (_engelsk ? "Windows does not let the Microsoft Store version start as admin. Scan as user." : "Windows lar ikke Store-utgaven starte som admin. Søk som bruker.")
                    : (_engelsk ? "Windows stopped the admin start: " : "Windows stoppet admin-starten: ") + x.Message });
        }
    }

    // Kjører fra en MSIX-pakke (Microsoft Store)? 15700 = APPMODEL_ERROR_NO_PACKAGE.
    [System.Runtime.InteropServices.DllImport("kernel32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
    private static extern int GetCurrentPackageFullName(ref int lengde, StringBuilder? navn);
    private static bool ErPakke()
    {
        try { int n = 0; return GetCurrentPackageFullName(ref n, null) != 15700; } catch { return false; }
    }

    /// <summary>
    /// Skriver revisjonsloggen for søket: én ny fil med tidsstempel i Dokumenter\AI-skanner. Skriver aldri over en fil som finnes.
    /// Inneholder bare stier, navn og utfall: aldri adresser fra nettleseren, filinnhold eller verdier av nøkler.
    /// </summary>
    private void SkrivRevisjon(string? feil)
    {
        try
        {
            var mappe = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments), "AI-skanner");
            Directory.CreateDirectory(mappe);
            var navn = $"{(_engelsk ? "AI-audit" : "AI-revisjon")}_{Environment.MachineName}_{DateTime.Now:yyyy-MM-dd_HH-mm-ss}";
            var sti = Path.Combine(mappe, navn + ".txt");
            for (int n = 2; File.Exists(sti); n++) sti = Path.Combine(mappe, $"{navn} ({n}).txt");
            var tekst = Revisjon.Tekst(_resultat, _skanner!, Nettverk.ErAdmin() ? "administrator" : "bruker", _engelsk, feil);
            using var fs = new FileStream(sti, FileMode.CreateNew, FileAccess.Write);
            using var w = new StreamWriter(fs, new UTF8Encoding(false));
            w.Write(tekst);
            _revisjonSti = sti;
        }
        catch { _revisjonSti = null; }
    }

    /// <summary>Utviklermodus: alt søket prøvde å lese, hvorfor, og hvordan det gikk. Ingenting av dette lagres.</summary>
    /// <summary>--lytt N: lyttevindu i sekunder (0 til 60). Standard 20.</summary>
    internal static int LytteSekunder(string[] args)
    {
        var i = Array.IndexOf(args, "--lytt");
        return i >= 0 && i + 1 < args.Length && int.TryParse(args[i + 1], out var n) ? Math.Max(0, Math.Min(60, n)) : 20;
    }

    // ---------- Følg med: datamengde live for valgte funn, bare mens vinduet er åpent ----------

    private readonly Dictionary<int, (Folger Folger, System.Windows.Forms.Timer Klokke)> _folg = new();

    private void StartFolg(int id)
    {
        if (_skanner == null || _soker || id < 0 || id >= _resultat.Count || _folg.ContainsKey(id)) return;
        var folger = new Folger(_skanner, _resultat[id]);
        var klokke = new System.Windows.Forms.Timer { Interval = 1000 };
        bool opptatt = false;
        klokke.Tick += async (_, _) =>
        {
            if (opptatt) return;
            opptatt = true;
            try
            {
                var p = await Task.Run(folger.Les);
                if (!_folg.ContainsKey(id)) return;
                Send(new
                {
                    type = "folgdata", id, admin = folger.MalerData,
                    tid = p.Tid.ToString("HH:mm:ss"), ut = p.UtPerSek, inn = p.InnPerSek, n = p.Forbindelser, til = p.Mottakere,
                });
            }
            catch (Exception e) { System.Diagnostics.Debug.WriteLine($"Følg med: {e.Message}"); }
            finally { opptatt = false; }
        };
        _folg[id] = (folger, klokke);
        klokke.Start();
    }

    private void StoppFolg(int id)
    {
        if (!_folg.TryGetValue(id, out var x)) return;
        _folg.Remove(id);
        x.Klokke.Stop();
        x.Klokke.Dispose();
        x.Folger.Dispose();
    }

    // «Nettverk»: hvem som snakker med AI-tjenester nå, hvert sekund mens visningen er åpen. Bare i minnet.
    private (Nettverkvisning Visning, System.Windows.Forms.Timer Klokke)? _nettverk;
    private Vakt? _vakt;
    private Task<Vakt>? _vaktStart;

    private void StartNettverk()
    {
        if (_skanner == null || _soker || _nettverk != null) return;
        var visning = new Nettverkvisning(_skanner);
        var klokke = new System.Windows.Forms.Timer { Interval = 1000 };
        var farlige = new HashSet<string>(_regler.HoyrisikoLand, StringComparer.OrdinalIgnoreCase);
        bool opptatt = false;
        async void Tikk()
        {
            if (opptatt) return;
            opptatt = true;
            try
            {
                var b = await Task.Run(visning.Les);
                if (_nettverk?.Visning != visning) return;
                string? T(string? x) => _engelsk ? Engelsk.Til(x) : x;
                Send(new
                {
                    type = "nettdata", admin = visning.MalerData, tid = b.Tid.ToString("HH:mm:ss"), ut = b.UtPerSek, inn = b.InnPerSek, andre = b.AndreForbindelser, andreNettleser = b.AndreNettleser,
                    udp = b.UdpHint.Select(u => new { program = u.Program, porter = u.Porter, nettleser = u.Nettleser }),
                    etw = b.Kilder?.Any(k => k.Navn.StartsWith("UDP-trafikk") && k.Utfall == "lest") == true,
                    lyttere = (b.Lyttere ?? new()).Select(l => new { program = l.Program, pid = l.Pid, port = l.Port, udp = l.ErUdp, adresse = l.Adresse, apen = l.Apen, hva = T(l.Hva), ai = T(l.Ai) }),
                    udpTyper = (b.UdpTyper ?? new()).Select(u => new { hva = T(u.Hva), n = u.Strommer, programmer = u.Programmer, ut = u.Ut, inn = u.Inn }),
                    kryptertDns = (b.KryptertDns ?? new()).Select(T),
                    vakt = _vakt == null ? null : new
                    {
                        status = T(_vakt.Status), startet = _vakt.Startet.ToString("HH:mm:ss"), starter = Interlocked.Read(ref _vakt.Starter),
                        agenter = _vakt.Agenter().Select(a => new { pid = a.Pid, agent = a.Agent }),
                        hendelser = _vakt.Hendelser().OrderByDescending(h => h.Tid).Select(h => new { tid = h.Tid.ToString("HH:mm:ss"), regel = T(h.Regel), kilde = Rammeverk.MedOwasp(h.Regel, h.Kilde), agent = h.Agent, program = h.Program, pid = h.Pid, hva = h.Hva, rod = h.Rod, kommando = h.Kommando }),
                    },
                    kilder = (b.Kilder ?? new()).Select(k => new { navn = T(k.Navn), utfall = T(k.Utfall), lest = k.Utfall == "lest", aldri = k.Utfall.StartsWith("aldri"), n = k.Antall, detalj = T(k.Detalj), rader = k.Rader?.Select(r => new { t = T(r.Tittel), m = T(r.Meta), u = T(r.Under) }) }),
                    rader = b.Rader.Select(r => new
                    {
                        nokkel = $"{r.Pid}|{r.Tjeneste}|{r.Protokoll}", proto = T(r.Protokoll), program = r.Program, sti = r.Sti, pid = r.Pid, tjeneste = r.Tjeneste, vert = r.Vert,
                        land = T(r.Cdn != null ? $"Skjult bak {r.Cdn}" : r.Land != null ? IpLand.Navn(r.Land) : r.AlleLand.Count > 1 ? $"{r.AlleLand.Count} land" : null),
                        eier = r.EierLand == null ? null : T(IpLand.Navn(r.EierLand)),
                        ipEiere = r.IpEiere,
                        farlig = r.AlleLand.Any(farlige.Contains) || (r.EierLand != null && farlige.Contains(r.EierLand)),
                        ai = T(r.Ai), uavklart = r.Uavklart,
                        n = r.Forbindelser, ut = r.UtPerSek, inn = r.InnPerSek, kjent = r.Kjent, nettleser = r.Nettleser,
                    }),
                });
            }
            catch (Exception e) { System.Diagnostics.Debug.WriteLine($"Nettverk: {e.Message}"); }
            finally { opptatt = false; }
        }
        klokke.Tick += (_, _) => Tikk();
        _nettverk = (visning, klokke);
        klokke.Start();
        Tikk();
    }

    // Stier vist i prosessdetaljene i Nettverk; bare de kan åpnes i Utforsker derfra
    private readonly HashSet<string> _visbare = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Hva en prosess i Nettverk er og hvem som startet den. Leser aldri kommandolinjen.</summary>
    private async Task SendProsessAsync(int pid)
    {
        var info = await Task.Run(() => Prosesstre.Om(pid));
        string? T(string? x) => _engelsk ? Engelsk.Til(x) : x;
        string? Tid(DateTime? t) => t == null ? null : t.Value.Date == DateTime.Today ? t.Value.ToString("HH:mm:ss") : T(Skanner.Tid(t));
        if (info == null) { Send(new { type = "prosessinfo", pid, borte = true }); return; }
        foreach (var s in new[] { info.Sti }.Concat(info.StartetAv.Select(l => l.Sti)))
            if (s != null) { _visbare.Add(s); if (Path.GetDirectoryName(s) is { } d) _visbare.Add(d); }
        Send(new
        {
            type = "prosessinfo", pid, navn = info.Navn, sti = info.Sti, startet = Tid(info.Startet),
            produkt = info.Produkt, beskrivelse = info.Beskrivelse, selskap = info.Selskap, signert = info.Signert, egen = info.Egen, brutt = info.KjedenBrutt,
            av = info.StartetAv.Select(l => new { pid = l.Pid, navn = l.Navn, sti = l.Sti, startet = Tid(l.Startet), egen = l.Egen }),
        });
    }

    private void StoppNettverk()
    {
        if (_nettverk is not { } x) return;
        _nettverk = null;
        x.Klokke.Stop();
        x.Klokke.Dispose();
        x.Visning.Dispose();
    }

    private void StoppAlleFolg() { foreach (var id in _folg.Keys.ToList()) StoppFolg(id); }

    // Datagrunnlag lages én gang i bakgrunnen per resultat og språk (ikke på UI-tråden hver gang fanen åpnes)
    private (object? Resultat, bool Engelsk, string? Sti, Task<string> Json)? _logg;
    private Task<string> LagLogg()
    {
        var (s, e, sti, r) = (_skanner!, _engelsk, _revisjonSti, _resultat);
        if (_logg is { } l && ReferenceEquals(l.Resultat, r) && l.Engelsk == e && l.Sti == sti) return l.Json;
        var t = Task.Run(() => JsonSerializer.Serialize(new { type = "logg", d = Revisjon.Datagrunnlag(s, e, sti, r) }, Json));
        _logg = (r, e, sti, t);
        return t;
    }
    private async void SendLogg() { try { var j = await LagLogg(); _web.CoreWebView2?.PostWebMessageAsJson(j); } catch (Exception x) { System.Diagnostics.Debug.WriteLine($"Datagrunnlag: {x.Message}"); } }

    private void Lagre()
    {
        using var dlg = new SaveFileDialog
        {
            Filter = _engelsk ? "Report (*.txt)|*.txt|Data for IT (*.json)|*.json|Spreadsheet (*.csv)|*.csv" : "Rapport (*.txt)|*.txt|Data for IT (*.json)|*.json|Regneark (*.csv)|*.csv",
            // Tidsstempel med sekunder, så hver rapport får et eget navn
            FileName = $"{(_engelsk ? "AI-report" : "AI-rapport")}_{Environment.MachineName}_{DateTime.Now:yyyy-MM-dd_HH-mm-ss}",
            InitialDirectory = Environment.GetFolderPath(Environment.SpecialFolder.Desktop),
            OverwritePrompt = false,
        };
        if (dlg.ShowDialog(this) != DialogResult.OK) return;
        var innhold = dlg.FilterIndex == 3 ? Rapport.Csv(_resultat, _engelsk) : dlg.FilterIndex == 2 ? (_engelsk ? Engelsk.Json(Rapport.Json(_resultat, _skanner)) : Rapport.Json(_resultat, _skanner)) : Rapport.Tekst(_resultat, _skanner, _engelsk);
        // Skriver aldri over en rapport som finnes: legg til (2), (3) ...
        var sti = dlg.FileName;
        for (int n = 2; File.Exists(sti); n++)
            sti = Path.Combine(Path.GetDirectoryName(dlg.FileName)!, $"{Path.GetFileNameWithoutExtension(dlg.FileName)} ({n}){Path.GetExtension(dlg.FileName)}");
        using var fs = new FileStream(sti, FileMode.CreateNew, FileAccess.Write);
        using var w = new StreamWriter(fs, new UTF8Encoding(true));
        w.Write(innhold);
    }
}
