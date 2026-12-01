using System.Net;
using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace AISkanner;

/// <summary>
/// AI som kan nås utenfra uten at det synes som en åpen port: tunnelprogrammer (ngrok, cloudflared, frp) som peker på en
/// lokal AI-server, videresending av porter (netsh portproxy) og brannmurregler som slipper andre maskiner inn til et
/// AI-program. Bare lesing: prosesslista, registeret og oppsettfilene til tunnelprogrammene. Fra oppsettfilene brukes
/// bare portnummeret i linjer med lokal adresse; linjer med nøkler (authtoken, token) tolkes aldri og vises aldri.
/// Kilder: ngrok.com/docs/agent/config, developers.cloudflare.com/cloudflare-one/connections/connect-networks
/// (config.yml, ingress service), github.com/fatedier/frp (localPort), learn.microsoft.com netsh interface portproxy.
/// </summary>
public sealed partial class Skanner
{
    private sealed record Tunnelverktoy(string Navn, string[] Exe, string[] Oppsett, string[] Tjenester, bool OppsettVedExe);

    private static readonly Tunnelverktoy[] Tunnelverktoyene =
    {
        new("ngrok", new[] { "ngrok" }, new[] { @"%LOCALAPPDATA%\ngrok\ngrok.yml", @"%USERPROFILE%\.ngrok2\ngrok.yml", @"%USERPROFILE%\.config\ngrok\ngrok.yml" }, new[] { "ngrok" }, false),
        new("Cloudflare Tunnel (cloudflared)", new[] { "cloudflared" }, new[] { @"%USERPROFILE%\.cloudflared\config.yml", @"%USERPROFILE%\.cloudflared\config.yaml",
            @"%SystemRoot%\System32\config\systemprofile\.cloudflared\config.yml", @"%SystemRoot%\System32\config\systemprofile\.cloudflared\config.yaml" }, new[] { "Cloudflared" }, false),
        new("frp (frpc)", new[] { "frpc" }, new[] { "frpc.toml", "frpc.ini", "frpc.yaml", "frpc.yml" }, Array.Empty<string>(), true),
        new("zrok", new[] { "zrok" }, Array.Empty<string>(), Array.Empty<string>(), false),
        new("bore", new[] { "bore" }, Array.Empty<string>(), Array.Empty<string>(), false),
    };

    private static readonly HashSet<string> TunnelExe = new(Tunnelverktoyene.SelectMany(t => t.Exe), StringComparer.OrdinalIgnoreCase);

    internal static bool ErTunnel(string prosess) => TunnelExe.Contains(Path.GetFileNameWithoutExtension(prosess));

    // Bare disse nøklene tolkes. Alt annet i fila (også authtoken og token) hoppes over.
    private static readonly Regex Tunnelmal = new(@"^\s*-?\s*(addr|url|service|localPort|local_port)\s*[:=]\s*[""']?([^\s""'#]+)", RegexOptions.IgnoreCase | RegexOptions.Compiled);
    private static readonly Regex LokalAdresse = new(@"^(?:(?:https?|tcp|tls)://)?(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\]|::1)?:?(\d{1,5})(?:/.*)?$", RegexOptions.IgnoreCase | RegexOptions.Compiled);

    /// <summary>Lokale porter et tunneloppsett peker på. Bare portnumre kommer ut; resten av linjene kastes.</summary>
    internal static List<int> TunnelPorter(IEnumerable<string> linjer)
    {
        var porter = new List<int>();
        foreach (var linje in linjer.Take(5000))
        {
            var m = Tunnelmal.Match(linje);
            if (!m.Success) continue;
            var l = LokalAdresse.Match(m.Groups[2].Value);
            if (l.Success && int.TryParse(l.Groups[1].Value, out var p) && p is > 0 and < 65536 && !porter.Contains(p)) porter.Add(p);
        }
        return porter;
    }

    private static List<int> LesTunnelOppsett(string sti)
    {
        try
        {
            var info = new FileInfo(sti);
            if (!info.Exists) { Tilgangslogg.Logg("Fil", sti, Utfall.IkkeFunnet); return new List<int>(); }
            if (info.Length > 1024 * 1024) { Tilgangslogg.Logg("Fil", sti, Utfall.HoppetOver, "større enn 1 MB"); return new List<int>(); }
            using var fs = Admintilgang.AapneLes(sti);
            using var r = new StreamReader(fs);
            // Linje for linje uten å samle dem: nøkkellinjen (authtoken) blir aldri lagret
            IEnumerable<string> Linjer() { int n = 0; for (string? l; n++ < 5000 && (l = r.ReadLine()) != null; ) yield return l; }
            var porter = TunnelPorter(Linjer());
            Tilgangslogg.Logg("Fil", sti, Utfall.Lest, "tunneloppsett: bare portnummer i linjer med lokal adresse; nøkler tolkes og vises aldri");
            return porter;
        }
        catch (Exception e) { Tilgangslogg.Feil("Fil", sti, e); return new List<int>(); }
    }

    /// <summary>Portene der en AI-server lytter nå, med navn: kjente AI-porter og porter som eies av et AI-funn.</summary>
    private Dictionary<int, string> AiLyttere(NettBilde nb)
    {
        var ut = new Dictionary<int, string>();
        foreach (var l in nb.Lyttere ?? TcpTabell.Hent())
        {
            if (l.Pid <= 4 || Plattform.ErEgen(l.Pid) || ut.ContainsKey(l.Port)) continue;
            string navn = "", sti = "";
            if (nb.Prosesser.TryGetValue(l.Pid, out var p)) { navn = p.Navn; sti = p.Sti ?? ""; }
            else try { using var pr = System.Diagnostics.Process.GetProcessById(l.Pid); navn = pr.ProcessName; sti = ProsessSti.Hent(pr) ?? ""; } catch (Exception e) when (e is ArgumentException or InvalidOperationException or System.ComponentModel.Win32Exception) { }
            if (FunnForProsess(navn, sti) is { } f) ut[l.Port] = Oversikt.Navn(f);
            else if (NettProtokoll.AiPorter.TryGetValue(l.Port, out var ap) && ap.Spesifikk) ut[l.Port] = ap.Hva;
        }
        return ut;
    }

    private void NasUtenfra(NettBilde nb)
    {
        if (!Plattform.ErWindows && TestNett == null) return;
        var ai = AiLyttere(nb);
        var prosesser = Prosesstre.Liste();
        foreach (var t in Tunnelverktoyene)
        {
            var pider = prosesser.Where(x => t.Exe.Contains(Path.GetFileNameWithoutExtension(x.Value.Exe), StringComparer.OrdinalIgnoreCase)).Select(x => x.Key).ToList();
            bool tjeneste = Plattform.ErWindows && t.Tjenester.Any(n => { using var k = Tilgangslogg.Nokkel(Registry.LocalMachine, $@"SYSTEM\CurrentControlSet\Services\{n}"); return k != null; });
            var filer = t.OppsettVedExe
                ? pider.Select(Prosesstre.Om).Where(i => i?.Sti != null).SelectMany(i => t.Oppsett.Select(o => Path.Combine(Path.GetDirectoryName(i!.Sti!)!, o))).Distinct(StringComparer.OrdinalIgnoreCase).ToList()
                : t.Oppsett.Select(Utvid).ToList();
            var fraOppsett = filer.Select(f => (Fil: f, Porter: LesTunnelOppsett(f))).Where(x => x.Porter.Count > 0).ToList();
            var live = nb.Lokale.Where(c => pider.Contains(c.Pid)).Select(c => c.FjernPort).Distinct().ToList();
            var treff = fraOppsett.SelectMany(x => x.Porter).Where(p => AiPort(ai, p)).Concat(live).Distinct().ToList();
            if (treff.Count > 0)
            {
                string Hva(int p) => ai.TryGetValue(p, out var n) ? n : NettProtokoll.AiPorter.TryGetValue(p, out var ap) ? ap.Hva : $"port {p}";
                var f = Spor($"AI åpnet mot internett via tunnel: {t.Navn}",
                    "Et tunnelprogram gjør en lokal AI-server tilgjengelig fra internett, forbi brannmuren og uten at det synes som en åpen port. Alle som har adressen, kan bruke den.", null);
                f.Advarsel($"Åpen mot internett via tunnel ({t.Navn}): {string.Join(", ", treff.Select(p => $"port {p} ({Hva(p)})"))}.");
                foreach (var (fil, porter) in fraOppsett.Where(x => x.Porter.Any(treff.Contains)))
                {
                    var e = Endret(fil);
                    f.Detalj($"Fil: {fil} · peker på {string.Join(", ", porter.Where(treff.Contains).Select(p => $"port {p}"))}{(e != null ? " · endret " + Nar(e.Value, "endringstid på fil") : "")}");
                }
                if (live.Count > 0) f.Detalj($"Sett nå: {t.Navn} sender trafikk til AI-serveren på {string.Join(", ", live.Select(p => $"port {p}"))}");
                if (pider.Count > 0) { f.Detalj($"Kjører nå (PID {string.Join(", ", pider.Take(5))})"); f.Merk(Tilstand.KjorerNa); }
                else f.Merk(Tilstand.SattOpp);
                if (tjeneste) f.Merknad("Tunnelen er satt opp som Windows-tjeneste og kan starte av seg selv.");
                if (pider.Count == 0 && !tjeneste) f.Merknad("Oppsettet finnes, men tunnelen kjørte ikke under søket.");
                foreach (var pid in pider) _funnPid.GetOrAdd(f, _ => new HashSet<int>()).Add(pid);
            }
            else if ((pider.Count > 0 || tjeneste) && ai.Count > 0)
                lock (Blindsoner) Blindsoner.Add($"Tunnelprogrammet {t.Navn} {(pider.Count > 0 ? "kjører" : "er satt opp som tjeneste")}, og en AI-server lytter på {string.Join(", ", ai.Keys.Take(4).Select(p => $"port {p}"))}. Hva tunnelen deler mot internett kunne ikke ses (oppsettet ligger i skyen, på kommandolinjen eller i en fil søket ikke leser).");
        }
        // Tailscale Funnel: oppsettet ligger i Tailscales tilstandsfil sammen med nøklene, så det leses aldri
        if (ai.Count > 0 && prosesser.Values.Any(x => Path.GetFileNameWithoutExtension(x.Exe).Equals("tailscaled", StringComparison.OrdinalIgnoreCase)))
            lock (Blindsoner) Blindsoner.Add("Tailscale kjører. Om Tailscale Funnel deler AI-serveren mot internett kan ikke ses uten å lese Tailscales nøkkelfil, som søket aldri åpner.");
        if (Plattform.ErWindows) { Portproxy(ai); Brannmurregler(); }
    }

    // Målt AI-server på porten, eller Ollamas port 11434 (brukes ikke av annet). Andre «AI-porter» (8501, 1337, 7860 …)
    // brukes også av vanlige utviklerverktøy (Streamlit, Strapi, Consul), så et portnummer alene gjør aldri et funn rødt.
    private static bool AiPort(Dictionary<int, string> ai, int port) => ai.ContainsKey(port) || port == 11434;

    /// <summary>netsh interface portproxy: en port som tar imot fra nettverket og sender videre til en lokal AI-server.</summary>
    private void Portproxy(Dictionary<int, string> ai)
    {
        foreach (var type in new[] { "v4tov4", "v4tov6", "v6tov4", "v6tov6" })
        {
            using var k = Tilgangslogg.Nokkel(Registry.LocalMachine, $@"SYSTEM\CurrentControlSet\Services\PortProxy\{type}\tcp");
            foreach (var lytt in k?.GetValueNames() ?? Array.Empty<string>())
                if (k!.GetValue(lytt) is string mal && Videresending(lytt, mal) is { } v && AiPort(ai, v.Til))
                {
                    var hva = ai.TryGetValue(v.Til, out var n) ? n : NettProtokoll.AiPorter[v.Til].Hva;
                    var f = Spor($"AI-server videresendt mot nettverket: {hva}",
                        "Windows sender trafikk fra nettverket videre til en lokal AI-server (netsh interface portproxy). Andre maskiner kan bruke den.", null);
                    f.Advarsel($"Er åpen mot nettverket: port {v.Fra} på {v.Adresse} videresendes til {hva} på port {v.Til}.");
                    f.Detalj($@"Register: HKLM\SYSTEM\CurrentControlSet\Services\PortProxy\{type}\tcp · {lytt} → {mal}");
                    f.Merk(Tilstand.SattOpp);
                }
        }
    }

    /// <summary>Én portproxy-regel: «lytteadresse/port» → «måladresse/port». Bare når målet er PC-en selv og lyttingen ikke er det.</summary>
    internal static (string Adresse, int Fra, int Til)? Videresending(string lytt, string mal)
    {
        var a = lytt.Split('/');
        var b = mal.Split('/');
        if (a.Length != 2 || b.Length != 2 || !int.TryParse(a[1], out var fra) || !int.TryParse(b[1], out var til)) return null;
        bool lokalMal = b[0] is "localhost" or "127.0.0.1" or "::1" || (IPAddress.TryParse(b[0], out var ip) && IPAddress.IsLoopback(ip));
        bool lokalLytt = a[0] is "localhost" or "127.0.0.1" or "::1";
        return lokalMal && !lokalLytt ? (a[0] is "*" or "" ? "alle nettverkskort" : a[0], fra, til) : null;
    }

    /// <summary>Brannmurregler i Windows som slipper andre maskiner inn til et AI-program (Action=Allow, Dir=In, Active=TRUE).</summary>
    private void Brannmurregler()
    {
        using var k = Tilgangslogg.Nokkel(Registry.LocalMachine, @"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules");
        foreach (var verdi in k?.GetValueNames() ?? Array.Empty<string>())
        {
            if (k!.GetValue(verdi) is not string tekst || Brannmurregel(tekst) is not { } r) continue;
            var app = Environment.ExpandEnvironmentVariables(r.App.Trim('"'));
            Funn? f;
            try { f = FunnForProsess(Path.GetFileNameWithoutExtension(app), app); }
            catch (ArgumentException) { continue; } // tegn som ikke er lov i en sti: regelen peker ikke på et program
            if (f == null) continue;
            f.Merknad($"Brannmuren i Windows slipper andre maskiner inn til programmet{(r.Offentlig ? ", også på offentlige nett" : "")}.");
            f.Detalj($"Brannmurregel «{Kutt(r.Navn, 80)}»: tillater innkommende til {app}{(r.Port != null ? $" på port {r.Port}" : "")}");
        }
    }

    /// <summary>En regel fra registeret («v2.30|Action=Allow|Active=TRUE|Dir=In|App=…|Name=…|»). Null når den ikke slipper inn til et program.</summary>
    internal static (string App, string Navn, string? Port, bool Offentlig)? Brannmurregel(string tekst)
    {
        var felt = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var del in tekst.Split('|'))
        {
            int i = del.IndexOf('=');
            // Profile og LPort kan stå flere ganger (Profile=Private|Profile=Public): alle verdiene tas med
            if (i > 0) felt[del.Substring(0, i)] = felt.TryGetValue(del.Substring(0, i), out var forr) ? forr + "," + del.Substring(i + 1) : del.Substring(i + 1);
        }
        if (!felt.TryGetValue("Action", out var a) || !a.Equals("Allow", StringComparison.OrdinalIgnoreCase)) return null;
        if (!felt.TryGetValue("Dir", out var d) || !d.Equals("In", StringComparison.OrdinalIgnoreCase)) return null;
        if (!felt.TryGetValue("Active", out var ak) || !ak.Equals("TRUE", StringComparison.OrdinalIgnoreCase)) return null;
        if (!felt.TryGetValue("App", out var app) || app.Length == 0) return null;
        // Fjernadresse bare denne PC-en (RA4=127.0.0.1, RA6=::1): slipper ingen andre maskiner inn
        static bool BareLokal(string ra) => ra.Split(',').All(x => x.StartsWith("127.", StringComparison.Ordinal) || x == "::1");
        if (felt.TryGetValue("RA4", out var ra4) && BareLokal(ra4) && (!felt.TryGetValue("RA6", out var ra6) || BareLokal(ra6))) return null;
        bool offentlig = !felt.TryGetValue("Profile", out var pr) || pr.IndexOf("Public", StringComparison.OrdinalIgnoreCase) >= 0;
        return (app, felt.TryGetValue("Name", out var n) ? n : "uten navn", felt.TryGetValue("LPort", out var lp) ? lp : null, offentlig);
    }
}
