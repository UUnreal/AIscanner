using Microsoft.Win32;

namespace AISkanner;

/// <summary>
/// Forsvarssjekk: er forsvaret på der AI-en sitter? Bare lesing av Windows' egne innstillinger: Defender (WMI), ASR-regler,
/// unntak, PowerShell-logging, kommandolinje i hendelse 4688, Sysmon, brannmur, Smart App Control og LSA-beskyttelse.
/// Ingenting endres og ingenting utløses. Det som krever administrator, står som «krever administrator», aldri som av.
/// Målt i testlaben 2026-12-17: alt her kan leses som vanlig bruker, unntatt Defender-unntakene.
/// </summary>
public sealed partial class Skanner
{
    /// <summary>Én forsvarsinnstilling. Niva som Sjekkstatus: -1 ikke lest, 0 på/ok, 1 bør sjekkes, 2 svekker forsvaret.</summary>
    public sealed record Forsvarspunkt(string Navn, string Tekst, int Niva, IReadOnlyList<string> Linjer);

    public List<Forsvarspunkt> Forsvarsoppsett { get; private set; } = new();
    private List<string>? _defenderUnntak;
    private string? _unntakGrunn;

    internal void Forsvaret()
    {
        var l = new List<Forsvarspunkt>();
        _defenderUnntak = null; _unntakGrunn = null;
        if (!Plattform.ErWindows) { Forsvarsoppsett = l; return; }
        Defender(l);
        l.Add(Regel("PowerShell-logging", @"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging", "EnableScriptBlockLogging",
            "på: skript som AI-agenter kjører, logges (hendelse 4104)", "av: skript som AI-agenter kjører i PowerShell, logges ikke", 1));
        l.Add(Regel("Kommandolinje i 4688", @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit", "ProcessCreationIncludeCmdLine_Enabled",
            "på: kommandolinjen kommer med når et program starter", "av: hendelse 4688 viser ikke hva en agent startet med", 1));
        l.Add(Sysmon());
        l.Add(Brannmur());
        l.Add(SmartAppControl());
        // Uten verdien kan Windows 11 ha slått den på selv (nye installasjoner fra 22H2). Da vises «ikke satt», aldri «av».
        l.Add(LesHklm(@"SYSTEM\CurrentControlSet\Control\Lsa", "RunAsPPL") == null
            ? new("LSA-beskyttelse", "ikke satt i registeret (Windows 11 kan ha den på som standard)", -1, new[] { @"HKLM\SYSTEM\CurrentControlSet\Control\Lsa · RunAsPPL = ikke satt" })
            : Regel("LSA-beskyttelse", @"SYSTEM\CurrentControlSet\Control\Lsa", "RunAsPPL",
                "på: passordprosessen er beskyttet mot andre programmer", "av: et program med administrator kan lese påloggingsdata fra minnet", 1, v => v is 1 or 2));
        Forsvarsoppsett = l;
    }

    private static object? LesHklm(string nokkel, string verdi)
    {
        try
        {
            using var k = Registry.LocalMachine.OpenSubKey(nokkel);
            Tilgangslogg.Logg("Register", @"HKLM\" + nokkel, k != null ? Utfall.Lest : Utfall.IkkeFunnet, "forsvar: bare " + verdi);
            return k?.GetValue(verdi);
        }
        catch (Exception e) { Tilgangslogg.Feil("Register", @"HKLM\" + nokkel, e); return null; }
    }

    private static Forsvarspunkt Regel(string navn, string nokkel, string verdi, string pa, string av, int nivaAv, Func<int, bool>? erPa = null)
    {
        var v = LesHklm(nokkel, verdi);
        var linje = $@"HKLM\{nokkel} · {verdi} = {(v == null ? "ikke satt" : v.ToString())}";
        var on = v is int i && (erPa?.Invoke(i) ?? i == 1);
        return new(navn, on ? pa : av, on ? 0 : nivaAv, new[] { linje });
    }

    private void Defender(List<Forsvarspunkt> l)
    {
#if NETFRAMEWORK
        const string ns = @"root\Microsoft\Windows\Defender";
        System.Management.ManagementBaseObject? Hent(string klasse, string felt)
        {
            try
            {
                using var sok = new System.Management.ManagementObjectSearcher(new System.Management.ManagementScope(ns),
                    new System.Management.ObjectQuery($"SELECT {felt} FROM {klasse}"),
                    new System.Management.EnumerationOptions { Timeout = TimeSpan.FromSeconds(10), ReturnImmediately = true, Rewindable = false });
                foreach (System.Management.ManagementBaseObject o in sok.Get()) { Tilgangslogg.Tell("WMI", Utfall.Lest, sted: ns, detalj: klasse); return o; }
                Tilgangslogg.Logg("WMI", ns + ":" + klasse, Utfall.IkkeFunnet);
            }
            catch (Exception e) { Tilgangslogg.Feil("WMI", ns + ":" + klasse, e); }
            return null;
        }
        using var s = Hent("MSFT_MpComputerStatus", "AntivirusEnabled, RealTimeProtectionEnabled, IsTamperProtected, AMRunningMode");
        if (s == null)
            l.Add(new("Defender", "kunne ikke leses (annet antivirus, eller Defender er fjernet)", -1, new[] { @"WMI root\Microsoft\Windows\Defender: MSFT_MpComputerStatus ga ikke svar" }));
        else
        {
            bool B(string f) => s[f] is bool b && b;
            var modus = s["AMRunningMode"] as string ?? "";
            var linjer = new[] { $"AntivirusEnabled = {B("AntivirusEnabled")}", $"RealTimeProtectionEnabled = {B("RealTimeProtectionEnabled")}", $"IsTamperProtected = {B("IsTamperProtected")}", $"AMRunningMode = {modus}" };
            l.Add(!B("AntivirusEnabled") || modus.IndexOf("Passive", StringComparison.OrdinalIgnoreCase) >= 0
                    ? new("Defender", "ikke hovedantivirus på denne PC-en (passiv eller av)", 1, linjer)
                : !B("RealTimeProtectionEnabled") ? new("Defender", "sanntidsbeskyttelse er av: nye filer fra AI-agenter sjekkes ikke", 2, linjer)
                : !B("IsTamperProtected") ? new("Defender", "på, men uten manipuleringsbeskyttelse: et program med administrator kan slå den av", 1, linjer)
                : new("Defender", "på, med sanntids- og manipuleringsbeskyttelse", 0, linjer));
        }
        using var p = Hent("MSFT_MpPreference", "ExclusionPath, ExclusionProcess, AttackSurfaceReductionRules_Ids, AttackSurfaceReductionRules_Actions");
        if (p == null) { l.Add(new("Defender-unntak", "ikke lest", -1, Array.Empty<string>())); l.Add(new("ASR-regler", "ikke lest", -1, Array.Empty<string>())); return; }
        static string[] Tekster(object? o) => (o as string[]) ?? Array.Empty<string>();
        var unntak = Tekster(p["ExclusionPath"]).Concat(Tekster(p["ExclusionProcess"])).Where(x => !string.IsNullOrWhiteSpace(x)).ToList();
        // Uten administrator svarer Defender med én tekst i stedet for lista (målt: «N/A: Must be an administrator to view exclusions»)
        if (unntak.Any(x => x.StartsWith("N/A", StringComparison.OrdinalIgnoreCase)))
        {
            _unntakGrunn = "krever administrator";
            l.Add(new("Defender-unntak", "krever administrator: Windows viser ikke unntakene til vanlige brukere", -1, new[] { unntak[0] }));
        }
        else _defenderUnntak = unntak;
        var ids = Tekster(p["AttackSurfaceReductionRules_Ids"]);
        var handling = p["AttackSurfaceReductionRules_Actions"] as byte[] ?? Array.Empty<byte>();
        int Ant(int a) => handling.Count(x => x == a);
        var asr = ids.Select((id, i) => $"{id} = {(i < handling.Length ? handling[i] switch { 0 => "av", 1 => "blokker", 2 => "revisjon", 6 => "advar", _ => handling[i].ToString() } : "?")}").ToList();
        l.Add(ids.Length == 0 ? new("ASR-regler", "ingen regler satt: Defender stopper ikke typiske angrepsmønstre fra skript og Office", 1, new[] { "AttackSurfaceReductionRules_Ids er tom" })
            : Ant(1) + Ant(6) == 0 ? new("ASR-regler", $"{ids.Length} satt, ingen blokkerer (bare revisjon eller av)", 1, asr)
            : new("ASR-regler", $"{Ant(1) + Ant(6)} av {ids.Length} blokkerer eller advarer", 0, asr));
#else
        l.Add(new("Defender", "bare Windows", -1, Array.Empty<string>()));
#endif
    }

    private static Forsvarspunkt Sysmon()
    {
        // Registeret, ikke tjenestestyringen: vanlige brukere får ikke åpne den (målt), men kan lese tjenestenøklene
        try
        {
            using var t = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services");
            var navn = t?.GetSubKeyNames().Where(n => n.StartsWith("Sysmon", StringComparison.OrdinalIgnoreCase)).ToList() ?? new();
            Tilgangslogg.Logg("Register", @"HKLM\SYSTEM\CurrentControlSet\Services", t != null ? Utfall.Lest : Utfall.IkkeFunnet, "forsvar: bare navn som starter med Sysmon");
            return navn.Count > 0 ? new("Sysmon", "installert: prosesser, nettverk og filer logges i detalj", 0, navn)
                : new("Sysmon", "ikke installert (vanlig hjemme; anbefalt på jobb-PC)", 1, new[] { "ingen tjeneste Sysmon*" });
        }
        catch (Exception e) { Tilgangslogg.Feil("Register", "Sysmon", e); return new("Sysmon", "ikke lest", -1, Array.Empty<string>()); }
    }

    private static Forsvarspunkt Brannmur()
    {
        var linjer = new List<string>(); var av = new List<string>();
        foreach (var (navn, profil) in new[] { ("Domene", "DomainProfile"), ("Privat", "StandardProfile"), ("Offentlig", "PublicProfile") })
        {
            // IT-regel (Policies) går foran lokal innstilling
            var v = LesHklm(@"SOFTWARE\Policies\Microsoft\WindowsFirewall\" + profil, "EnableFirewall")
                ?? LesHklm(@"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\" + profil, "EnableFirewall");
            linjer.Add($"{navn}: EnableFirewall = {(v == null ? "ikke satt" : v.ToString())}");
            if (v is int i && i == 0) av.Add(navn);
        }
        return av.Count == 0 ? new("Brannmur", "på i alle profiler", 0, linjer)
            : new("Brannmur", $"av for {string.Join(", ", av)}: lokale AI-servere kan nås fra nettverket", 2, linjer);
    }

    private static Forsvarspunkt SmartAppControl()
    {
        var v = LesHklm(@"SYSTEM\CurrentControlSet\Control\CI\Policy", "VerifiedAndReputablePolicyState");
        var linje = new[] { $@"HKLM\SYSTEM\CurrentControlSet\Control\CI\Policy · VerifiedAndReputablePolicyState = {(v == null ? "ikke satt" : v.ToString())}" };
        return v switch
        {
            1 => new("Smart App Control", "på: ukjente programmer stoppes før de starter", 0, linje),
            2 => new("Smart App Control", "i prøvemodus: lærer, stopper ikke ennå", 1, linje),
            null => new("Smart App Control", "finnes ikke på denne Windows-versjonen", -1, linje),
            _ => new("Smart App Control", "av (normalt på jobb-PC med egne regler fra IT)", 1, linje),
        };
    }

    /// <summary>Defender-unntak som dekker stedet der en AI ligger. Kjøres når alle funn er klare.</summary>
    internal void UnntakMotFunn(List<Forsvarspunkt> l, IEnumerable<Funn> funn)
    {
        if (_defenderUnntak == null) return;
        var treff = new List<string>();
        foreach (var f in funn.Where(f => f.Bevisniva != Bevisniva.Spor))
            foreach (var u in _defenderUnntak)
            {
                var sti = f.Hvor.FirstOrDefault(h => Dekker(u, h));
                if (sti == null) continue;
                treff.Add($"{f.Navn}: {sti} · unntak {u}");
                f.Detalj($"Forsvar: Defender ser bort fra dette stedet (unntak {u})");
                break;
            }
        var linjer = _defenderUnntak.Select(u => "Unntak: " + u).Concat(treff).ToList();
        l.Add(treff.Count > 0 ? new("Defender-unntak", $"Defender ser bort fra stedet der {treff.Count} AI ligger", 2, linjer)
            : _defenderUnntak.Count == 0 ? new("Defender-unntak", "ingen unntak", 0, linjer)
            : new("Defender-unntak", $"{_defenderUnntak.Count} unntak, ingen dekker AI som ble funnet", 0, linjer));
    }

    /// <summary>Dekker unntaket stien? Mappe-unntak dekker alt under; prosess-unntak gjelder filnavnet. Bare sammenligning av tekst.</summary>
    internal static bool Dekker(string unntak, string sti)
    {
        if (string.IsNullOrWhiteSpace(sti) || sti.IndexOf('\\') < 0) return false;
        var u = Environment.ExpandEnvironmentVariables(unntak).TrimEnd('*').TrimEnd('\\');
        if (u.Length == 2 && u[1] == ':') return sti.StartsWith(u + "\\", StringComparison.OrdinalIgnoreCase);
        // Uten \ er det et prosess-unntak: gjelder filnavnet (delt på \ også når kontrollen kjører på Linux)
        if (u.IndexOf('\\') < 0) return string.Equals(sti.Substring(sti.LastIndexOf('\\') + 1), u, StringComparison.OrdinalIgnoreCase);
        return sti.StartsWith(u + "\\", StringComparison.OrdinalIgnoreCase) || string.Equals(sti, u, StringComparison.OrdinalIgnoreCase);
    }
}
