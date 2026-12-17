using System.Collections.Concurrent;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;

namespace AISkanner;

/// <summary>
/// Hvem som kjører et AI-program, og hvordan: konto, om det kjører som administrator, hvem som startet det, og SHA-256
/// av programfila. Leser bare prosessens tilgangsbillett (konto og nivå) og programfila, aldri prosessminnet.
/// </summary>
public sealed partial class Skanner
{
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint tilgang, bool arv, int pid);

    [DllImport("kernel32.dll")]
    private static extern bool CloseHandle(IntPtr h);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool OpenProcessToken(IntPtr prosess, uint tilgang, out IntPtr token);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool GetTokenInformation(IntPtr token, int klasse, IntPtr info, int lengde, out int svar);

    private const int TokenUser = 1, TokenElevation = 20;

    private readonly ConcurrentDictionary<string, string?> _sha = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Kontoen prosessen kjører som, og om den kjører som administrator. Null når Windows nekter.</summary>
    internal static (string? Konto, bool? Admin) Konto(int pid)
    {
        if (!Plattform.ErWindows) return (null, null);
        var h = OpenProcess(0x1000, false, pid);
        if (h == IntPtr.Zero) return (null, null);
        try
        {
            if (!OpenProcessToken(h, 0x8, out var token)) return (null, null);
            try
            {
                string? konto = null;
                bool? admin = null;
                var buf = Marshal.AllocHGlobal(256);
                try
                {
                    if (GetTokenInformation(token, TokenUser, buf, 256, out _))
                    {
                        var sid = new SecurityIdentifier(Marshal.ReadIntPtr(buf));
                        try { konto = sid.Translate(typeof(NTAccount)).Value; } catch { konto = sid.Value; }
                    }
                    if (GetTokenInformation(token, TokenElevation, buf, 4, out _)) admin = Marshal.ReadInt32(buf) != 0;
                }
                finally { Marshal.FreeHGlobal(buf); }
                return (konto, admin);
            }
            finally { CloseHandle(token); }
        }
        catch { return (null, null); }
        finally { CloseHandle(h); }
    }

    /// <summary>
    /// Navnet på kontoen en tjeneste eller planlagt oppgave kjører som (ObjectName eller UserId), uten oppslag på nettet:
    /// kjente systemkontoer har faste SID-er, brukerkontoer slås opp i ProfileList. <c>UtenProfil</c>: en brukerkonto
    /// (SID S-1-5-21 eller S-1-12-1) som ikke har noen profil på PC-en. Kilde: learn.microsoft.com well-known SIDs.
    /// </summary>
    internal static (string Navn, bool System, bool UtenProfil) KontoFor(string id, Func<string, string?>? profil = null)
    {
        var s = id.Trim();
        if (s.Equals("S-1-5-18", StringComparison.OrdinalIgnoreCase) || s.Equals("LocalSystem", StringComparison.OrdinalIgnoreCase)
            || s.Equals("SYSTEM", StringComparison.OrdinalIgnoreCase) || s.Equals(@"NT AUTHORITY\SYSTEM", StringComparison.OrdinalIgnoreCase))
            return ("Windows' systemkonto (LocalSystem)", true, false);
        if (s.Equals("S-1-5-19", StringComparison.OrdinalIgnoreCase)) return (@"NT AUTHORITY\LocalService", false, false);
        if (s.Equals("S-1-5-20", StringComparison.OrdinalIgnoreCase)) return (@"NT AUTHORITY\NetworkService", false, false);
        if (!s.StartsWith("S-1-5-21-", StringComparison.OrdinalIgnoreCase) && !s.StartsWith("S-1-12-1-", StringComparison.OrdinalIgnoreCase)) return (s, false, false);
        var mappe = (profil ?? Profilmappe)(s);
        return mappe != null ? ($"{Kommandolinje.Filnavn(mappe.TrimEnd('\\'))} ({s})", false, false) : (s, false, true);
    }

    private static string? Profilmappe(string sid)
    {
        if (!Plattform.ErWindows) return null;
        using var p = Tilgangslogg.Nokkel(Microsoft.Win32.Registry.LocalMachine, $@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\{sid}");
        return p?.GetValue("ProfileImagePath") as string;
    }

    /// <summary>Sann når en full sti til et program er oppgitt, men fila ikke finnes: programmet er fjernet, oppstarten står igjen.</summary>
    internal static bool ProgramBorte(string? sti)
    {
        if (string.IsNullOrWhiteSpace(sti) || !Path.IsPathRooted(sti)) return false;
        // Bare lokale disker: en nettverkssti (også //vert/del eller /\vert) ville fått Windows til å koble til en annen maskin
        try { sti = Path.GetFullPath(sti!); if (sti.StartsWith(@"\\", StringComparison.Ordinal) || new DriveInfo(Path.GetPathRoot(sti)).DriveType != DriveType.Fixed) return false; }
        catch (Exception e) when (e is ArgumentException or NotSupportedException or IOException or System.Security.SecurityException) { return false; }
        // Bare «finnes ikke» teller. Nektet tilgang (annen brukers mappe) betyr ikke at programmet er borte.
        try { File.GetAttributes(sti); return false; }
        catch (Exception e) when (e is FileNotFoundException or DirectoryNotFoundException) { return Directory.Exists(Path.GetPathRoot(sti)); }
        catch (Exception e) when (e is ArgumentException or NotSupportedException or IOException or UnauthorizedAccessException) { return false; }
    }

    /// <summary>Merknader om konto og eierløs oppstart for en tjeneste, oppgave eller Run-oppføring som er et AI-funn.</summary>
    private static void KontoOgEier(Funn f, string? konto, bool hoyeste, string? program, string hva)
    {
        if (konto is { Length: > 0 })
        {
            var (navn, system, utenProfil) = KontoFor(konto);
            f.Detalj($"{hva} kjører som {navn}{(hoyeste ? " med høyeste rettigheter" : "")}");
            lock (f) { f.Konto ??= navn; if (system) f.SomAdmin = true; }
            if (system) f.Merknad($"{hva} kjører som Windows' systemkonto, med full tilgang til hele PC-en.");
            else if (hoyeste) f.Merknad($"{hva} ber om høyeste rettigheter kontoen har (administrator hvis kontoen er det).");
            if (utenProfil) f.Merknad($"Mulig eierløs: {hva.ToLowerInvariant()} kjører som en konto uten brukerprofil på PC-en ({navn}). Kan være en slettet konto.");
        }
        if (ProgramBorte(program)) f.Merknad($"Mulig eierløs: programfila finnes ikke lenger ({program}), men {hva.ToLowerInvariant()} står igjen.");
    }

    /// <summary>SHA-256 av programfila, en gang per sti. Filer over 512 MB hashes ikke.</summary>
    internal string? Sha256(string? sti)
    {
        // Nettverksstier hashes aldri: å lese dem ville koblet til en annen maskin
        if (string.IsNullOrEmpty(sti) || sti!.Replace('/', '\\').StartsWith(@"\\", StringComparison.Ordinal)) return null;
        return _sha.GetOrAdd(sti!, s =>
        {
            try
            {
                var fi = new FileInfo(s);
                if (!fi.Exists || fi.Length > 512L * 1024 * 1024) return null;
                using var fs = Admintilgang.AapneLes(s, 1 << 16, FileOptions.SequentialScan);
                using var sha = SHA256.Create();
                return BitConverter.ToString(sha.ComputeHash(fs)).Replace("-", "");
            }
            catch { return null; }
        });
    }

    /// <summary>Konto, nivå, forelder og SHA-256 for en prosess som er et AI-funn.</summary>
    private void HvemOgHvordan(Funn f, int pid, string? sti, Dictionary<int, (int Forelder, string Exe)> tre)
    {
        var (konto, admin) = Konto(pid);
        string? forelder = null;
        if (tre.TryGetValue(pid, out var meg) && meg.Forelder > 4 && tre.TryGetValue(meg.Forelder, out var far))
        {
            // Er PID-en brukt på nytt av en prosess som startet etter barnet, er den ekte forelderen borte
            var (barn, mor) = (Prosesstre.Startet(pid), Prosesstre.Startet(meg.Forelder));
            if (barn == null || mor == null || mor <= barn) forelder = Path.GetFileName(far.Exe);
        }
        var sha = Sha256(sti);
        var deler = new List<string>();
        if (konto != null) deler.Add($"kjører som {konto}{(admin == true ? " (som administrator)" : "")}");
        if (forelder != null) deler.Add($"startet av {forelder}");
        if (sha != null) deler.Add($"SHA-256 {sha}");
        if (deler.Count > 0) f.Detalj($"PID {pid}: {string.Join(" · ", deler)}");
        if (admin == true) f.Merknad("Kjører som administrator.");
        if (konto != null) lock (f) { f.Konto = konto; f.SomAdmin = admin == true || f.SomAdmin == true; }
    }

    /// <summary>
    /// AI-agenter som kjører kommandoer nå: prosesser (skall, tolkere, verktøy) som en AI-agent har startet, i hele kjeden.
    /// Bare programnavnet vises, aldri kommandoen.
    /// </summary>
    private void AgentBarn(Dictionary<int, (int Forelder, string Exe)> tre)
    {
        var agenter = _aiPid.Where(x => x.Value.Funn.Kategori.IndexOf("agent", StringComparison.OrdinalIgnoreCase) >= 0
                                        || x.Value.Funn.Kategori.StartsWith("Skygge-AI (utvikling)", StringComparison.Ordinal)).ToDictionary(x => x.Key, x => x.Value);
        if (agenter.Count == 0) return;
        var egne = Prosesstre.Egne(tre);
        foreach (var (pid, (_, exe)) in tre)
        {
            if (agenter.ContainsKey(pid) || egne.Contains(pid)) continue;
            var sett = new HashSet<int> { pid };
            var barnStart = Prosesstre.Startet(pid);
            for (int p = tre[pid].Forelder, ledd = 0; p > 4 && ledd < 8 && sett.Add(p) && tre.TryGetValue(p, out var x); p = x.Forelder, ledd++)
            {
                var start = Prosesstre.Startet(p);
                if (start != null && barnStart != null && start > barnStart) break;
                if (agenter.TryGetValue(p, out var agent))
                {
                    // Agentens egne hjelpeprosesser (samme program) er ikke kommandoer
                    if (string.Equals(Path.GetFileName(exe), Path.GetFileName(agent.Sti ?? agent.Navn + ".exe"), StringComparison.OrdinalIgnoreCase)) break;
                    agent.Funn.Detalj($"Kjører nå, startet av {agent.Navn} (PID {p}): {Path.GetFileName(exe)} (PID {pid}){(ledd > 0 ? $", {ledd + 1} ledd ned" : "")}");
                    agent.Funn.Merk(Tilstand.KjorerNa);
                    agent.Funn.Sterkt();
                    break;
                }
                barnStart = start;
            }
        }
    }
}
