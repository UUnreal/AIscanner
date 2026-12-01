using System.Diagnostics;
using System.Runtime.InteropServices;

// P/Invoke til Windows-biblioteker søker bare i System32, aldri i mappa programmet ligger i (DLL-kapring)
[assembly: DefaultDllImportSearchPaths(DllImportSearchPath.System32)]

namespace AISkanner;

/// <summary>
/// Små hjelpere som gjør at samme kode kjører på .NET Framework 4.8 (innebygd i Windows, gir en liten exe)
/// og på .NET 8 (brukes bare til testing på Linux).
/// </summary>
internal static class Plattform
{
    public static readonly bool ErWindows = Environment.OSVersion.Platform == PlatformID.Win32NT;
    public static readonly int EgenPid = Process.GetCurrentProcess().Id;

    /// <summary>
    /// Regelfil ved siden av programmet (regler.json, godkjent-ai.txt, blokkert-ai.txt, ai-modeller.yar), eller null.
    /// Brukes bare når programmet ligger utenfor brukerens egen profil, for eksempel i Programfiler eller en mappe IT styrer.
    /// I Nedlastinger, på skrivebordet eller i OneDrive kunne en nettside eller et program lagt en falsk regelfil ved
    /// siden av og fått AI til å se godkjent ut, eller slått av alarmene. Da brukes de innebygde reglene.
    /// </summary>
    public static string? Sidefil(string navn)
    {
        var mappe = Path.GetFullPath(AppContext.BaseDirectory);
        var profil = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        // Som administrator: ingen regelfil fra noen brukers profil (C:\Users\…), der en vanlig bruker kan legge den
        if (profil.Length > 0 && Nettverk.ErAdmin() && Path.GetDirectoryName(Path.GetFullPath(profil).TrimEnd('\\', '/')) is { } brukere) profil = brukere;
        if (profil.Length > 0 && (mappe.TrimEnd('\\', '/') + Path.DirectorySeparatorChar).StartsWith(Path.GetFullPath(profil).TrimEnd('\\', '/') + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase)) return null;
        return Path.Combine(mappe, navn);
    }

    private static HashSet<int> _egne = new() { EgenPid };
    private static DateTime _egneLest = DateTime.MinValue;

    /// <summary>
    /// AI-skanneren selv eller noe den har startet (WebView2-delen av vinduet). Listen leses på nytt høyst hvert 5. sekund.
    /// </summary>
    public static bool ErEgen(int pid)
    {
        if (pid == EgenPid) return true;
        if (!ErWindows) return false;
        if (DateTime.UtcNow - _egneLest > TimeSpan.FromSeconds(5))
        {
            _egneLest = DateTime.UtcNow;
            try { _egne = Prosesstre.Egne(); } catch { }
        }
        return _egne.Contains(pid);
    }

    public static bool Inneholder(this string s, string verdi) => s.IndexOf(verdi, StringComparison.OrdinalIgnoreCase) >= 0;

    public static void LesAlt(this Stream s, byte[] buf)
    {
        int lest = 0;
        while (lest < buf.Length)
        {
            int n = s.Read(buf, lest, buf.Length - lest);
            if (n <= 0) throw new EndOfStreamException();
            lest += n;
        }
    }

    /// <summary>
    /// Alle filer under en mappe, uten å følge snarveier/koblinger og uten å stoppe på mapper vi ikke får lese.
    /// Hver mappe listes én gang (filer og undermapper i samme liste). Før ble den listet to ganger (GetFiles + GetDirectories);
    /// målt på Windows (270 884 filer i Program Files, .NET Framework 4.8): 4,1 s før, 2,2 s nå, samme filer.
    /// </summary>
    public static IEnumerable<FileInfo> Filer(string mappe, string monster = "*", int maksDybde = int.MaxValue)
    {
        var passer = Monster(monster);
        var ko = new Stack<(DirectoryInfo Mappe, int Dybde)>();
        try { ko.Push((new DirectoryInfo(mappe), 0)); } catch { yield break; }
        var filer = new List<FileInfo>();
        var under = new List<DirectoryInfo>();
        while (ko.Count > 0)
        {
            var (d, dybde) = ko.Pop();
            filer.Clear(); under.Clear();
            try
            {
                foreach (var e in d.EnumerateFileSystemInfos())
                {
                    if ((e.Attributes & FileAttributes.ReparsePoint) != 0) continue;   // koblinger følges aldri
                    if (e is DirectoryInfo u) { if (dybde < maksDybde) under.Add(u); }
                    else if (e is FileInfo f && passer(f.Name)) filer.Add(f);
                }
            }
            catch { }   // mappa kan ikke leses (helt eller delvis): det som ble lest, brukes
            foreach (var f in filer) yield return f;
            foreach (var u in under) ko.Push((u, dybde + 1));
        }
    }

    /// <summary>
    /// Samme treff som Windows' søkemønster i GetFiles: * og ?, uten forskjell på store og små bokstaver.
    /// Som i .NET Framework treffer en endelse på nøyaktig tre tegn også lengre endelser («*.htm» treffer .html).
    /// </summary>
    internal static Func<string, bool> Monster(string monster)
    {
        if (monster is "*" or "*.*") return _ => true;
        if (monster.StartsWith("*.") && monster.IndexOfAny(new[] { '*', '?' }, 2) < 0 && monster.IndexOf('.', 2) < 0)
        {
            var endelse = monster.Substring(1);
            return endelse.Length == 4
                ? n => Path.GetExtension(n).StartsWith(endelse, StringComparison.OrdinalIgnoreCase)
                : n => Path.GetExtension(n).Equals(endelse, StringComparison.OrdinalIgnoreCase);
        }
        var rx = new System.Text.RegularExpressions.Regex("^" + System.Text.RegularExpressions.Regex.Escape(monster).Replace(@"\*", ".*").Replace(@"\?", ".") + "$",
            System.Text.RegularExpressions.RegexOptions.IgnoreCase | System.Text.RegularExpressions.RegexOptions.CultureInvariant);
        return n => rx.IsMatch(n);
    }

#if NETFRAMEWORK
    public static void Deconstruct<TK, TV>(this KeyValuePair<TK, TV> kv, out TK nokkel, out TV verdi)
    {
        nokkel = kv.Key;
        verdi = kv.Value;
    }
#endif
}

