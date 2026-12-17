using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;

namespace AISkanner;

/// <summary>
/// Flåtemodus og grunnlinje, styrt av IT, uten knapper i vinduet.
/// Flåte: «AISkanner.exe --ut &lt;mappe&gt;» søker uten vindu og skriver én JSON-fil per PC i mappa IT har valgt (for eksempel fra Intune).
/// «AISkanner.exe --sla-sammen &lt;mappe&gt;» leser JSON-filene der og skriver én samlet CSV i samme mappe.
/// Grunnlinje: ligger det en rapport som administrator eier på et fast sted, viser Teknisk visning hva som er nytt eller borte siden da.
/// Skanneren lagrer aldri noe selv: filene skrives bare når IT ber om det, og bare til stedet IT har gitt.
/// </summary>
public static class Flaate
{
    private const long MaksFil = 20L * 1024 * 1024;

    /// <summary>Fast sted for grunnlinjen. Bare en fil administrator eier, brukes.</summary>
    public static string Grunnlinjesti => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "FindHiddenAI", "grunnlinje.json");

    /// <summary>Skriver rapporten til mappa som &lt;PC&gt;-&lt;tid&gt;.json. Skrives først til en midlertidig fil, så flyttes den, så en halv fil aldri leses.</summary>
    public static string Skriv(string mappe, string json)
    {
        var navn = Trygt(Environment.MachineName) + "-" + DateTime.Now.ToString("yyyyMMdd-HHmmss-fff") + ".json";
        var mal = Path.Combine(Path.GetFullPath(mappe), navn);
        var tmp = mal + ".tmp";
        try
        {
            File.WriteAllText(tmp, json, new UTF8Encoding(false));
            if (File.Exists(mal)) File.Delete(mal);
            File.Move(tmp, mal);
        }
        finally { try { if (File.Exists(tmp)) File.Delete(tmp); } catch { } }
        return mal;
    }

    private static string Trygt(string s) => new string(s.Select(c => char.IsLetterOrDigit(c) || c is '-' or '_' ? c : '_').ToArray());

    /// <summary>Én rad per funn per PC, nyeste rapport per PC. Gir (CSV, antall PC-er).</summary>
    public static (string Csv, int Pcer) SlaSammen(string mappe)
    {
        // Bare sti og tid holdes for hver PC; fila leses på nytt når raden skrives, så minnet holder seg lite
        var nyeste = new Dictionary<string, (DateTimeOffset Tid, string Fil)>(StringComparer.OrdinalIgnoreCase);
        foreach (var fil in Directory.EnumerateFiles(mappe, "*.json", SearchOption.TopDirectoryOnly))
            using (var doc = Les(fil))
            {
                if (doc == null) continue;
                var r = doc.RootElement;
                var key = Str(r, "pc");
                if (key.Length == 0) continue;
                var tid = Tid(r) ?? DateTimeOffset.MinValue;
                if (!nyeste.TryGetValue(key, out var gml) || gml.Tid < tid) nyeste[key] = (tid, fil);
            }
        var sb = new StringBuilder("\uFEFFPC;Søkt;Risiko;AI;Type;Kjører som;Spør før den gjør noe;Sender data til;Starter selv;Forsvar\r\n");
        foreach (var (pc, (tid, fil)) in nyeste.OrderBy(x => x.Key, StringComparer.OrdinalIgnoreCase))
            using (var doc = Les(fil))
            {
                if (doc == null) continue;
                var r = doc.RootElement;
                var forsvar = r.TryGetProperty("sjekker", out var sj) && sj.ValueKind == JsonValueKind.Array
                    ? string.Join(" · ", sj.EnumerateArray().Where(x => Str(x, "navn").StartsWith("Forsvar: ", StringComparison.Ordinal) && Tall(x, "niva") >= 1)
                        .Select(x => Str(x, "navn").Substring(9) + ": " + Str(x, "tekst")))
                    : "";
                foreach (var f in r.GetProperty("funn").EnumerateArray())
                {
                    string Ledd(string n) => f.TryGetProperty("kan", out var k) && k.ValueKind == JsonValueKind.Array
                        ? k.EnumerateArray().Where(x => Str(x, "ledd") == n).Select(x => Str(x, "tekst")).FirstOrDefault() ?? "" : "";
                    var land = f.TryGetProperty("senderTil", out var s) && s.ValueKind == JsonValueKind.Array ? string.Join(", ", s.EnumerateArray().Where(x => x.ValueKind == JsonValueKind.String).Select(x => IpLand.Navn(x.GetString()))) : "";
                    sb.Append(string.Join(";", new[] { pc, tid == DateTimeOffset.MinValue ? "" : tid.ToString("yyyy-MM-dd HH:mm"), Str(f, "risiko"), Str(f, "navn"), Str(f, "type"),
                        Ledd("Kjører som"), Ledd("Spør før den gjør noe"), land, Ledd("Starter selv"), forsvar }.Select(Celle))).Append("\r\n");
                }
            }
        return (sb.ToString(), nyeste.Count);
    }

    /// <summary>En rapport: et JSON-objekt med «pc» og «funn» (liste), høyst MaksFil stor. Null for alt annet.</summary>
    private static JsonDocument? Les(string fil)
    {
        try
        {
            if (new FileInfo(fil).Length > MaksFil) return null;
            var doc = JsonDocument.Parse(File.ReadAllText(fil), new JsonDocumentOptions { MaxDepth = 32 });
            var r = doc.RootElement;
            if (r.ValueKind == JsonValueKind.Object && r.TryGetProperty("funn", out var f) && f.ValueKind == JsonValueKind.Array) return doc;
            doc.Dispose();
        }
        catch (Exception e) when (e is JsonException or IOException or UnauthorizedAccessException or ArgumentException) { }
        return null;
    }

    private static DateTimeOffset? Tid(JsonElement r) => r.TryGetProperty("tid", out var t) && t.ValueKind == JsonValueKind.String
        && DateTimeOffset.TryParse(t.GetString(), System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.None, out var d) ? d : null;

    private static string Str(JsonElement e, string n) => e.ValueKind == JsonValueKind.Object && e.TryGetProperty(n, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() ?? "" : "";
    private static int Tall(JsonElement e, string n) => e.ValueKind == JsonValueKind.Object && e.TryGetProperty(n, out var v) && v.ValueKind == JsonValueKind.Number && v.TryGetInt32(out var i) ? i : -1;

    /// <summary>Samme vern som CSV-rapporten: ingen formler i Excel, semikolon og anførselstegn i hermetegn.</summary>
    internal static string Celle(string? v)
    {
        v = (v ?? "").Replace("\r", " ").Replace("\n", " ");
        if (v.Length > 0 && "=+-@\t".IndexOf(v[0]) >= 0) v = "'" + v;
        return v.IndexOfAny(new[] { ';', '"' }) >= 0 ? "\"" + v.Replace("\"", "\"\"") + "\"" : v;
    }

    /// <summary>Navn + type på funnene i en grunnlinje, og når den ble laget. Null når fila ikke finnes, ikke er gyldig eller ikke eies av administrator.</summary>
    public static (HashSet<string> Nokler, DateTimeOffset? Tid)? LesGrunnlinje(string sti, Func<string, bool>? eiesAvAdmin = null)
    {
        try
        {
            if (!File.Exists(sti)) return null;
            if (!(eiesAvAdmin ?? KunAdminKanEndre)(sti)) { Tilgangslogg.Logg("Fil", sti, Utfall.Nektet, "grunnlinjen kan endres av andre enn administrator; ikke brukt"); return null; }
            using var doc = Les(sti);
            if (doc == null) return null;
            var r = doc.RootElement;
            Tilgangslogg.Logg("Fil", sti, Utfall.Lest, "grunnlinje fra IT");
            return (new HashSet<string>(r.GetProperty("funn").EnumerateArray().Select(x => Nokkel(Str(x, "navn"), Str(x, "type"))), StringComparer.OrdinalIgnoreCase), Tid(r));
        }
        catch (Exception e) { Tilgangslogg.Logg("Fil", sti, Utfall.Feil, e.GetType().Name); return null; }
    }

    public static string Nokkel(string navn, string type) => navn + "\u001f" + type;

    /// <summary>
    /// Sann når eieren er Administratorer eller SYSTEM, fila ikke er en lenke, og verken Brukere, Godkjente brukere eller Alle
    /// kan skrive, slette eller endre tilgangen. Vanlige brukere kan lage mapper i ProgramData, så eieren alene holder ikke.
    /// </summary>
    private static bool KunAdminKanEndre(string sti)
    {
        if (!Plattform.ErWindows) return false;
        var info = new FileInfo(sti);
        if (info.Attributes.HasFlag(FileAttributes.ReparsePoint)) return false;
#if NETFRAMEWORK
        var acl = info.GetAccessControl();
#else
        var acl = info.GetAccessControl();
#endif
        if (acl.GetOwner(typeof(SecurityIdentifier)) is not SecurityIdentifier eier
            || !(eier.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid) || eier.IsWellKnown(WellKnownSidType.LocalSystemSid))) return false;
        const FileSystemRights skriv = FileSystemRights.WriteData | FileSystemRights.AppendData | FileSystemRights.Delete
            | FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership | FileSystemRights.WriteAttributes | FileSystemRights.WriteExtendedAttributes;
        foreach (FileSystemAccessRule regel in acl.GetAccessRules(true, true, typeof(SecurityIdentifier)))
            if (regel.AccessControlType == AccessControlType.Allow && (regel.FileSystemRights & skriv) != 0 && regel.IdentityReference is SecurityIdentifier sid
                && (sid.IsWellKnown(WellKnownSidType.BuiltinUsersSid) || sid.IsWellKnown(WellKnownSidType.AuthenticatedUserSid) || sid.IsWellKnown(WellKnownSidType.WorldSid)))
                return false;
        return true;
    }
}
