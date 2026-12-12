using System.Text.RegularExpressions;

namespace AISkanner;

/// <summary>
/// Svake spor etter samme ukjente program (en DNS-hendelse, AI-biblioteker i Prefetch, en tilkobling, modeller i mappa)
/// blir ett «Ukjent AI»-funn. Hvert spor står fortsatt som egen linje under «Funnet her», og sammen gir de flere
/// uavhengige spor og dermed høyere treffsikkerhet. Kjente produkter (regler) slås aldri sammen her.
/// </summary>
public sealed partial class Skanner
{
    private static readonly Regex ExeSti = new(@"[A-Za-z]:\\[^·""|<>\r\n]*?\.exe\b", RegexOptions.IgnoreCase | RegexOptions.Compiled);

    internal static bool ErUkjentProgram(Funn f) =>
        f.Regel == null && (f.Ukjentspor || f.Navn.StartsWith("Program som har slått opp AI:", StringComparison.Ordinal)
                            || f.Navn.StartsWith("Ukjent program", StringComparison.Ordinal));

    private static readonly Regex Pakkemappe = new(@"[\\/]WindowsApps[\\/]([^\\/_]+)_", RegexOptions.IgnoreCase | RegexOptions.Compiled);

    /// <summary>
    /// En app med AI-motor i pakken (onnxruntime.dll o.l., alene bare Mulig spor) som også ber om Windows' egen AI (systemAIModels
    /// i AppxManifest.xml): to uavhengige spor i samme app gir Sannsynlig, så appen ikke står både som funn og som Mulig spor.
    /// </summary>
    internal void MotorOgWindowsAi()
    {
        List<Funn> alle;
        lock (_funn) alle = _funn.Values.ToList();
        var ber = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var f in alle)
            lock (f) foreach (var d in f.Detaljer)
                if (d.Contains("ber om systemAIModels") && Pakkemappe.Match(d) is { Success: true } m) ber.Add(m.Groups[1].Value);
        if (ber.Count == 0) return;
        foreach (var f in alle.Where(f => f.Bevisniva == Bevisniva.Spor))
        {
            List<string> d;
            lock (f) d = f.Detaljer.ToList();
            if (!d.Any(x => x.StartsWith("AI-motor: ", StringComparison.Ordinal) && Pakkemappe.Match(x) is { Success: true } m && ber.Contains(m.Groups[1].Value))) continue;
            f.LeggTilHvor("Windows' egen AI");
            f.Katalogtreff();
            f.Detalj("Appen ber også om Windows' egen AI (systemAIModels i AppxManifest.xml): to uavhengige spor.");
        }
    }

    internal void SlaSammenSpor()
    {
        List<Funn> kandidater;
        lock (_funn) kandidater = _funn.Values.Where(ErUkjentProgram).ToList();
        var perProgram = new Dictionary<string, List<Funn>>(StringComparer.OrdinalIgnoreCase);
        foreach (var f in kandidater)
        {
            List<string> d;
            lock (f) d = f.Detaljer.ToList();
            foreach (var sti in d.SelectMany(x => ExeSti.Matches(x).Cast<Match>().Select(m => m.Value.Trim())).Distinct(StringComparer.OrdinalIgnoreCase))
            {
                if (!perProgram.TryGetValue(sti, out var l)) perProgram[sti] = l = new();
                if (!l.Contains(f)) l.Add(f);
            }
        }
        var tatt = new HashSet<Funn>();
        foreach (var (sti, liste) in perProgram.OrderByDescending(x => x.Value.Count))
        {
            var igjen = liste.Where(f => !tatt.Contains(f)).ToList();
            if (igjen.Count < 2) continue;
            // Hovedfunnet: høyest risiko, så flest kilder
            var hoved = igjen.OrderBy(f => (int)f.Risiko).ThenByDescending(f => f.Detaljer.Count).First();
            foreach (var f in igjen.Where(f => f != hoved))
            {
                hoved.SlaInn(f);
                tatt.Add(f);
                lock (_funn) foreach (var k in _funn.Where(x => x.Value == f).Select(x => x.Key).ToList()) _funn.Remove(k);
            }
            tatt.Add(hoved);
            hoved.Detalj($"Samme program ({sti}): {igjen.Count} spor slått sammen til ett funn");
        }
    }
}
