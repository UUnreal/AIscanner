using System.Collections.Concurrent;
using System.Text.RegularExpressions;

namespace AISkanner;

/// <summary>
/// Ferdig tolkede søkemønstre. .NET husker bare de 15 siste mønstrene fra Regex.IsMatch/Match(tekst, mønster), og
/// regelsjekken alene bruker over 200: da ble hvert mønster tolket på nytt for hver tekst, i alle sjekkene samtidig.
/// Samme mønster og samme valg gir samme svar; bare tolkingen gjøres én gang. Bare i minnet, aldri lagret.
/// </summary>
internal static class Monstre
{
    private static readonly ConcurrentDictionary<(string, RegexOptions), Regex> Ferdige = new();

    /// <summary>De faste mønstrene i koden (rundt 100) får plass i .NETs egen buffer.</summary>
    public static void StorBuffer() { if (Regex.CacheSize < 256) Regex.CacheSize = 256; }

    public static Regex Hent(string monster, RegexOptions valg = RegexOptions.None) =>
        Ferdige.GetOrAdd((monster, valg), k => new Regex(k.Item1, k.Item2));
}
