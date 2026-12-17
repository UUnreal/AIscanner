namespace AISkanner;

/// <summary>Ett ledd i «Hva den kan gjøre». Niva: -1 ikke målt, 0 ok, 1 se på, 2 fare.</summary>
public sealed record Ledd(string Navn, string Tekst, int Niva, string? Kilde);

/// <summary>
/// «Hva den kan gjøre» per AI-agent og AI-server: hvem den kjører som, om den spør, verktøy, hva den kan nå, hvor den sender
/// og om den starter selv. Bygges bare av det søket allerede har målt. Det som ikke er målt, står som «ikke målt».
/// </summary>
public sealed partial class Skanner
{
    private static readonly string[] OppstartSteder = { "Starter med Windows", "Planlagt oppgave", "Windows-tjeneste" };

    internal static void LagKjeder(IReadOnlyList<Funn> alle)
    {
        foreach (var f in alle)
        {
            var agent = f.Kategori.Contains("agent");
            if (!agent && f.Type != "Lokal AI-server" && f.Konto == null) { f.Kan = new(); continue; }
            f.Kan = Kjede(f, agent, alle);
        }
    }

    internal static List<Ledd> Kjede(Funn f, bool agent, IReadOnlyList<Funn> alle)
    {
        bool Hører(string prefiks, Funn r) => r.Navn.StartsWith(prefiks, StringComparison.Ordinal)
            && r.Navn.Substring(prefiks.Length) is var p && p.Length > 2
            // Samme navn, eller funnet heter programnavnet pluss mer («Codex CLI» og «Codex»). Aldri omvendt: «Claude» skal ikke arve «Claude Code».
            && (f.Navn.Equals(p, StringComparison.OrdinalIgnoreCase) || f.Navn.StartsWith(p + " ", StringComparison.OrdinalIgnoreCase));
        var l = new List<Ledd>();
        string? konto; bool? admin; List<string> adv, hvor;
        lock (f) { konto = f.Konto; admin = f.SomAdmin; adv = f.Advarsler.ToList(); hvor = f.Hvor.ToList(); }

        l.Add(konto == null ? new("Kjører som", "ikke målt", -1, "kontoen kan bare leses mens den kjører")
            : new("Kjører som", admin == true ? $"{konto}, som administrator" : $"{konto}, vanlig bruker", admin == true ? 2 : 0, "prosessens tilgangsbillett"));

        if (agent)
        {
            var godkjenn = alle.Where(r => Hører("Godkjenn alt: ", r)).SelectMany(r => { lock (r) return r.Advarsler.ToList(); });
            var uten = adv.Concat(godkjenn).FirstOrDefault(a => a.Contains("uten å spørre"));
            l.Add(uten != null ? new("Spør før den gjør noe", "nei", 2, uten.TrimEnd('.'))
                : new("Spør før den gjør noe", "ikke sett «godkjenn alt»", 0, "oppsett og kommandolinje sjekket"));
            var verktoy = alle.Where(r => Hører("MCP-servere: ", r)).SelectMany(r => { lock (r) return r.Verktoy.ToList(); }).Distinct().ToList();
            l.Add(verktoy.Count == 0 ? new("Verktøy", "ingen MCP-servere funnet", 0, "agentens oppsett sjekket")
                : new("Verktøy", $"{verktoy.Count} MCP-server{(verktoy.Count == 1 ? "" : "e")}: {string.Join(", ", verktoy.Take(4))}{(verktoy.Count > 4 ? " …" : "")}", 1, "agentens MCP-oppsett"));
        }

        l.Add(konto == null ? new("Kan nå", "ikke målt", -1, "følger av kontoen")
            : admin == true ? new("Kan nå", "hele PC-en", 2, "følger av administrator")
            : new("Kan nå", $"det {konto.Split('\\').Last()} kan åpne", 1, "følger av kontoen"));

        var land = Risikoregler.SenderTil(f).Select(IpLand.Navn).ToList();
        var apen = adv.FirstOrDefault(a => a.StartsWith("Åpen mot nettverket", StringComparison.Ordinal));
        List<Mal> trafikk; lock (f) trafikk = f.Trafikk.ToList();
        l.Add(apen != null ? new("Sender til", "åpen mot nettverket", 2, apen.TrimEnd('.'))
            : trafikk.Count > 0 ? new("Sender til", $"{string.Join(", ", land)}{(trafikk.FirstOrDefault()?.Adresse is { } a ? " · " + a : "")}", 1, "målt under søket")
            : land.Count > 0 ? new("Sender til", string.Join(", ", land), 1, "tjenestens land, ikke sett sende under søket")
            : Risikoregler.IngenLand(f).StartsWith("Ingen", StringComparison.Ordinal) ? new("Sender til", "lokalt", 0, "ingen trafikk målt under søket")
            : new("Sender til", "ikke sett", -1, "ingen trafikk målt under søket"));

        var start = OppstartSteder.Where(hvor.Contains).ToList();
        l.Add(start.Count > 0 ? new("Starter selv", "ja", 1, string.Join(" · ", start))
            : new("Starter selv", "nei", 0, "oppstart, oppgaver og tjenester sjekket"));
        return l;
    }

    /// <summary>Hva som er nytt og borte siden grunnlinjen IT har lagt på PC-en. Null når det ikke finnes noen grunnlinje.</summary>
    internal static Sjekkstatus? Grunnlinje(List<Funn> funn, string? sti = null, Func<string, bool>? eier = null)
    {
        if (Flaate.LesGrunnlinje(sti ?? Flaate.Grunnlinjesti, eier) is not { } gl) return null;
        var dato = gl.Tid is { } t ? t.ToString("d. MMM yyyy", System.Globalization.CultureInfo.GetCultureInfo("nb-NO")) : "ukjent dato";
        var na = new HashSet<string>(funn.Select(f => Flaate.Nokkel(f.Navn, f.Type)), StringComparer.OrdinalIgnoreCase);
        var nye = funn.Where(f => !gl.Nokler.Contains(Flaate.Nokkel(f.Navn, f.Type))).ToList();
        foreach (var f in nye) f.Merknad($"Ny siden grunnlinjen fra IT ({dato}).");
        var borte = gl.Nokler.Where(k => !na.Contains(k)).Select(k => k.Split('\u001f')[0]).ToList();
        var linjer = nye.Select(f => "Ny: " + f.Navn).Concat(borte.Select(b => "Borte: " + b)).ToList();
        return new Sjekkstatus("Grunnlinje", $"{nye.Count} nye og {borte.Count} borte siden {dato}", nye.Count > 0 ? 1 : 0, linjer);
    }
}
