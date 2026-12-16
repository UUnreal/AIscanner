using System.Text.RegularExpressions;

namespace AISkanner;

/// <summary>
/// Siste steg i søket: hva slags AI hvert funn er, hvor det kommer fra, og den endelige risikoen.
///   Bevisstandarden (18.11.2026) går foran: rød krever Bekreftet eller Sannsynlig (Funn.Bevisniva) og et faresignal.
///   Funn med bare Spor-nivå (navn eller sti alene) blir aldri røde og telles ikke.
///   Ukjent AI = rød når den er bekreftet eller sannsynlig AI.
///   Opphav («Kommer fra») bare fra bevis: signatur, nedlastingsmerke eller verifisert produktregel. Ellers «Opphav ukjent».
///   Skygge-AI = aldri grønn. Skygge-AI er AI som ikke er lagt inn av Windows, en signert leverandør eller IT:
///     AI-nettsteder, nettleserutvidelser, agenter, kodeverktøy, AI-apper og modeller brukeren har lagt inn selv.
///     Gul, eller rød når søket eller regelen sier rød (f.eks. agent som kjører kommandoer, data til et høyrisikoland)
///     eller funnet har et rødt faresignal. Fargen sier hvor farlig, godkjenningen står for seg.
///   Godkjent av IT (godkjentAi i regler.json eller godkjent-ai.txt) = grønn, så lenge den ikke er ukjent eller farlig.
///     Godkjenning fjerner bare risikoen ved at AI-en ikke er godkjent. Faresignaler (åpen mot nettverket,
///     data til høyrisikoland, nedlastingsmappe, skjult kode) gjelder fortsatt: rød eller gul med grunnen.
///   Opphavsland alene gir aldri rødt (16.12.2026): «Utviklet av» er et faktum i detaljene og rapporten.
///   AI fra Windows og signerte leverandører beholder risikoen fra søket.
/// </summary>
public static class Risikoregler
{

    /// <summary>Faresignaler som gjør en godkjent AI rød: andre kan bruke den, eller data havner der de ikke bør.</summary>
    private static readonly string[] RodeSignaler =
    {
        "Er åpen mot nettverket",
        "Minst én av tjenestene hører hjemme i et land",
        "Forkledd:",
        "Gjemt i en skjult datastrøm",
        "Fila er merket som skjult",
        "Kjører under et annet navn",
        "Åpen mot nettverket",
        "Deler en offentlig lenke",
        "Agent som kjører kommandoer uten å spørre",
        "Kjører kode som følger med modellen",
        "Koden er gjemt som base64",
        "Blokkert av IT",
        "Kobler til en AI-tjeneste i",
        "Angrepsmodell:",
        "Angrepsverktøy med AI",
        "Deepfake eller stemmekloning",
        "Beholderen kan nå hele PC-en",
    };

    /// <summary>Faresignaler som gjør en godkjent AI gul: den er ikke installert slik IT har godkjent den.</summary>
    private static readonly string[] GuleSignaler =
    {
        "Kjører fra en nedlastings",
        "Kan kjøre skjult kode",
        "Ligger i en nedlastings",
        "IT har blokkert modellen",
        "Sensurfri:",
    };

    private static readonly HashSet<string> FraWindows = new(StringComparer.OrdinalIgnoreCase) { "AI-motorer i Windows' egne filer", "Windows Recall", "Microsoft Copilot" };

    public static void Bruk(IEnumerable<Funn> funn, Regelsett regler)
    {
        foreach (var f in funn)
        {
            var type = Type(f);
            bool ukjent = type.StartsWith("Ukjent", StringComparison.Ordinal);
            bool farlig = f.Navn.StartsWith("Farlig AI-modellfil", StringComparison.Ordinal)
                          || f.Advarsler.Any(a => a.StartsWith("Sender data til", StringComparison.Ordinal) || a.StartsWith(Skanner.MyeDataTekst, StringComparison.Ordinal));
            var niva = f.Bevisniva;
            OpprinnelseFraNavn(f, regler, ukjent);
            if (ukjent) OpphavBlokk(f);
            // IT sin blokkeringsliste (samme sterke identitet som godkjentlista), og AI som IT har slått av med en regel
            bool blokkert = Godkjent(f, regler.BlokkertAi);
            if (blokkert) f.Advarsel("Blokkert av IT, men finnes på PC-en.");
            f.Godkjenning = blokkert || f.Bruk?.StartsWith("Blokkert av IT", StringComparison.Ordinal) == true
                            || f.Advarsler.Concat(f.Merknader).Any(a => a.StartsWith("IT har blokkert", StringComparison.Ordinal))
                ? "Blokkert av IT" : "Ikke vurdert";

            if (!ukjent && !farlig && !blokkert && Godkjent(f, regler.GodkjentAi))
            {
                f.Type = "Godkjent av IT";
                f.Godkjenning = "Godkjent av IT";
                var rod = f.Advarsler.FirstOrDefault(a => RodeSignaler.Any(s => a.StartsWith(s, StringComparison.Ordinal)));
                var gul = f.Advarsler.FirstOrDefault(a => GuleSignaler.Any(s => a.StartsWith(s, StringComparison.Ordinal)));
                f.Risiko = rod != null ? Risiko.Rod : gul != null ? Risiko.Gul : Risiko.Gronn;
                f.RisikoGrunn = (rod ?? gul) is { } signal
                    ? $"Godkjent av IT, men: {signal}"
                    : "Står på IT sin liste over godkjent AI.";
                continue;
            }
            f.Type = type;
            if (ukjent)
            {
                f.Risiko = Risiko.Rod;
                var signal = f.Advarsler.FirstOrDefault(x => RodeSignaler.Any(r => x.StartsWith(r, StringComparison.Ordinal)));
                f.RisikoGrunn = signal != null && !f.Navn.StartsWith("Farlig", StringComparison.Ordinal) ? $"Ukjent opphav, og: {signal}"
                    : f.Navn.StartsWith("Farlig", StringComparison.Ordinal)
                    ? "Modellfilen inneholder kode som kjører når den lastes."
                    : type == "Ukjent AI-spor"
                    ? "Ukjent AI-spor: vi vet ikke hvem som satte det opp eller hva det er brukt til."
                    : "Ukjent AI: vi vet ikke hvem som har laget den eller hva den gjør.";
            }
            else if (ErSkygge(type))
            {
                // Skygge-AI er ikke godkjent, så aldri grønn. Rød bare med et faresignal eller når søket/regelen sier rød.
                var signal = f.Advarsler.FirstOrDefault(a => RodeSignaler.Any(s => a.StartsWith(s, StringComparison.Ordinal)));
                if (signal != null) f.Risiko = Risiko.Rod;
                else if (f.Risiko == Risiko.Gronn) f.Risiko = Risiko.Gul;
                f.RisikoGrunn = signal != null ? $"Ikke godkjent av IT, og: {signal}"
                    : f.Risiko == Risiko.Rod ? $"Ikke godkjent av IT. {f.Kort}".TrimEnd()
                    : "Skygge-AI: ikke lagt inn av Windows, en signert leverandør eller IT.";
            }
            else f.RisikoGrunn ??= f.Kort;
            // Data til et høyrisikoland er alltid rødt, uansett type
            if (farlig && f.Risiko != Risiko.Rod) f.Risiko = Risiko.Rod;
            if (farlig && f.Advarsler.FirstOrDefault(a => a.StartsWith("Sender data til", StringComparison.Ordinal) || a.StartsWith(Skanner.MyeDataTekst, StringComparison.Ordinal)) is { } adv) f.RisikoGrunn = adv;
            if (blokkert) { f.Risiko = Risiko.Rod; f.RisikoGrunn = "Blokkert av IT, men finnes på PC-en."; }
            else if (niva == Bevisniva.Spor)
            {
                // Fare uten bevis for AI gir ikke rødt: Mulig spor, ikke bekreftet
                if (f.Risiko == Risiko.Rod) f.Risiko = Risiko.Gul;
                f.RisikoGrunn = "Ikke bekreftet: bare navn, sti eller ett spor. Vi er ikke sikre på at dette er AI. Telles ikke.";
            }
        }
    }

    public static bool ErSkygge(string type) => type is "AI-nettsted" or "Nettleserutvidelse" or "AI-agent" or "AI i kode" or "Nettleserflagg"
        or "Skygge-AI" or "AI-app" or "Lokal modell" or "Lokal AI-app" or "AI-nøkler";

    private static string Type(Funn f)
    {
        var k = f.Kategori;
        var d = f.Detaljer;
        if (f.Navn == "AI-regler fra IT") return "IT-regel";
        if (k == Skanner.SporKategori) return "Ukjent AI-spor";
        // "Lokal AI-server (...)" er navnet på et ukjent program som svarer som en AI-tjeneste (gjenkjente servere får sitt eget navn).
        // (k == "AI-server" slo aldri til: "AI-server" settes som lokasjon, ikke kategori.)
        if (f.Navn.StartsWith("Farlig AI-modellfil") || f.Navn.StartsWith("Ukjent") || f.Navn.StartsWith("Lokal AI-server", StringComparison.Ordinal)) return "Ukjent AI";
        if (f.Navn.StartsWith("Mulig AI-nettsted", StringComparison.Ordinal)) return "Ukjent AI-nettsted";
        if (d.Any(x => x.StartsWith("Utgiver: ukjent"))) return "Ukjent AI";
        if (d.Any(x => x.StartsWith("Utgiver:") && x.Contains("ikke bekreftet"))) return "Ukjent AI";
        if (k.StartsWith("Lokal AI (modell)") && d.Any(x => x.StartsWith("Familie ukjent"))) return "Ukjent AI";
        if (k.StartsWith("Innebygd AI fra leverandør (nettleser)")) return "Innebygd i nettleser";
        if (k.StartsWith("Innebygd AI fra leverandør")) return "Fra leverandør";
        if (FraWindows.Contains(f.Navn)) return "Fra Windows";
        if (k == "Regler") return "IT-regel";
        if (k.Contains("(nettsted)")) return "AI-nettsted";
        if (k.StartsWith("Nettleser")) return "Nettleserutvidelse";
        if (k.StartsWith("Skygge-AI (agent)")) return "AI-agent";
        if (k.StartsWith("Skygge-AI (utvikling)")) return "AI i kode";
        if (k.StartsWith("Skygge-AI (nettleserflagg)")) return "Nettleserflagg";
        if (f.Navn.StartsWith("AI-nøkler")) return "AI-nøkler";
        if (k.StartsWith("Skygge-AI")) return f.Hvor.Any(h => h.Contains("kodeeditor")) ? "AI i kode" : "AI-app";
        if (k.StartsWith("Lokal AI (modell)") || k == "Disk") return "Lokal modell";
        // AI-app fra PC-produsenten eller en annen kjent leverandør, bekreftet med signatur (f.eks. Lenovo AI Now): ikke skygge-AI
        if (k.StartsWith("Lokal") && d.Any(Skanner.SignertAvKjent)) return "Fra leverandør";
        if (k.StartsWith("Lokal")) return "Lokal AI-app";
        return "Skygge-AI";
    }

    /// <summary>Står funnet på godkjentlista? Navn som i rapporten, eller et domene som funnet er knyttet til.</summary>
    public static bool Godkjent(Funn f, IReadOnlyCollection<string> liste)
    {
        if (liste.Count == 0) return false;
        // Sikkerhet: godkjenn bare på navn vi stoler på, altså navn fra regelsettet (gjenkjent produkt/utvidelse)
        // eller et gjenkjent nettsted. Et visningsnavn som kommer fra et filnavn, mappenavn eller en utvidelses
        // egen manifest.json kan en angriper styre – da kunne en ukjent utvidelse som kaller seg «<godkjent navn>»
        // blitt grønn. Slike navn godtas ikke her; de forblir røde (ukjent/skygge-AI).
        bool nettsted = f.Kategori.Contains("(nettsted)") && !f.Navn.StartsWith("Mulig AI-nettsted", StringComparison.Ordinal);
        bool trygtNavn = f.Regel != null || nettsted;
        var navn = Oversikt.Navn(f);
        foreach (var g in liste)
        {
            if (trygtNavn && (string.Equals(g, f.Navn, StringComparison.OrdinalIgnoreCase) || string.Equals(g, navn, StringComparison.OrdinalIgnoreCase))) return true;
            if (g.Contains('.') && !g.Contains(' '))
            {
                var re = new Regex(@"(?<![\w.-])(?:[\w-]+\.)*" + Regex.Escape(g) + @"(?![\w-])", RegexOptions.IgnoreCase, TimeSpan.FromSeconds(1));
                // Domene bare mot målte forbindelser (og nettstedsbevis), aldri mot filstier i Detaljer –
                // en modell i en mappe som tilfeldigvis heter et godkjent domene skal ikke bli grønn.
                if (f.Trafikk.Any(m => re.IsMatch(m.Adresse))) return true;
                if (nettsted && f.Detaljer.Any(x => re.IsMatch(x))) return true;
            }
        }
        return false;
    }

    /// <summary>
    /// Kommer fra: utgiveren fra signaturen, ellers (kjent produkt) et kjent selskap i navnet. Ukjent AI får aldri opphav
    /// fra navnet (det er en gjetning): bare signatur eller nedlastingsmerke, ellers «Opphav ukjent».
    /// </summary>
    private static void OpprinnelseFraNavn(Funn f, Regelsett regler, bool ukjent)
    {
        if (f.Opprinnelse != null) f.OpphavKilde ??= "produktregel";
        if (f.Opprinnelse == null)
        {
            var utgiver = f.Detaljer.FirstOrDefault(x => x.StartsWith("Utgiver:") && !x.StartsWith("Utgiver: ukjent"));
            if (utgiver != null)
            {
                f.Opprinnelse = utgiver.Substring(8).Split(new[] { " · " }, StringSplitOptions.None)[0].Trim();
                f.OpphavKilde = utgiver.Contains("ikke bekreftet") ? "filinfo (CompanyName, ikke signert)" : "signatur";
            }
        }
        if (ukjent && f.Opprinnelse == null)
        {
            var ned = f.Detaljer.FirstOrDefault(x => x.StartsWith("Nedlastet fra: http", StringComparison.Ordinal));
            if (ned != null && Uri.TryCreate(ned.Substring(15).Split(' ')[0], UriKind.Absolute, out var u)) { f.Opprinnelse = "Lastet ned fra " + u.Host; f.OpphavKilde = "nedlastingsmerke"; }
            else f.Opprinnelse = "Opphav ukjent";
            return;
        }
        foreach (var kilde in new[] { f.Opprinnelse, Oversikt.Navn(f) })
        {
            if (string.IsNullOrEmpty(kilde)) continue;
            // Første kjente navn i teksten vinner: "Sider: ChatGPT Sidebar" kommer fra Sider, ikke OpenAI
            var treff = regler.Selskapsland
                .Select(x => (x.Key, x.Value, M: Monstre.Hent(@"(?<![\p{L}\d])" + Regex.Escape(x.Key) + @"(?![\p{L}\d])", RegexOptions.IgnoreCase).Match(kilde!)))
                .Where(x => x.M.Success).OrderBy(x => x.M.Index).ThenByDescending(x => x.Key.Length).FirstOrDefault();
            if (treff.Key != null)
            {
                var (nokkel, verdi) = (treff.Key, treff.Value);
                {
                    // "US" eller "US:Anthropic" (produktnavn -> selskap)
                    var deler = verdi.Split(new[] { ':' }, 2);
                    f.OpprinnelseLand ??= deler[0];
                    if (f.Opprinnelse == null) f.OpphavKilde = f.Regel != null ? "produktregel" : "navn";
                    f.Opprinnelse ??= deler.Length > 1 ? deler[1] : nokkel;
                    return;
                }
            }
        }
    }

    /// <summary>
    /// Fast opphavslinje på ukjente funn: det vi vet og det vi ikke vet, fra spor skanneren allerede har (aldri gjettet).
    /// SHA-256 regnes bare av fila funnet peker på (høyst 256 MB), så IT kan slå den opp selv. Ingenting sendes ut.
    /// </summary>
    internal static void OpphavBlokk(Funn f)
    {
        if (f.Detaljer.Any(d => d.StartsWith("Opphav:", StringComparison.Ordinal))) return;
        var navn = f.Navn.StartsWith("Ukjent", StringComparison.Ordinal) || f.Navn.StartsWith("Mulig", StringComparison.Ordinal) ? "ukjent" : Oversikt.Navn(f);
        var laget = f.Opprinnelse is { } o && o != "Opphav ukjent" && !o.StartsWith("Lastet ned fra", StringComparison.Ordinal)
            ? $"{o}{(f.OpphavKilde != null ? $" ({f.OpphavKilde})" : "")}" : "ukjent";
        var ned = f.Detaljer.FirstOrDefault(d => d.StartsWith("Nedlastet fra: http", StringComparison.Ordinal)) is { } n
            && Uri.TryCreate(n.Substring(15).Split(' ')[0], UriKind.Absolute, out var u) ? u.Host : "ikke merket";
        List<string> til;
        lock (f) til = f.Trafikk.Select(m => $"{m.Tjeneste ?? m.Adresse}{((m.EierLand ?? m.Land) is { } l && l != "CDN" ? $" ({l})" : "")}").Distinct().Take(4).ToList();
        string sha = "ingen fil";
        var sti = f.Detaljer.Select(d => d.StartsWith("Program: ", StringComparison.Ordinal) ? d.Substring(9) : d.StartsWith("Fil: ", StringComparison.Ordinal) ? d.Substring(5) : null)
            .Where(x => x != null).Select(x => x!.Split(new[] { " · ", " (" }, StringSplitOptions.None)[0].Trim()).FirstOrDefault(File.Exists);
        if (sti != null)
            try
            {
                var fi = new FileInfo(sti);
                if (fi.Length > 256L << 20) sha = "ikke regnet (over 256 MB)";
                else { using var fs = fi.OpenRead(); using var h = System.Security.Cryptography.SHA256.Create(); sha = BitConverter.ToString(h.ComputeHash(fs)).Replace("-", "").ToLowerInvariant(); }
            }
            catch (Exception e) { sha = "kunne ikke leses"; Tilgangslogg.Feil("Fil", sti, e); }
        f.Detalj($"Opphav: navn {navn} · laget av {laget} · lastet ned fra {ned} · sender data til {(til.Count > 0 ? string.Join(", ", til) : "ingen forbindelse målt")} · SHA-256 {sha}");
    }

    /// <summary>Landene dataene går til (to bokstaver): målte forbindelser, tjenestens land og oppslag Windows har gjort.</summary>
    public static List<string> SenderTil(Funn f)
    {
        var ut = new List<string>();
        void Legg(string? k) { if (!string.IsNullOrEmpty(k) && k is not "LAN" and not "CDN" && !ut.Contains(k!)) ut.Add(k!); }
        foreach (var m in f.Trafikk) Legg(m.EierLand ?? m.Land);
        if (f.Type is "AI-nettsted" or "Ukjent AI-nettsted" || f.Kategori.Contains("(nettsted)")) Legg(f.Land);
        foreach (var k in f.SenderTil) Legg(k);
        return ut;
    }

    /// <summary>Når ingen land er kjent: kjører den bare lokalt, eller er den bare ikke sett sende noe under søket?</summary>
    public static string IngenLand(Funn f) =>
        f.Type is "Lokal modell" or "Lokal AI-app" or "Innebygd i nettleser" || f.Kategori.StartsWith("Lokal") ? "Ingen · lokalt" : "Ikke sett";
}
