using System.Text;
using System.Text.Json;

namespace AISkanner;

public static class Rapport
{
    public const string Begrensning =
        "Skanneren finner kjente spor. Forbindelser vises bare mens programmene er åpne, og et tomt resultat betyr ikke at PC-en er fri for AI.";

    /// <summary>
    /// Rapport som ren tekst, for Notisblokk. Alle AI-funn med risiko og hvor de ble funnet.
    /// Nettleserfunn viser bare nettleser, profil og nettstedsnavn, aldri hele adresser.
    /// </summary>
    public static string Tekst(IReadOnlyList<Funn> liste, Skanner? skanner = null, bool engelsk = false)
    {
        var sb = new StringBuilder();
        void L(string s = "") => sb.Append(engelsk ? Engelsk.Til(s) : s).Append("\r\n");
        // Linjer som allerede er på riktig språk (tabellen og navn), skal ikke gjennom oversettelsen
        void Ra(string s) => sb.Append(s).Append("\r\n");
        string T(string s) => engelsk ? Engelsk.Til(s)! : s;
        string strek = new('-', 60);
        L("AI-SKANNER RAPPORT");
        // Versjonen står alltid, så en rapport fra en eldre versjon kan kjennes igjen
        Ra($"{(engelsk ? "Version" : "Versjon")}: AI-skanner {typeof(Rapport).Assembly.GetName().Version?.ToString(3)}");
        Ra($"PC: {Environment.MachineName}   {(engelsk ? "User" : "Bruker")}: {Bruker.Navn}");
        if (Bruker.KjortAv != null) L($"Kjørt av: {Bruker.KjortAv} (søket gjelder brukeren som er logget inn)");
        if (Bruker.Feil != null) L(Bruker.Feil);
        L($"Søket kjørt: {(skanner?.Startet ?? DateTime.Now):dd.MM.yyyy HH:mm:ss}   Rapport laget: {DateTime.Now:dd.MM.yyyy HH:mm:ss}");
        if (Enhet.Tekst() is { } enhet) Ra($"{(engelsk ? "This PC" : "Denne PC-en")}: {enhet}");
        L($"Søkt som: {(Nettverk.ErAdmin() ? "administrator (mer data)" : "bruker (mindre data, uten datamengde og programmer som kjører som administrator)")}");
        var tell = Oversikt.Telling(liste);
        L($"Funnet: {Oversikt.TellingTekst(liste)}");
        L($"Funn i lista: {liste.Count}   (🔴 høy risiko: {tell.Hoy}, 🟡 middels: {tell.Middels}, 🟢 lav: {tell.Lav}, 🔴 ukjent: {tell.Ukjent})");
        if (skanner != null)
            L(skanner.DataMalt ? $"Datamengde: målt av Windows i {skanner.MaleSekunder:0} sekunder under søket. Minst {Skanner.MyeDataUt / 1048576} MB ut fra én AI gir høy risiko."
                               : $"Datamengde: ikke målt (krever at programmet kjøres som administrator). Regelen «minst {Skanner.MyeDataUt / 1048576} MB ut gir høy risiko» kunne derfor ikke sjekkes.");
        if (skanner != null && skanner.Tider.TryGetValue("Totalt", out var totalt))
        {
            List<KeyValuePair<string, TimeSpan>> tider;
            lock (skanner.Tider) tider = skanner.Tider.Where(t => t.Key != "Totalt").OrderByDescending(t => t.Value).ToList();
            // Deler av en sjekk heter «Del: navn» (Windows-historikk: Prefetch, Nettleserutvidelser: koden …)
            bool Del(string k) => k.Contains(": ");
            var treg = tider.Where(t => !Del(t.Key)).Take(3).Select(t => $"{t.Key} {t.Value.TotalSeconds:0.0} s");
            L($"Søketid: {totalt.TotalSeconds:0.0} sekunder (tregest: {string.Join(", ", treg)}).");
            // Tid per sjekk (sjekkene går samtidig, så summen er større enn søketiden), og Windows-historikken delt opp
            L($"Tid per sjekk: {string.Join(" · ", tider.Where(t => !Del(t.Key)).Select(t => $"{t.Key} {t.Value.TotalMilliseconds:0} ms"))}.");
            foreach (var g in tider.Where(t => Del(t.Key)).GroupBy(t => t.Key.Substring(0, t.Key.IndexOf(": ", StringComparison.Ordinal))))
                L($"{g.Key} delt opp: {string.Join(" · ", g.Select(t => $"{t.Key.Substring(g.Key.Length + 2)} {t.Value.TotalMilliseconds:0} ms"))}.");
        }
        if (skanner != null)
            L($"YARA-regler for AI-modeller: {skanner.Yara.Regler.Count} regler ({(skanner.Yara.Kilde == "innebygd" ? "innebygde" : skanner.Yara.Kilde)}).");
        if (skanner != null)
            foreach (var k in Revisjon.Kilder(skanner).Where(k => k.Navn is not ("Program" or "Kjerne")))
                L($"Regelfil: {k.Navn} · {k.Hvor}{(k.Sha256 != null ? " · SHA-256 " + k.Sha256 : "")}{(k.Navn == "regler.json" ? $" · regelversjon {skanner.Regelsett.Versjon}" : "")}");
        if (skanner != null)
            L(skanner.AiRegler.Count == 0 ? "AI-regler fra IT: ingen funnet." : "AI-regler fra IT: " + string.Join("; ", skanner.AiRegler) + ".");
        if (skanner != null) L(Revisjon.Kortversjon(skanner));
        if (skanner != null)
        {
            L(Kategoristatus.Regelalder(skanner.Regelsett.Versjon, DateTime.Now));
            L("Dekning per kategori (A–T):");
            foreach (var k in Kategoristatus.Regn(skanner.Logg.Antall, skanner.Sjekker, Plattform.ErWindows))
                L($"  {k.Bokstav} {k.Navn}: {k.Kode}{(k.Begrensning != null ? " · " + k.Begrensning : "")}");
        }
        if (skanner != null && skanner.Sjekker.Count > 0) L("Sjekket: " + string.Join(" · ", skanner.Sjekker.Select(x => $"{x.Navn}: {x.Tekst}")) + ".");
        int spor = liste.Count(f => f.Gruppe == "spor");
        L(spor > 0 ? $"Ikke bekreftet (vi er ikke sikre på at dette er AI, telles ikke): {spor}." : "Ikke bekreftet: ingen.");
        if (skanner != null) L(skanner.LyttetSekunder > 0
            ? $"Nettverk: lyttet i {skanner.LyttetSekunder:0} sekunder (TCP-tabellen hvert 250. ms). " + (skanner.UdpLest ? "UDP (QUIC/HTTP/3, WebRTC, DNS) lest fra Windows' nettverkshendelser: adresse, port og mengde, aldri innhold." : "UDP og QUIC (HTTP/3): bare lokale porter, adresse krever administrator.")
            : "Nettverk: ett øyeblikksbilde av TCP-tabellen. UDP og QUIC (HTTP/3) vises ikke.");
        L($"IP-eiere (ASN): {IpEier.Kilde}. Slått opp i programmet, ingen IP sendes ut. Eier er registrerte data (OSINT), ikke målt; alt annet om tilkoblinger er målt under søket.");
        if (skanner != null) lock (skanner.Fastvarelinjer) foreach (var b in skanner.Fastvarelinjer) L(b);
        if (skanner?.SrumStatus != null) L(skanner.SrumStatus + ".");
        if (skanner != null) foreach (var b in skanner.Blindsoner) L($"Blindsone: {b}");
        L(Revisjon.IngenAi);
        L(new string('=', 60));
        // Oversikten: én linje per AI, samme som på skjermen. Detaljene følger under.
        if (liste.Count > 0)
        {
            L();
            L("OVERSIKT");
            Ra(engelsk ? $"{"Risk",-12}{"AI model",-38}{"Location",-26}Key point" : $"{"Risiko",-12}{"AI-modell",-38}{"Lokasjon",-26}Viktigst");
            L(new string('-', 99));
            foreach (var f in Funn.Ordnet(liste))
                Ra($"{T(Merke(f)),-12}{Klipp(T(Oversikt.Navn(f)), 36),-38}{Klipp(T(Oversikt.Lokasjon(f)), 24),-26}{T(Oversikt.Punkt(f))}");
        }
        foreach (var (gruppe, tittel) in Grupper)
        {
            var del = Funn.Ordnet(liste.Where(f => f.Gruppe == gruppe));
            L();
            L($"{tittel.ToUpperInvariant()} ({del.Count})");
            L(new string('=', 60));
            if (del.Count == 0) L(gruppe == "spor" ? "Fant ingen spor." : "Ingen funn.");
        foreach (var f in del)
        {
            L();
            L($"[{Merke(f)}] {f.Navn}");
            L($"  {f.Kort}");
            if (f.Versjon != null) L($"  Versjon: {f.Versjon} · lest fra {f.VersjonKilde}");
            if (f.Rolle != null) L($"  Hva det er: {f.Rolle}");
            L($"  Status: {string.Join(", ", Oversikt.Tilstander(f))} · bevis {Oversikt.Bevis(f).ToLowerInvariant()}{(f.Eniva != null ? ", " + f.Eniva : "")} ({f.Bevistype.ToLowerInvariant()}) · kjører {f.Drift}{(f.OpphavKilde != null ? $" · opphav fra {f.OpphavKilde}" : "")} · {f.Godkjenning.ToLowerInvariant()}");
            if (f.Begrensning != null) L($"  Begrensning: {f.Begrensning}");
            if (f.Igjen != null) L($"  Igjen: {f.Igjen}");
            if (f.Sist != null)
                L(f.Forst != null && f.Forst.Value.Date != f.Sist.Value.Date ? $"  Tid: først {Skanner.Tid(f.Forst)}, sist {Skanner.Tid(f.Sist)}" : $"  Tid: {Skanner.Tid(f.Sist)}");
            foreach (var a in f.Advarsler.Skip(1)) L($"  Advarsel: {a}");
            if (Rammeverk.For(f) is { Count: > 0 } rv) L($"  Kjent risiko: {string.Join(" · ", rv)}");
            // Hvert land med grunnlaget: sett i en forbindelse under søket, eller bare landet til leverandøren
            foreach (var k in Risikoregler.SenderTil(f))
                L(f.Trafikk.Any(m => m.Land == k || m.EierLand == k)
                    ? $"  Land: {IpLand.Navn(k)} · sett i forbindelse under søket (se under)"
                    : $"  Land: {IpLand.Navn(k)} · land fra leverandør, ingen tilkobling sett under søket");
            if (f.Trafikk.Count > 0)
            {
                L("  Sender til nå:");
                foreach (var m in f.Trafikk) L($"    - {MalTekst(m)}");
            }
            if (f.Trafikk.Count == 0 && f.Oppslag.Count > 0) L($"  Adresse i DNS-bufferen (ikke sett under søket): {string.Join("; ", f.Oppslag)}");
            if (f.Detaljer.Count > 0)
            {
                L("  Funnet her:");
                foreach (var d in f.Detaljer) L($"    - {d}");
            }
            foreach (var m in f.Merknader) L($"  Merk: {m}");
            L(strek);
        }
        }
        L();
        foreach (var linje in IkkeBevis) L(linje);
        L();
        L(Begrensning);
        L("Land for IP-adresser: IP to Country Lite fra DB-IP.com (CC BY 4.0). For store skytjenester viser landet hvor serveren står.");
        return sb.ToString();
    }

    /// <summary>Hva ett øyeblikksbilde ikke kan bevise, og hvor man må lete videre. Samme tekst i hver rapport.</summary>
    public static readonly string[] IkkeBevis =
    {
        "HVA SKANNEREN IKKE KAN BEVISE",
        "Bevisskala: E0 = Ikke bekreftet. E1 = AI er funnet på PC-en (Bekreftet eller Sannsynlig). E2 = kjører nå, og trafikk til AI ble målt under søket.",
        "E3 (en agent handlet selv i flere steg) og E4 (handlingen er knyttet til en konto, ressurs eller følge) krever hendelser over tid. Skanneren tar ett øyeblikksbilde, sammenligner ikke med tidligere søk og leser aldri prompts, så den viser aldri E3 eller E4.",
        "Et funn er ikke en agent: en modell, en motor, en MCP-server eller trafikk til AI viser ikke at en agent har handlet.",
        "Stoppet er ikke borte: tokens, OAuth-samtykker, tjenestekontoer og arbeidere i skyen kan starte en agent igjen. Skanneren leser aldri tokens og ser ikke skyen.",
        "Let videre her: hendelser over tid for prosesser, filer og nettverk i Microsoft Defender for Endpoint, og innlogginger, OAuth-samtykker og tjenestekontoer i Microsoft Entra-loggene eller Microsoft Sentinel.",
    };

    public static readonly (string Id, string Tittel)[] Grupper =
    {
        ("lokal", "Lokal AI (kjører på PC-en)"), ("nettleser", "AI i nettleseren"), ("skjult", "Skjult på PC-en (apper, agenter og bakgrunnsprogrammer)"),
        ("spor", "Ikke bekreftet (bare navn, sti eller ett spor: vi er ikke sikre på at dette er AI, telles ikke)"),
    };

    private static string Klipp(string s, int maks) => s.Length <= maks ? s : s.Substring(0, maks - 1) + "…";

    internal static string Merke(Risiko r) => r switch { Risiko.Rod => "🔴 HØY", Risiko.Gul => "🟡 MIDDELS", _ => "🟢 LAV" };
    /// <summary>Som på skjermen: ukjent AI står som UKJENT (alltid rød), resten etter risiko.</summary>
    internal static string Merke(Funn f) => f.Gruppe == "spor" ? "⚪ IKKE BEKREFTET" : Oversikt.Risikogruppe(f) == "ukjent" ? "🔴 UKJENT" : Merke(f.Risiko);

    public static string MalTekst(Mal m)
    {
        var deler = new List<string> { m.Adresse };
        if (m.Tjeneste != null && !m.Adresse.Contains(m.Tjeneste)) deler.Add(m.Tjeneste);
        deler.Add(m.Land == "LAN" ? "lokalt nett" : m.Land == "CDN" ? $"tjenesten skjuler IP-en (bak {m.Cdn ?? "CDN"})" : $"server i {IpLand.Navn(m.Land)}");
        if (m.EierLand != null && m.EierLand != m.Land) deler.Add($"selskap i {IpLand.Navn(m.EierLand)}");
        deler.Add(m.Antall == 1 ? "1 forbindelse" : $"{m.Antall} forbindelser");
        if (m.Protokoller.Count > 0) deler.Add(string.Join(", ", m.Protokoller));
        if (m.Ut != null) deler.Add($"sendt {Storrelse(m.Ut.Value)}, mottatt {Storrelse(m.Inn ?? 0)}");
        if (m.Ip.Count > 0) deler.Add($"IP {string.Join(", ", m.Ip.Select(x => x.Eier != null ? $"{x.Ip} (eier {x.Eier}, OSINT)" : x.Ip))}");
        if (m.KildeIp.Count > 0) deler.Add($"fra {string.Join(", ", m.KildeIp)}");
        if (m.Prosesser.Count > 0) deler.Add($"program {string.Join(", ", m.Prosesser.Select(p => $"{p.Fil} (PID {p.Pid})"))}");
        return string.Join(" · ", deler);
    }

    public static string Storrelse(long b)
    {
        var nb = new System.Globalization.CultureInfo("nb-NO");
        if (b < 1024) return $"{b} B";
        if (b < 1024 * 1024) return (b / 1024.0).ToString("0", nb) + " kB";
        if (b < 1024L * 1024 * 1024) return (b / 1048576.0).ToString(b < 10 * 1048576 ? "0.0" : "0", nb) + " MB";
        return (b / 1073741824.0).ToString("0.0", nb) + " GB";
    }

    public static string Json(IReadOnlyList<Funn> liste, Skanner? skanner = null) => JsonSerializer.Serialize(new
    {
        pc = Environment.MachineName,
        aiRegler = skanner?.AiRegler ?? new List<string>(),
        tid = DateTimeOffset.Now,
        telling = Oversikt.Telling(liste),
        // Sjekkene (også Forsvar) følger med, så en samlet flåterapport viser forsvaret på hver PC
        sjekker = skanner?.Sjekker.Select(s => new { navn = s.Navn, tekst = s.Tekst, niva = s.Niva }),
        funn = liste.Select(f => new
        {
            risiko = f.Risiko.ToString().ToLowerInvariant(),
            risikogruppe = Oversikt.Risikogruppe(f), art = Oversikt.Art(f),
            navn = f.Navn, gruppe = f.Gruppe, kort = f.Kort, kategori = f.Kategori, enkelt = f.Enkelt, hvorfor = f.Hvorfor, punkt = Oversikt.Punkt(f), lokasjon = Oversikt.Lokasjon(f), type = f.Type, kommerFra = f.Opprinnelse, kommerFraLand = f.OpprinnelseLand, versjon = f.Versjon, versjonKilde = f.VersjonKilde,
            status = Oversikt.Status(f), tilstander = Oversikt.Tilstander(f), bevisniva = Oversikt.Bevis(f), eniva = f.Eniva, rolle = f.Rolle, igjen = f.Igjen, bevistype = f.Bevistype, drift = f.Drift, begrensning = f.Begrensning, opphavKilde = f.OpphavKilde, spor = f.Spor, godkjenning = f.Godkjenning,
            senderTil = Risikoregler.SenderTil(f), risikoGrunn = f.RisikoGrunn,
            kan = f.Kan.Select(k => new { ledd = k.Navn, tekst = k.Tekst, niva = k.Niva, kilde = k.Kilde }),
            // Nettleserfunn er med, som i tekstrapporten: AI-domene, nettleser og profil, antall besøk, første og siste gang.
            // Aldri hele adresser eller sidetitler: de leses aldri inn i minnet som funn.
            forst = f.Forst, sist = f.Sist,
            advarsler = f.Advarsler,
            rammeverk = Rammeverk.For(f),
            hvor = f.Hvor,
            merknader = f.Merknader,
            detaljer = f.Detaljer,
            trafikk = f.Trafikk,
        }),
    }, new JsonSerializerOptions { WriteIndented = true, Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping });

    /// <summary>
    /// Én rad per funn for regneark (Excel åpner semikolon og UTF-8 med BOM). Samme felt som tabellen i vinduet.
    /// Celler som starter med = + - @ får en ' foran, så Excel aldri tolker dem som formler.
    /// </summary>
    public static string Csv(IReadOnlyList<Funn> liste, bool engelsk = false)
    {
        string T(string s) => engelsk ? Engelsk.Til(s) ?? s : s;
        string C(string? v)
        {
            v = (v ?? "").Replace("\r", " ").Replace("\n", " ");
            if (v.Length > 0 && "=+-@\t".IndexOf(v[0]) >= 0) v = "'" + v;
            return v.IndexOfAny(new[] { ';', '"' }) >= 0 ? "\"" + v.Replace("\"", "\"\"") + "\"" : v;
        }
        var sb = new StringBuilder();
        var kolonner = engelsk
            ? new[] { "Risk", "AI", "Status", "Evidence", "Type", "Located here", "Sends data to", "Comes from", "Version", "First seen", "Last seen", "PC" }
            : new[] { "Risiko", "AI", "Status", "Bevisnivå", "Type", "Ligger her", "Sender data til", "Kommer fra", "Versjon", "Først sett", "Sist sett", "PC" };
        sb.AppendLine(string.Join(";", kolonner.Select(C)));
        foreach (var f in liste)
            sb.AppendLine(string.Join(";", new[]
            {
                T(Oversikt.Risikogruppe(f) switch { "rod" => "Høy", "gul" => "Middels", "gronn" => "Lav", _ => "Ukjent" }), T(f.Navn), T(Oversikt.Status(f)), T(Oversikt.Bevis(f)), T(f.Type), T(Oversikt.Lokasjon(f)),
                string.Join(", ", Risikoregler.SenderTil(f)), f.Opprinnelse, f.Versjon,
                f.Forst?.ToString("yyyy-MM-dd HH:mm"), f.Sist?.ToString("yyyy-MM-dd HH:mm"), Environment.MachineName,
            }.Select(C)));
        return sb.ToString();
    }
}
