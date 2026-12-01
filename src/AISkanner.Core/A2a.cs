using System.Collections.Concurrent;
using System.Text.Json;

namespace AISkanner;

/// <summary>
/// A2A (Agent2Agent): agenter som tilbyr seg til andre agenter med et agentkort. Kortet ligger på
/// /.well-known/agent-card.json (eldre: agent.json). Bare navn, antall ferdigheter, ferdighetsnavn og adresse leses.
/// Navnet er det agenten sier om seg selv, ikke bevis for hvem den er. Kilde: a2a-protocol.org og
/// github.com/a2aproject/a2a-python (AGENT_CARD_WELL_KNOWN_PATH).
/// </summary>
public sealed partial class Skanner
{
    private static readonly ISet<string> Agentkortfiler = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "agent-card.json", "agent.json" };
    private readonly ConcurrentBag<string> _agentkort = new();

    internal sealed record Agentkort(string Navn, List<string> Ferdigheter, string? Adresse);

    /// <summary>Et A2A-agentkort: navn (tekst) og ferdigheter (liste) må finnes, pluss minst ett av feltene for adresse eller evner.</summary>
    internal static Agentkort? LesAgentkort(JsonElement r)
    {
        if (r.ValueKind != JsonValueKind.Object || Str(r, "name") is not { Length: > 0 } navn) return null;
        if (!r.TryGetProperty("skills", out var s) || s.ValueKind != JsonValueKind.Array) return null;
        string? adresse = Str(r, "url");
        if (adresse == null && r.TryGetProperty("supportedInterfaces", out var gi) && gi.ValueKind == JsonValueKind.Array)
            adresse = gi.EnumerateArray().Select(x => Str(x, "url")).FirstOrDefault(x => x != null);
        if (adresse == null && !r.TryGetProperty("capabilities", out _) && Str(r, "protocolVersion") == null) return null;
        var ferdigheter = s.EnumerateArray().Select(x => Str(x, "name") ?? Str(x, "id")).OfType<string>().Select(x => Kutt(x, 60)).ToList();
        // Bare skjema, vert og port: brukernavn, passord eller nøkler i adressen (user:pass@, ?api_key=) vises aldri
        var vist = adresse != null && Uri.TryCreate(adresse, UriKind.Absolute, out var u) && u.Host.Length > 0 ? $"{u.Scheme}://{u.Host}{(u.IsDefaultPort ? "" : ":" + u.Port)}" : null;
        return new Agentkort(Kutt(navn, 80), ferdigheter, vist != null ? Kutt(vist, 120) : null);
    }

    private static string Kortdetalj(Agentkort k) =>
        $"kaller seg «{k.Navn}» · {k.Ferdigheter.Count} ferdighet{(k.Ferdigheter.Count == 1 ? "" : "er")}"
        + (k.Ferdigheter.Count > 0 ? $" ({string.Join(", ", k.Ferdigheter.Take(5))}{(k.Ferdigheter.Count > 5 ? " …" : "")})" : "")
        + (k.Adresse != null ? $" · adresse {k.Adresse}" : "");

    /// <summary>Agentkort i prosjekter (filgjennomgangen fant .well-known\agent-card.json).</summary>
    private void AgentkortFiler()
    {
        foreach (var sti in _agentkort.Distinct(StringComparer.OrdinalIgnoreCase).Take(100))
        {
            using var doc = LesJson(sti, Agentkortfiler);
            if (doc == null || LesAgentkort(doc.RootElement) is not { } k) continue;
            var t = Endret(sti);
            var f = Spor($"A2A-agent i prosjekt: {SporProsjekt(Path.GetDirectoryName(sti)!)}",
                "Et prosjekt har et A2A-agentkort: en AI-agent som tilbyr ferdighetene sine til andre AI-agenter. Navnet er det agenten sier om seg selv.", null);
            f.Tidspunkt(t, t);
            f.Detalj($"Fil: {sti} · {Kortdetalj(k)}{(t != null ? " · endret " + Nar(t.Value, "endringstid på fil") : "")}");
            f.Merk(Tilstand.SattOpp);
        }
    }

    /// <summary>En lokal port svarte med et A2A-agentkort: en agent som andre agenter kan gi oppgaver.</summary>
    private void A2aPaPort(TcpTabell.Lytter l, Agentkort k)
    {
        string prosess = "ukjent program", sti = "";
        try { using var p = System.Diagnostics.Process.GetProcessById(l.Pid); prosess = p.ProcessName; sti = ProsessSti.Hent(p) ?? ""; } catch (Exception e) when (e is ArgumentException or InvalidOperationException or System.ComponentModel.Win32Exception) { }
        var f = Spor($"A2A-agent kjører: {k.Navn}",
            "Et program på PC-en svarer som en A2A-agent: andre AI-agenter kan gi den oppgaver over nettverket. Navnet er det agenten sier om seg selv.", null);
        f.Detalj($"Nettverksport {l.Port} på {l.Adresse}, program: {(sti.Length > 0 ? sti : prosess)} (PID {l.Pid}) · {Kortdetalj(k)}");
        if (NettProtokoll.Apen(l.Adresse)) f.Advarsel("Er åpen mot nettverket. Andre maskiner kan gi agenten oppgaver.");
        f.Tidspunkt(DateTime.Now, DateTime.Now);
        f.Merk(Tilstand.KjorerNa);
        _funnPid.GetOrAdd(f, _ => new HashSet<int>()).Add(l.Pid);
    }

    /// <summary>Et lesende GET-kall mot agentkortet på en lokal port som svarte på HTTP, men ikke som en modellserver.</summary>
    internal static async Task<Agentkort?> AgentkortAsync(HttpClient klient, int port)
    {
        const string sti = "/.well-known/agent-card.json";
        try
        {
            using var svar = await klient.GetAsync($"http://127.0.0.1:{port}{sti}").ConfigureAwait(false);
            Tilgangslogg.Logg("Port", $"127.0.0.1:{port}{sti}", svar.IsSuccessStatusCode ? Utfall.Lest : Utfall.IkkeFunnet, $"HTTP {(int)svar.StatusCode}");
            if (!svar.IsSuccessStatusCode) return null;
            var tekst = await svar.Content.ReadAsStringAsync().ConfigureAwait(false);
            if (tekst.Length > 1_000_000) return null;
            using var doc = JsonDocument.Parse(tekst);
            return LesAgentkort(doc.RootElement);
        }
        // Alle feil: et lokalt program med rart svar (f.eks. ukjent tegnsett) skal ikke stoppe resten av portene
        catch (Exception)
        {
            Tilgangslogg.Logg("Port", $"127.0.0.1:{port}{sti}", Utfall.IkkeFunnet, "svarte ikke med et agentkort");
            return null;
        }
    }
}
