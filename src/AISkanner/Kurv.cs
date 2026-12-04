using System.Runtime.InteropServices;

namespace AISkanner.App;

/// <summary>
/// Systemkurven (bare Store-utgaven) og «én instans» (begge), slik Windows-apper fra Microsoft Store oppfører seg (målt på Microsoft PC Manager):
/// X skjuler vinduet og ikonet blir liggende nede til høyre. Klikk på ikonet åpner vinduet igjen; høyreklikk gir
/// Åpne og Avslutt. Startes programmet på nytt mens det kjører, hentes vinduet fram i stedet for et nytt.
/// Ingen nettverk, ingen varsler, ingen autostart og ingenting lagret: resultatet ligger bare i minnet til Avslutt.
/// </summary>
internal static class Kurv
{
    // Local\ = bare denne påloggingen. Navnene forsvinner når programmet avslutter (Windows rydder dem). Et annet program
    // som kjører som samme bruker og tar navnet først, kan hindre start; det kan et slikt program uansett (avslutte prosessen).
    private const string Navn = @"Local\findhiddenai-AISkanner";
    private const string VisNavn = Navn + "-vis";

    /// <summary>Signal fra en ny start: hent fram vinduet. Null når kurven ikke brukes.</summary>
    internal static EventWaitHandle? Vis { get; private set; }
    private static Mutex? _en;

    [DllImport("user32.dll")]
    private static extern bool AllowSetForegroundWindow(int prosess);

    /// <summary>
    /// Første instans: tar navnet og gir true. Kjører programmet allerede: ber det vise vinduet og gir false.
    /// Byggeløypas vindutest og administrator-starten (--klar, der det gamle vinduet lukkes selv) går utenom.
    /// Kjent grense (bare exe-utgaven, Store-utgaven har ikke admin-søk): etter søk som administrator kan en ny vanlig
    /// start gi et vindu til, fordi Windows ikke lar en vanlig prosess nå navn som administrator-prosessen eier.
    /// </summary>
    internal static bool Forste(string[] args)
    {
        if (args.Contains("--vindutest") || args.Contains("--klar")) return true;
        try
        {
            // Hendelsen før navnet: en ny start som finner navnet, finner også hendelsen
            var vis = new EventWaitHandle(false, EventResetMode.AutoReset, VisNavn);
            var m = new Mutex(true, Navn, out bool ny);
            if (!ny)
            {
                m.Dispose();
                // Brukeren startet denne, så den får lov å gi forgrunnen videre til vinduet som allerede kjører
                AllowSetForegroundWindow(-1);
                vis.Set();
                vis.Dispose();
                return false;
            }
            _en = m;
            Vis = vis;
        }
        // Navnet eies av en administrator-instans (ingen tilgang): start som vanlig, uten å hente fram den andre
        catch (Exception x) when (x is UnauthorizedAccessException or IOException or WaitHandleCannotBeOpenedException) { }
        return true;
    }

    internal static void Slipp()
    {
        try { _en?.ReleaseMutex(); } catch (ApplicationException) { }
        _en?.Dispose(); _en = null;
        Vis?.Dispose(); Vis = null;
    }

    /// <summary>Ikonet nede til høyre. Venstreklikk: åpne. Høyreklikk: Åpne og Avslutt (vanlig Windows-meny).</summary>
    internal static NotifyIcon Ikon(Icon? ikon, string navn, Func<bool> engelsk, Action apne, Action avslutt)
    {
        var meny = new ContextMenu();
        var a = new MenuItem(engelsk() ? "Open" : "Åpne", (_, _) => apne()) { DefaultItem = true };
        var b = new MenuItem(engelsk() ? "Exit" : "Avslutt", (_, _) => avslutt());
        meny.MenuItems.AddRange(new[] { a, b });
        // Språket kan byttes i vinduet, så tekstene settes hver gang menyen åpnes
        meny.Popup += (_, _) => { a.Text = engelsk() ? "Open" : "Åpne"; b.Text = engelsk() ? "Exit" : "Avslutt"; };
        var n = new NotifyIcon { Icon = ikon ?? SystemIcons.Application, Text = navn, ContextMenu = meny, Visible = true };
        n.MouseClick += (_, e) => { if (e.Button == MouseButtons.Left) apne(); };
        return n;
    }
}
