# Sikkerhet

AI-skanner leser sensitive steder på en PC: prosesser, nettverk, registeret, nettleserdata og filer i brukerprofilen.
Sikkerhet går derfor foran funksjoner. Dette dokumentet sier hvordan du melder fra om sårbarheter, hva vi
forsvarer oss mot, og hva som ikke er løst ennå.

## Støttede versjoner

Bare siste versjon får sikkerhetsrettinger.

| Versjon | Støttet |
|---|---|
| Siste versjon på GitHub (2.67.x) og siste versjon i Microsoft Store | Ja |
| Eldre versjoner | Nei |
| 0.1–0.4 (PowerShell og .NET 8) | Nei, utgått |

## Melde fra om en sårbarhet

**Ikke opprett en offentlig sak (issue) for sårbarheter.**

1. Bruk GitHub sin private varsling: fanen **Security** i repoet, og deretter **Report a vulnerability**.
2. Beskriv hva som er sårbart, hvilken versjon du har brukt, hvordan feilen kan utløses, og hva en angriper oppnår.
3. Du får svar innen 7 dager. Vi avtaler med deg når feilen gjøres kjent, normalt etter at en retting er ute,
   og senest etter 90 dager.

Vedlikeholder: Jørund. Prosjektet har ingen dusørordning (bug bounty).

## Trusselmodell

### Hva vi beskytter

1. **Brukerens personvern.** Nettleserhistorikk, passord, informasjonskapsler, API-nøkler og dokumenter skal aldri
   leses, lagres eller sendes ut.
2. **PC-en.** Skanneren skal ikke kunne brukes til å kjøre kode, få høyere rettigheter eller endre noe.
3. **Riktig svar.** En angriper skal ikke kunne gjemme farlig AI eller gjøre den grønn.

### Hvem vi forsvarer oss mot

| Angriper | Eksempel | Forsvar |
|---|---|---|
| Ondsinnede filer på disken | Modellfil, utvidelsesmanifest eller SQLite-fil laget for å krasje eller lure parseren | Leser bare begrensede deler (64 byte, metadata-hode, 8 MB + 1 MB for YARA, og hele fila bare hvis den er under 64 MB og en regel trenger det), grenser på størrelse og antall, ingen kodekjøring, misformede filer testet (2.11) |
| Ondsinnet lokalt program | Lytter på en port og svarer med et enormt eller falskt svar | Maks tre `GET` til `127.0.0.1`, kort tidsgrense, maks 4 MB svar, ingen omdirigering, ingen proxy |
| Filer ved siden av programmet | Falsk DLL, `explorer.exe` eller regelfil i samme mappe eller arbeidsmappa | Windows-biblioteker bare fra System32, starter ikke hvis en DLL med samme navn som et innebygd bibliotek ligger ved siden av, regelfiler leses ikke i brukerens profil, full sti til Utforsker, 2 s tidsgrense på regex |
| Navn brukeren styrer | Utvidelse eller mappe som kaller seg det samme som en godkjent AI | Godkjenning bare på navn fra regelsettet og domener fra målte forbindelser (2.13.1) |
| Innhold i resultatet | Utvidelsesnavn eller modellnavn med HTML eller skript | All tekst fra funn escapes (`esc()` i `index.html`) før den vises. Siden er bygget inn, kan ikke navigere bort eller åpne nye vinduer, og utviklerverktøy og høyreklikkmeny er av |

### Utenfor modellen

- En angriper som allerede er administrator eller kan skrive i mappa der `AISkanner.exe` ligger. Da kan programmet
  byttes ut. Store-utgaven er signert av Microsoft og ligger i den beskyttede mappa `WindowsApps`. Exe-fila fra
  GitHub er ikke signert.
- AI som bevisst skjuler seg, for eksempel en rootkit eller kryptert modell. Skanneren finner spor, ikke alt.
- Andre brukere på samme PC. Skanneren ser bare innlogget bruker.

## Hva programmet leser, og hva det aldri leser

Full liste står i [IT-INFO.md](IT-INFO.md). Kort sagt:

**Leser** (bare lesing): prosessliste og filstier, TCP-tabeller, DNS-bufferen, deler av registeret, mappenavn og
størrelser, de første bytene og metadata-hodet i modellfiler, utvidelsesmanifester, `Preferences` (bare
`site_engagement`) og nettleserhistorikk (`History` og `places.sqlite`, bare AI-domener beholdes, og bare i minnet). AI-domener med nettleser, besøk og tider står bare i rapporten brukeren
selv laster ned.

**Leser aldri:** `Login Data` (passord), `Cookies`, `Web Data`, `Local Extension Settings` (lommebøker), verdien av
API-nøkler, e-post eller dokumentinnhold, og minnet til andre prosesser. `lsass`, `csrss`, `winlogon` og
Defender-prosesser åpnes ikke.

**Håndhevet i koden:** `Skanner.LovligeFiler` er de eneste filnavnene som åpnes for å lese innholdet:
`manifest.json`, `messages.json`, `extensions.json`, `Preferences`, `History` og `places.sqlite`. I tillegg leses de
første bytene og metadata-hodet i store filer for å kjenne igjen modellformater, og YARA leser begrensede deler av modellfiler.
Sporsjekken har sin egen liste, `Skanner.Sporfiler` (`claude_desktop_config.json`, `.claude.json`, `.mcp.json`,
`mcp.json`, `config.toml`, `settings.json`, `settings.local.json`, `package.json`), og leser i tillegg Ollama- og
LM Studio-logger, agentøkter og små skript linje for linje. Fra økter og skript beholdes bare tider, antall og om en
kategori traff, aldri teksten. `env` i MCP-oppsett leses aldri. Instruksjonsfiler, ferdigheter og skript i npx-cachen
leses bare for å telle skjulte tegn og finne faste mønstre; teksten beholdes ikke. Fra hooks og oppgaver vises bare
første ord i kommandoen. Symlinker følges aldri; bare målet leses. Kommandolinjene til programmer som kjører leses
aldri, heller ikke fra hendelseslogger.

**Unntak, av som standard:** `Local State` i Chrome og Edge inneholder AI-flaggene, men også nettleserens krypterte
nøkkel. Den leses bare med `AISkanner.Cli --flagg`. Da leser en strømleser bare `browser.enabled_labs_experiments`,
hopper over alt annet uten å tolke det, og nuller ut bytene etterpå. Vinduet har ikke dette valget.

**Ingen AI-modell i programmet.** Gjenkjenningen er regelbasert: filformat (GGUF, safetensors, ONNX og flere),
YARA-regler, `regler.json` og kjente adresser. Det finnes ingen modell som kan gi ulike svar på samme data, og ingen
modell som kan lures med innhold i filene den leser.

**Datagrunnlag og revisjonslogg** inneholder bare stier, navn og utfall. Revisjonsloggen skrives bare når brukeren
velger Ja, med `FileMode.CreateNew`. SHA-256-linjen oppdager endringer, men beviser ikke opphav: den som kan skrive
fila, kan regne ut ny sum.

## Herding

| Tiltak | Hvor |
|---|---|
| Kjører alltid som vanlig bruker (`asInvoker`). Administrator bare for måling av datamengde, etter UAC-spørsmål. | `app.manifest`, `Hovedvindu.cs` |
| Prosesser åpnes med `PROCESS_QUERY_LIMITED_INFORMATION`. Minne leses aldri. | `ProsessSti.cs` |
| Er ikke komprimert og starter ingen skript. Bibliotekene lastes fra minnet, aldri fra disk. Bare `WebView2Loader.dll` skrives, som ny fil i en ny mappe med tilfeldig navn i vindusmappa. Fila sjekkes byte for byte og holdes låst mot endring og sletting. | `AISkanner.csproj`, `Program.cs` |
| Historikk åpnes skrivebeskyttet og `immutable` med Windows' egen `winsqlite3.dll`. Fila kopieres aldri. | `WinSqlite.cs`, `Nettsteder.cs` |
| WebView2-siden er bygget inn og kan ikke navigere bort. Mappen per kjøring slettes når programmet lukkes. | `Hovedvindu.cs` |
| «Vis» åpner bare stier som finnes og står i et funn, med full sti til Utforsker. | `Hovedvindu.cs` |
| Windows-biblioteker lastes bare fra System32 (`SetDefaultDllDirectories` og `DefaultDllImportSearchPaths`), aldri fra programmappa eller arbeidsmappa. | `src/AISkanner/Program.cs`, `Plattform.cs` |
| Byggeløypa stopper ved hemmeligheter i historikken (gitleaks), funn fra Semgrep, sårbare biblioteker, XSS i programvinduet og GitHub Actions som ikke er låst til commit. | `bygg.yml`, `tests/xss/xss.js` |
| Nettsiden laster ingen kode fra andre domener og har Content-Security-Policy. | `docs/` |
| Svar fra lokale porter er begrenset til 4 MB. | `Sanntid.cs` |
| Flåtemodus (2.67) skriver bare når IT kjører `--ut` eller `--sla-sammen`, og bare til mappa IT oppgir. Grunnlinjen brukes bare når fila eies av administrator, så en vanlig bruker ikke kan skjule endringer. | `Flaate.cs` |
| Live datatrafikk (2.66) leser de samme TCP-tabellene og målingene hvert sekund mens vinduet er åpent. Land kommer fra den innebygde tabellen, uten oppslag på nett. Ingenting lagres. | `Lytting.cs`, `Trafikk.cs` |
| Store-pakken ber bare om `runFullTrust`. Byggeløypa stopper hvis den ber om mer, og pakken må bestå Windows App Certification Kit. | `msix/AppxManifest.xml`, `bygg.yml` |
| Utgitte versjoner er låst og kan ikke endres. Taggen lages bare av utgivelsesjobben, på commiten som ble bygd. | `bygg.yml` |
| Språkkoder fra utvidelser valideres før de brukes i stier. | `Skanner.cs` |
| Regex har en tidsgrense på 2 sekunder i vinduet, og 1 sekund i godkjentlista (også i kommandolinjen). | `src/AISkanner/Program.cs`, `Risikoregler.cs` |
| Godkjentlista godtar bare navn fra regelsettet og domener fra målte forbindelser. | `Risikoregler.cs` |
| Byggeløypa skriver SHA-256 for hver fil. Bygget er deterministisk. | `bygg.yml`, `AISkanner.csproj` |

## Kjente svakheter

Disse er kjent og ikke rettet i 2.67.0.

1. **Exe-fila fra GitHub er ikke signert.** Windows og EDR kan ikke vite at fila kommer fra prosjektet, og en falsk
   `AISkanner.exe` eller DLL i samme mappe kan ikke oppdages. Bruk Store-utgaven, som Microsoft signerer. Brukes
   exe-fila, bør IT godkjenne på SHA-256 fra `SHA256.txt` og legge programmet i en mappe vanlige brukere ikke kan
   skrive til, ikke i Nedlastinger. Se [CODE_SIGNING.md](CODE_SIGNING.md).
2. **Godkjentlista er en tillitsbeslutning IT tar.** Fra 2.13.1 godkjennes navn bare når de kommer fra regelsettet
   eller et gjenkjent nettsted, og domener bare mot målte forbindelser og nettstedsfunn. Navn fra utvidelser, mapper og
   filer godtas ikke. Ukjent AI, skygge-AI uten godkjenning, farlige modellfiler og data til høyrisikoland er alltid
   røde. IT bør likevel bare føre opp eksakte produktnavn og offisielle domener.
3. **Herdingen av DLL-søk og regex-tidsgrense gjelder bare vinduet** (`AISkanner.exe`), ikke `AISkanner.Cli`. Det er
   med vilje. Kommandolinjen er et verktøy for IT og utrulling i kontrollerte miljøer, ikke noe vanlige brukere laster
   ned og starter fra Nedlastinger. Taket på 4 MB for lokale HTTP-svar gjelder begge.
4. **Regelfiler ved siden av programmet** (`regler.json`, `godkjent-ai.txt`, `ai-modeller.yar`) leses uten signatur,
   men bare når programmet ligger utenfor brukerens profil.
   Den som kan skrive i programmappa, kan endre hva som blir rødt og grønt. Det samme gjelder punkt 1.
5. **P/Invoke-strukturer** for TCP6, DNS-poster og EStats er ikke kontrollert på ekte Windows siden 2.7.

## Personvern og lov

Historikksøket er innsyn i elektronisk lagret materiale. En arbeidsgiver som bruker skanneren på ansattes PC-er må
følge e-postforskriften og arbeidsmiljølovens regler om kontrolltiltak, eller slå av historikken med `--uten-historikk`.
