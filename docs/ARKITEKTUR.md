# Arkitektur

Dette dokumentet er for utviklere. Det forklarer hvordan AI-skanner er bygget, hvordan et søk går, og hvordan
risikoen settes. For hva som leses på PC-en, se [IT-INFO.md](../IT-INFO.md). For trusselmodellen, se
[SECURITY.md](../SECURITY.md).

## Prinsipper

Disse prinsippene styrer alle valg i koden. En endring som bryter dem, må begrunnes i pull requesten.

1. **Bare lesing.** Ingenting endres, slettes eller installeres. Ingen skript eller kommandoer startes, og ingen kode fra filer kjøres.
2. **Innhold og oppførsel før navn.** AI kjennes igjen på filformat, AI-motorer, nettverk og API-svar.
   Navnelistene i `regler.json` gir bare navn til det som allerede er funnet.
3. **Ukjent er rødt.** Det vi ikke kan identifisere, regnes som høy risiko.
4. **Ingenting lagres.** Alt regnes ut på nytt i hvert søk. Data fra nettleseren blir aldri lagret.
5. **Bare målte data.** Datamengde og land kommer fra Windows' egne tabeller, ikke fra anslag.
6. **Lite og raskt.** Byggeløypa stopper over 10 MB. Bare .NET Framework 4.8, `winsqlite3.dll` og WebView2,
   som alle følger med Windows. Ingen innebygd kjøretid, ingen libyara.
7. **Én skjerm.** Brukerflaten har én knapp for søket og viser resultatet som fliser, uten rulling og uten råd.
   Detaljene ligger ett klikk unna.

## Prosjekter

```
AISkanner.sln
├── src/AISkanner.Core/   Skannemotoren (net48 + net8.0). All logikk ligger her.
├── src/AISkanner/        Windows-programmet (net48, WinForms + WebView2). Tynt skall rundt Core.
│   └── ui/index.html     Hele brukerflaten (HTML, CSS, JS), bygget inn som ressurs.
│   └── ikon.ico          Programikonet (16–256 px), tegnet fra docs/favicon.svg. Bygget inn i exe og vindu.
├── src/AISkanner.Cli/    Kommandolinje (net8.0). JSON/tekst, exit-kode, testverktøy.
├── tests/yara/           Testregler og testfiler for YARA-motoren.
├── tests/xss/            XSS-test av vinduet (Playwright): hvert felt får skript som innhold.
├── tests/testlab/        Testlaben: lab.ps1, fasit.json og skript som henter modeller og lager farlige testfiler.
├── msix/                 Store-pakken: AppxManifest.xml og ikonene (Assets/).
├── .github/workflows/    bygg.yml (bygg, test, Store, sikkerhet, utgivelse) og testlab.yml.
└── verktoy/              Python-skript: IP-landtabell, IP-eier, kart, YARA-sammenligning.
```

`AISkanner.Core` bygges for to rammeverk. `net48` er det som sendes ut. `net8.0` finnes bare for at kommandolinjen og
testene kan kjøre på Linux. `Polyfills.cs` og `Plattform.cs` jevner ut forskjellene, og `WinSqlite.cs` finner
`libsqlite3` på Linux.

## Kjernefiler

| Fil | Ansvar |
|---|---|
| `Skanner.cs` | Søkeflyten: kjører alle sjekker samtidig, slår sammen funn, tar tiden. `LovligeFiler` er lesesperren. |
| `Funn.cs` | Datamodellen: `Funn`, `Risiko`, `Mal` (forbindelse). |
| `Regler.cs` | Leser `regler.json` (innebygd eller ved siden av exe) og `godkjent-ai.txt`. |
| `Sanntid.cs` | Prosesser og AI-motorer, lokale AI-servere (også Ollama-modeller lastet nå via `/api/ps`), AI-nøkler (navn på miljøvariabler og i `.env`-filer, aldri verdier), filgjennomgang (modeller og AI-kode). |
| `Misbruk.cs` | Flere ukjente AI-spor (hooks, skjulte tegn, ferdigheter, autostart med farlige flagg, lenker, kjente filer). Filgjennomgangen samler kandidater; de vurderes etterpå. |
| `Angrep.cs` | Angrep på AI-agenter: sårbare AI-verktøy (`saarbareVersjoner`), Shai-Hulud-filer i `node_modules`, AI-trafikk til en annen vert, instruksjonsfiler i Nedlastinger, `npx skills add`, Gemini i Chrome, Windows' MCP-koblinger (ODR). |
| `Etw.cs` | `EtwOkt`: én sanntidsøkt mot Windows' hendelseskilder (admin). Brukes av `NettEtw` og `Vakt`. Bare i minnet. |
| `Vakt.cs` | Vakt: følger AI-agentene og prosessene de starter live (prosesser, filåpninger, TCP, DNS, endringer i agentoppsett). Eies av vinduet; røde hendelser blir funn via `Skanner.VaktTilFunn`. |
| `NettEtw.cs` | UDP per program (QUIC, STUN, DNS) fra Kernel-Network, via `EtwOkt`. |
| `Nettverkvisning.cs` | «Nettverk» (live): hvilke programmer som snakker med AI-tjenester nå, per sekund. Bare i minnet. |
| `Prosesstre.cs` | Hvem som startet en prosess (Toolhelp), signatur, filinfo og starttid. Skannerens egne prosesser. |
| `Lytting.cs` | Lyttevindu under søket, og live datatrafikk etter søket (2.66): hvert funn med programmer på PC-en følges hvert sekund mens vinduet er åpent, med land, vert, forbindelser og (som administrator) sendt og mottatt. Danner flyten «Hvor dataene går nå». Minst 5 MB ut fra én AI i lyttevinduet gir rødt. Bare i minnet. |
| `Kart.cs` | Kartet i Datagrunnlag: steder fra `Tilgangslogg` og diskgjennomgangen som et tre med antall, størrelse, utfall og funn. Bare i minnet. |
| `Kontroll.cs` | Kontrollmodus (`--kontroll`): falske spor i en midlertidig mappe, sjekker at hver alarm slår ut, sletter mappa. |
| `UkjenteSpor.cs` | Ukjente AI-spor: MCP-oppsett med tilgangskart (`McpTilganger`), «godkjenn alt», serverlogger, agentøkter (bare metadata), skript med AI-nøkkel, dårlige pakkeversjoner. Alle røde. |
| `Kommandolinje.cs`, `Tolkere.cs` | Kommandolinjen til tolkere og AI-funn: skript, modul, pakke, modellfil og risikoflagg. Skriptfila sjekkes for AI-biblioteker. Argumentene vises aldri. |
| `Historikk.cs`, `Hive.cs` | Windows-historikk som admin: Prefetch, BAM, Amcache (egen leser for registerfiler), TaskCache, hendelse 4688, Sysmon og DNS-loggen. Samme leser tar andre brukeres `NTUSER.DAT` (`Skanner.AndreBrukeresRegisterfiler`). |
| `Kildespor.cs` | Spor Windows fører uten admin: nedlastingsmerke (`Zone.Identifier`) på modellfiler, personvernloggen (`ConsentStore`), UserAssist og installasjonsloggen (MsiInstaller 1033/1034). |
| `ModellFormat.cs` | Kjenner igjen modellformater på de første bytene, og leser GGUF- og safetensors-hodet. |
| `ModellGjenkjenning.cs` | Modellfamilie fra arkitektur og ordforråd, modell-ID (SHA-256 eller fingeravtrykk), Ollama-navn. |
| `Leverandor.cs` | AI lagt inn av leverandører i AppData, ProgramData, Program Files, WindowsApps og SystemApps. |
| `Signatur.cs` | Authenticode med `WinVerifyTrust`, uten tilbakekallingssjekk over nett. |
| `NettsideAi.cs` | AI-modeller som nettsider kjører i nettleseren (WebLLM, Transformers.js, MediaPipe, wllama) fra Cache Storage, IndexedDB-blobber og File System. |
| `Nettsteder.cs` | AI-nettsteder fra `site_engagement` og historikk, AI-utvidelser og modeller lagret i IndexedDB. |
| `NettleserModeller.cs` | Modeller nettleserne laster ned (Gemini Nano, Edge-modeller, TranslateKit m.fl.). |
| `NettleserApi.cs` | Status for innebygde AI-API-er i Chrome og Edge. |
| `Register.cs` | AI-regler fra IT, lenkeprotokoller, filtilknytninger, høyreklikkmenyer, Ollama-miljø, Recall. |
| `TcpTabell.cs`, `Nettverk.cs`, `Trafikk.cs` | Lyttende porter, åpne forbindelser, DNS-buffer og datamåling med EStats. |
| `IpLand.cs` + `ipland.bin` | IP til land, innebygd tabell fra DB-IP Lite. |
| `YaraSjekk.cs` + `Yara/` | Kjører `ai-modeller.yar` på modellfiler. |
| `Risikoregler.cs` | Siste steg: type, risiko, risikogrunn og «kommer fra». |
| `Oversikt.cs` | Kort navn, kort lokasjon og stikkord på tre ord for tabellen og rapporten. |
| `Rapport.cs` | Tekstrapport (UTF-8 med BOM) og JSON. |
| `ProsessSti.cs` | Filsti for en prosess med minst mulig tilgang. |
| `Sjekker.cs` | Resultatet av hver sjekk («Sjekket» i Funn) og lyttende porter som hører til AI-servere. Åpen mot nettet blir advarsel. |
| `Sammenslaing.cs` | Slår svake spor etter samme ukjente program sammen til ett «Ukjent AI»-funn. Kjente produkter slås aldri sammen. |
| `Kortlivede.cs` | Programmer som startet og stoppet mens søket lyttet. Samme regler som for prosesser som kjører. |
| `Gpu.cs` | Hvor mye hver prosess bruker GPU og NPU til beregning nå, fra Windows' ytelsestellere. Bare tall. |
| `Enhet.cs` | PC-ens egen IP og MAC på kortet med standard gateway. |
| `AiAdresser.cs` | Forbindelser til kjente AI-tjenester, bare fra DNS-bufferen. IP-treff bare når nettleseren selv kjenner tjenesten. |
| `NettProtokoll.cs` | Hva en port og adresse betyr (QUIC, WebRTC, DNS, kryptert DNS, lokale AI-servere). Kobler aldri til noe. |
| `IpEier.cs` | ASN og firma for en IP, fra innebygde offentlige rutetabeller. Ingen IP sendes ut. |
| `Brannmurlogg.cs` | Windows-brannmurens logg (hvis IT har slått den på): linjer til adresser kjente AI-tjenester har nå. Siste 16 MB. |
| `Tunneler.cs` | AI som kan nås utenfra: tunnelprogrammer (ngrok, cloudflared, frp), `netsh portproxy` og brannmurregler. Nøkkellinjer tolkes aldri. |
| `A2a.cs` | A2A-agentkort (`/.well-known/agent-card.json`): navn, ferdigheter og adresse. |
| `Beholdere.cs` | Docker (lesende spørringer til motoren, bare når den kjører) og WSL (bare når Linux kjører). Starter aldri noe. |
| `Avhengigheter.cs` | Avhengighetsfiler i prosjekter (Python, npm, .NET): bare pakkenavn, sammenlignet med `regler.json`. |
| `OfficeTillegg.cs` | AI-tillegg i Word, Excel, Outlook og PowerPoint (COM og nettbaserte), og AccessVBOM sammen med en agent. |
| `Nettleserfinner.cs` | Finner alle Chromium- og Firefox-nettlesere, også ukjente, og AI-innstillingene i dem. |
| `Nettleserbro.cs` | Native Messaging-broer mellom utvidelser og PC-en, og utvidelser IT tvinger inn. |
| `Fastvare.cs` | WPBT-tabellen i fastvaren og tjenester/drivere endret siste 7 dager, sjekket mot AI-reglene. |
| `Antivirus.cs` | Om Defender stoppet noe av skanneren under søket (hendelseslogg 1116–1123). |
| `Admintilgang.cs` | Som administrator: `SeBackupPrivilege` brukes bare til lesing av låste mapper og filhoder. |
| `Raafil.cs` | Leser en låst fil rett fra disken som administrator (samme klynger, ingen skyggekopi, ingenting skrives). |
| `Ese.cs`, `Srum.cs` | Egen leser for ESE-databaser, og SRUM: hvor mye hvert program har sendt og mottatt de siste 30–60 dagene. |
| `Rammeverk.cs` | Knytter funn til OWASP LLM Top 10, OWASP Agentic Top 10 og MITRE ATLAS, bare ut fra det funnet viser. |
| `Katalog.cs` | Regelkatalogen: hver regel med id, kilde, positiv og negativ test. Brukes av `--kontroll`. |
| `KontrollAngrep.cs`, `KontrollModeller.cs` | Kontroll av angrepsreglene (ATR, SigmaHQ, ATLAS) og av modellgjenkjenningen, med små testfiler i en midlertidig mappe. |
| `Kategoristatus.cs` | Status per kategori i dekningskartet A–T (skannet, delvis, ikke skannet, nektet, tidsgrense, ikke støttet). |
| `Revisjon.cs` | Revisjonslogg og datagrunnlag: hva søket leste, med hvilke regler, og hva det ikke fikk lest. Aldri innhold. |
| `Engelsk.cs` + `engelsk.txt` | Oversetter skannerens tekster til engelsk. Stier og adresser røres ikke. |
| `Monstre.cs` | Ferdig tolkede søkemønstre, så hvert mønster tolkes én gang. Bare i minnet. |
| `Lisens.cs` | MIT-lisensen bakt inn i programmet (`--lisens`). |
| `Forsvar.cs` | Forsvarssjekken i Teknisk visning (2.67): Defender, ASR, unntak, PowerShell-logging, 4688, Sysmon, brannmur, Smart App Control og LSA. Bare lesing. Et Defender-unntak der en AI ligger, blir rødt. |
| `Kjede.cs` | «Hva den kan gjøre» per AI-agent og AI-server (2.67): kjører som, spør, verktøy, rekkevidde, land og oppstart, bygd bare av det søket har målt. |
| `Flaate.cs` | Flåtemodus og grunnlinje (2.67): `--ut <mappe>` skriver én JSON per PC, `--sla-sammen <mappe>` lager én CSV. Grunnlinjen leses bare når administrator eier fila. Skriver bare når IT ber om det. |

## Et søk, steg for steg

```
Søk
 │
 ├─ Datamaling.Start()            (bare som admin: slå på EStats for åpne forbindelser)
 │
 ├─ 11 sjekker samtidig (Task.WhenAll), hver tidtatt i Skanner.Tider
 │    Prosesser + AI-motorer        Installerte programmer      Oppstart
 │    AI-verktøy + AI-nøkler        Lokale porter og AI-servere  Nettleserutvidelser
 │    AI-nettsteder (historikk)     Innebygd AI i Chrome/Edge    Filgjennomgang (maks 45 s)
 │    Registeret                    Leverandør-AI (maks 40 s)
 │         └─ modeller → ModellFormat → ModellGjenkjenning → YaraSjekk
 │
 ├─ Trafikk(NettBilde.Hent)       forbindelser → DNS-buffer → land → kobles til funn
 │                                (venter til minst 5 s måletid når datamengde måles)
 │
 ├─ Risikoregler.Bruk             type, endelig risiko, risikogrunn, kommer fra
 │
 └─ Resultat sendes til vinduet   sortert etter risiko, deretter navn
```

Hver sjekk kaller `LeggTil(navn, kategori, risiko, …)`. Funn med samme navn slås sammen, og høyeste risiko vinner
(`RisikoTekst.Hoyeste`). En sjekk som feiler, skrives til `Debug` og stopper ikke de andre.

### Kategori og gruppe

`Funn.Kategori` er en tekst som `"Lokal AI (modell)"`, `"Nettleser-AI (nettsted)"` eller `"Skygge-AI (agent)"`.
`Funn.Gruppe` leses av prefikset: `Nettleser…` gir *nettleser*, `Lokal…` gir *lokal*, og alt annet gir *skjult*.
`Risikoregler.Type` leser også kategorien. Endrer du en kategoritekst, må du sjekke begge stedene.

## Risikomodell

**Bevisstandarden (18.11.2026) går foran alt under.** Hvert funn får et bevisnivå (`Funn.Bevisniva`):

| Nivå | Krav | Telles | Kan bli rød |
|---|---|---|---|
| Bekreftet | Kjent igjen på innholdet eller målt oppførsel: modellhode, tensorer, kjent hash, AI-oppsett, svar fra AI-tjeneste, målt trafikk til AI | Ja | Ja, med faresignal |
| Sannsynlig | To uavhengige spor av ulik type, eller en verifisert produktregel som traff noe annet enn bare en mappe | Ja | Ja, med faresignal |
| Spor | Bare navn, sti, endelse, DNS, kjøremotor eller driver. To stier er fortsatt Spor | Nei, lista «Ikke bekreftet» | Nei |

Ukjent AI er rød bare når den er Bekreftet eller Sannsynlig. «Kommer fra» for ukjent AI leses bare fra bevis
(signatur, `CompanyName` merket «ikke signert», nedlastingsmerket), ellers «Opphav ukjent»; kilden står i `opphavKilde`.
Agent som kjører kommandoer uten å spørre er rødt faresignal: flagg på en kjørende prosess, «Godkjenn alt» i et
oppsett (`bypassPermissions`, `autoApprove`, `chat.tools.autoApprove`, Codex) og agent med farlige flagg i oppstart.
Hvert funn har også `bevistype`, `drift` (lokal/sky/hybrid/ukjent) og `begrensning`.

Risikoen settes i to trinn.

**Trinn 1: sjekkene.** Hver sjekk setter en foreløpig risiko ut fra det den ser. Eksempler:

| Funn | Rød | Gul | Grønn |
|---|---|---|---|
| Modellfil | Kan kjøre kode, eller ligger på et ukjent sted | Kjent sted og trygt format | |
| Leverandør-AI | Utgiver ukjent eller ikke bekreftet | | Bekreftet utgiver |
| AI-motor i prosess | Kjører fra Nedlastinger, eller ukjent | Etter `regler.json` | Kjent, signert utgiver |
| Python/Node-prosjekt | Agentbibliotek | Andre AI-biblioteker | |
| Nettlesermodell | | Ukjent modellmappe | Kjent modell (Gemini Nano m.fl.) |
| Lokal AI-server | Ukjent program, eller åpen mot nettverket | Kjent produkt, etter `regler.json` | |

**Trinn 2: `Risikoregler.Bruk`.** Kjøres etter alle sjekkene og etter trafikken:

```
type = Type(funn)                                    (Ukjent AI, AI-nettsted, AI-agent, Fra leverandør, …)
farlig = «Farlig AI-modellfil» eller sender data til høyrisikoland

hvis ikke ukjent og ikke farlig og står på godkjentlista → type «Godkjent av IT»:
    åpen mot nettverket eller data til høyrisikoland   → RØD
    nedlastingsmappe, skjult kode, blokkert av IT       → GUL
    ellers                                              → GRØNN
ellers hvis ukjent                                   → RØD
ellers hvis skygge-AI (ErSkygge(type))               → RØD ved rødt faresignal eller rødt fra trinn 1, ellers GUL
ellers                                               → beholder risikoen fra trinn 1
hvis farlig                                          → RØD uansett
```

Typer som regnes som **skygge-AI**: AI-nettsted, nettleserutvidelse, AI-agent, AI i kode, nettleserflagg, AI-app,
lokal modell, lokal AI-app, AI-nøkler og «Skygge-AI» (program som snakker med en AI-tjeneste).

Typer som **beholder risikoen fra trinn 1**: Fra Windows (Recall, Copilot), Fra leverandør, Innebygd i nettleser og IT-regel.

**Ukjent AI**: funn som heter «Ukjent …» eller «Farlig AI-modellfil», leverandør-AI med ukjent eller ubekreftet
utgiver, modeller der familien er ukjent, ukjente lokale AI-servere («Lokal AI-server (…)») og «Mulige AI-nettsteder».
Ukjente AI-utvidelser får typen «Nettleserutvidelse» og er røde fordi de er skygge-AI.

**Godkjentlista** (`Risikoregler.Godkjent`) matcher på navn bare når navnet kommer fra regelsettet (`f.Regel != null`)
eller er et gjenkjent nettsted. Domener matches bare mot målte forbindelser, og mot detaljene i nettstedsfunn. Navn fra
filer, mapper og utvidelsesmanifester godtas aldri, fordi brukeren kan styre dem (rettet i 2.13.1).

**Kommer fra** tas fra utgiveren i signaturen, ellers fra første kjente selskap eller produkt i navnet
(`selskapsland` i `regler.json`). **Sender data til** er målte forbindelser, tjenestens land og oppslag i DNS-bufferen.

## Modellidentitet

Det finnes ingen felles ID for AI-modeller. `ModellGjenkjenning` kombinerer tre ting:

1. **Eksakt identitet.** Ollama og Hugging Face lagrer filer under SHA-256, så hashen kan leses av filnavnet uten å
   lese fila. Ellers lages et fingeravtrykk av størrelse, første MB og siste MB.
2. **Metadata.** Navn, organisasjon og «laget fra» i GGUF-hodet, safetensors-hodet og `config.json`.
3. **Modellens DNA.** Arkitektur og størrelsen på ordforrådet (`modellfamilier` i `regler.json`). Dette følger
   familien selv om fila får nytt navn eller blir finjustert.

Når navnet peker på én familie og innholdet på en annen, vises begge: «DeepSeek, bygget på Qwen».
Sikkerhetsnivået er *sikker*, *sannsynlig* eller *ukjent*.

## YARA-motor

`src/AISkanner.Core/Yara/` er en egen YARA-motor i C#, uten libyara.

| Fil | Ansvar |
|---|---|
| `Leksikon.cs` | Deler regelteksten i tokens. |
| `Parser.cs` | Bygger regler og gjør hver betingelse om til en ferdig C#-funksjon (lukning). |
| `Strenger.cs` | Tekst, hex og regex. Alle strenger i alle regler søkes i én runde med Aho-Corasick. Lange hex-hopp deles i kjeder. Regex kjøres bare der det finnes en mulig start. |
| `Moduler.cs` | `pe`, `math`, `hash`, `time`, `string` og `console`. |
| `Kontekst.cs` | Fila som sjekkes: innleste biter, treff og variabler i løkker. |
| `YaraRegler.cs` | Laster regler (fil ved siden av exe, ellers innebygd) og kjører dem på en fil. |

**Hva som leses:** for modeller de første 8 MB og siste 1 MB. For små pickle-, PyTorch-, Keras- og NumPy-filer
(under 200 MB) den første MB-en, men bare når de første 8 bytene viser formatet. En regel som trenger mer, for eksempel
hash av hele fila, får lese hele fila hvis den er under 64 MB (`Kontekst.MaksEkstraLesing`).

**Kompatibilitet:** testet mot YARA 4.5.4 med 134 regler i `tests/yara/test.yar`, uten avvik
(`verktoy/sammenlign-yara.py`). Ikke støttet: modulene `dotnet`, `elf`, `macho`, `magic` og `cuckoo`, `pe.version_info`
og fulle signaturfelt i `pe`.

**Feil i regelfila:** hvis `ai-modeller.yar` ved siden av programmet ikke kan leses, brukes de innebygde reglene, og
rapporten sier hvorfor.

## Nettverk og datamengde

- `TcpTabell` og `Nettverk.Tilkoblinger` bruker `GetExtendedTcpTable` (IPv4 og IPv6) med eier-PID.
- Vertsnavn kommer fra DNS-bufferen (`DnsGetCacheDataTable` og `DnsQuery_W` med `DNS_QUERY_NO_WIRE_QUERY`).
  Det gjøres aldri nye oppslag.
- Land kommer fra `ipland.bin`, en sortert tabell med IP-områder. Den lages med `verktoy/lag-ipland.py`.
- Datamengde krever administrator. `Datamaling.Start()` slår på `TcpConnectionEstatsData` for forbindelsene som er
  åpne når søket starter, og leser og slår dem av etter søket. Vinduet starter seg selv på nytt med `runas` og `--sok`.
- Nettleserprosesser vises bare med forbindelser til kjente AI-tjenester.

## Brukerflaten

`Hovedvindu.cs` er et WinForms-vindu med én WebView2-kontroll. Siden lastes med `NavigateToString` fra den innebygde
ressursen `ui/index.html`. All annen navigering stoppes, nye vinduer blokkeres, og utviklerverktøy og høyreklikkmeny er av.

Vinduet og siden snakker med JSON-meldinger:

| Retning | `type` | Innhold |
|---|---|---|
| Side → program | `sok` | Start søk |
| Side → program | `lagre` | Lagre rapport |
| Side → program | `admin` | Søk som administrator. Starter på nytt med UAC hvis programmet ikke allerede er administrator. |
| Side → program | `vis` | Åpne `sti` i Utforsker. Stien må stå i et funn. |
| Program → side | `modus` | Om programmet kjører som administrator |
| Program → side | `start` | Start søket med en gang (etter omstart som administrator) |
| Program → side | `resultat` | Alle funn og søkeinfo |
| Program → side | `feil` | Søket stoppet |

Siden kan også åpnes i en vanlig nettleser. Da brukes eksempeldata (`demo()`), og det er slik skjermbildene i
`design/` er laget.

## Ytelse

- Alle sjekker kjører samtidig. Filgjennomgangen deles per toppmappe.
- Filgjennomgangen stopper etter 45 s, leverandørsøket etter 40 s.
- Bare filer over 20 MB får lest de første 64 bytene. Skyfiler i OneDrive hoppes over, så ingenting lastes ned.
- Rapporten viser total søketid og de tregeste sjekkene.

## Bygg, test og utgivelse

Alt bygges og testes i GitHub Actions. Ingenting bygges for hånd. Regelen er: PR med grønn CI → squash-merge →
grønn main → utgivelse med «Run workflow». Hele feilsjekken før utgivelse står i [STYRING.md §5](../STYRING.md#5-feilsjekk-før-hver-utgivelse).

### `bygg.yml`

Kjører på hver PR, hver push til main og for hånd («Run workflow»).

| Jobb | Maskin | Hva den gjør | Stopper når |
|---|---|---|---|
| `bygg` | Windows | `dotnet build`, sårbare pakker (`dotnet list package --vulnerable --include-transitive`), røyktest med kommandolinjen, sjekk av at bare 2 steder i koden starter prosesser, `--vakttest` (falsk AI-agent), `--selvtest`, `--kontroll`, `dotnet publish`, sjekk av mappa (også at versjonen i manifestet inni exe-fila er den samme som i `Directory.Build.props`), `--lastetest` på en kopi merket «fra Internett», `--vindutest` i mørk modus (kald og varm start, skjermbilde), størrelse og SHA-256 | Feil i noen av stegene, mer enn én exe, en `.config`, en DLL ved siden av exe-fila, eller over 10 MB |
| `store` | Windows | Lager MSIX av den samme `AISkanner.exe` med `msix/AppxManifest.xml` (versjonen fra `Directory.Build.props`). Signerer en testkopi med et engangssertifikat, kjører Windows App Certification Kit (WACK), installerer pakken og kjører `--lastetest` i den. Laster opp `AISkanner-store` (pakken og WACK-rapporten) | Pakken ber om mer enn `runFullTrust`, WACK består ikke, eller pakken ikke starter |
| `ytelse` | Windows | Måler vanlig og fullt søk som administrator (`--ytelse`), tid per sjekk som merknad | Søket feiler |
| `sikkerhet` | Linux | gitleaks i hele historikken (fast versjon og sjekksum), Semgrep (C#, arbeidsflyter, HTML, JS, hemmeligheter, fast regelversjon), XSS-test av vinduet | Ethvert funn |
| `signering` | Windows | Bare ved utgivelse. SignPath-steget hoppes over så lenge det ikke er satt opp. Lager `SHA256.txt` | Ugyldig signatur når signering er på |
| `utgivelse` | Linux | Bare «Run workflow» på main. Lager taggen `vX.Y.Z` på commiten som ble bygd, et utkast med `AISkanner.exe` og `SHA256.txt` og teksten fra CHANGELOG, publiserer og merker som siste | Versjonen er ikke X.Y.Z, ikke main, CHANGELOG eller `Directory.Build.props` mangler versjonen, en `.config` finnes, eller taggen eller releasen finnes fra før |

Utgitte versjoner er låst (immutable releases) og kan aldri endres. En feil krever et nytt versjonsnummer.
Versjonstaggene er låst av en regel i repoet, så bare utgivelsesjobben lager dem.

### Microsoft Store

Store-pakken er den samme `AISkanner.exe` i en MSIX. Partner Center får den usignerte pakken fra `AISkanner-store`,
og Microsoft signerer den. Pakken ber bare om `runFullTrust`, ingen nettverk og ingen andre tilganger. Store-utgaven
kjører som vanlig bruker og kan ikke starte seg selv som administrator. Begrunnelsen for `runFullTrust` sendes med i
Partner Center. Identiteten (navn, utgiver) står i `msix/AppxManifest.xml` og må aldri endres.

### `testlab.yml`

En ren Windows-maskin får ekte AI installert (Ollama, llama.cpp, Python med transformers, AI-agenter fra npm, WSL) og
mange ekte modeller fra Hugging Face og Ollama. Skanneren kjøres før og etter. Laben blir rød når noe i
`tests/testlab/fasit.json` mangler eller har feil nivå eller farge, når den rene maskinen gir et gult, rødt eller
ukjent AI-funn, eller når søket tar over 15 minutter. Den kjører på hver PR som rører `src/` eller laben, hver natt og
for hånd. Det laben ikke kan teste (Windows 11-funksjoner for agenter, ekte GPU og NPU, Recall), står som «ikke testet»
i CHANGELOG.

## Hvorfor det er bygget slik

| Valg | Grunn |
|---|---|
| C# og .NET Framework 4.8 | Følger med Windows. Programmet ble 3,7 MB i stedet for 159 MB med .NET 8. PowerShell ble stoppet av EDR. |
| WebView2 | Gir det rene utseendet. Følger med Windows 10 og 11, og brukes også av nye Outlook og Teams. |
| `winsqlite3.dll` | SQLite som følger med Windows, så vi slipper en ekstra DLL. `immutable` gjør at historikken kan leses uten å kopiere fila og uten låser. |
| Egen YARA-motor | libyara er en usignert, innebygd DLL som EDR reagerer på. Vi bestemmer selv hvor mye som leses. |
| Ingen minnelesing av prosesser | v0.3 åpnet `lsass` med lesetilgang og ble stoppet av Defender og Sentinel. |
| Ingen selvutpakking | Utpakking til `%TEMP%` ligner skadevare. |
