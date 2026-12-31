# Endringslogg

Alle merkbare endringer i AI-skanner står her.

Formatet følger [Keep a Changelog 1.1.0](https://keepachangelog.com/no/1.1.0/), og prosjektet bruker
[Semantisk versjonering](https://semver.org/lang/no/) fra og med neste utgivelse.

Kategoriene er:

- **Lagt til** (Added) for nye funksjoner.
- **Endret** (Changed) for endringer i funksjoner som fantes fra før.
- **Fjernet** (Removed) for funksjoner som er tatt bort.
- **Rettet** (Fixed) for feilrettinger.
- **Sikkerhet** (Security) for sårbarheter og herding.

> **Om versjonsnumrene før 3.0.** Versjon 0.1 til 2.10 ble laget på én dag (26. oktober 2026) som testutgaver
> til én PC. Numrene fulgte ikke SemVer strengt: flere 2.x-utgaver endret risikoregler og brukerflate på måter
> som etter SemVer ville krevd ny hovedversjon. Ingen av dem er publisert som GitHub-utgivelse. Fra første
> offentlige utgivelse gjelder SemVer slik det står i [CONTRIBUTING.md](CONTRIBUTING.md#versjoner).
>
> **«Ikke testet på Windows»** betyr at koden er bygget og testet på Linux med falske PC-profiler,
> men ikke kjørt på en ekte Windows-PC. Siste versjon som er kjørt på ekte Windows er 2.7.

## [Ikke utgitt]

## [2.67.5] - 2026-12-31

### Lagt til
- **LeaderboardCoup** (StepSecurity og JFrog, 22. des. 2026): falske agent-ferdigheter på skills.sh som legger inn en
  infostealer på Windows. Filen `%LOCALAPPDATA%\Microsoft\Windows\ICM\dxgibudget.exe` og kampanjens domener er lagt til.
- **pymilvus 3.0.6** (Socket, 22. des. 2026): kapret PyPI-utgivelse som stjeler nøkler til AI-kodeverktøy.
- **adalflow 1.1.5 til 1.1.13, adalflow-runtime og adalflow-common** (StepSecurity, 24. des. 2026): kapret AI-rammeverk.
  Filene `%TEMP%\adl_windows-*.exe` og tre domener er lagt til.
- **Falske MCP-servere `mcp-*-kit`** på npm og PyPI (OSV, 29. des. 2026). Filen
  `%APPDATA%\Microsoft\Windows\Templates\svchost.exe` og ett domene er lagt til.
- **@ironwallet/mcp-server 1.3.1 og 1.3.2** (SafeDep, 30. des. 2026): kapret utgivelse av en MCP-server.

Bare regeldata er endret. Ikke testet: Windows 11 26H2, ekte filer fra kampanjene.

## [2.67.4] - 2026-12-21

### Endret
- Hver utgivelse på GitHub har nå også Store-pakken `AISkanner-X.Y.Z.msix` (usignert, til Partner Center), så den kan
  lastes opp uten å pakke ut en zip. Utgivelsen venter til Store-sjekken (WACK) er grønn. Programmet er uendret.

## [2.67.3] - 2026-12-21

### Lagt til
- **DEUTZ SerDia-angrepet** (Microsoft Threat Intelligence, 14. des. 2026): en kapret oppdaterer la ut skript som stjeler
  innlogginger, trolig styrt av et agentisk angrepsverktøy (ARTEX-avledet; Microsoft oppgir lav sikkerhet for AI-delen).
  Filene `%ProgramData%\zz9911probe\zzd64.dll`, `zzd32.dll` og `%TEMP%\zz9911.ps1` er lagt til i lista over kjente filer.
  Domenet til oppdatereren er ikke lagt inn, fordi det også har ekte oppdateringer.

Ikke testet: Windows 11 26H2, ekte filer fra kampanjen.

## [2.67.2] - 2026-12-21

### Endret
- Om-vinduet i programmet, nettsiden (norsk og engelsk) og README sier nå tydelig at den eneste offisielle versjonen
  kommer fra Microsoft Store (ID 9N1LCHBBT33G), findhiddenai.com og github.com/UUnreal/AIscanner, og advarer mot kopier
  med samme eller lignende navn andre steder. Ingen nye knapper, ingen endring i hvordan AI finnes.

## [2.67.1] - 2026-12-20

### Rettet
- Resultatsiden på Full HD (og andre lave vinduer): «Hvor dataene går nå» tegnes i ekte piksler, så tegningen er skarp
  og lesbar i alle vindusstørrelser i stedet for å krympe til en liten stripe. Hver AI og hvert land står med fullt navn
  (som på nettsiden), og flisen blir høy nok til alle radene. Den som sender mest står øverst.
- «Hvor dataene går nå» forsvant når man trykket på Live nettverk, Mapper, Datagrunnlag, Land, A–Å, en risiko-flis eller
  et funn. Den står nå fast øverst i alle visninger: med tegning på forsiden, ellers som en live stripe med «Utvid ›».
- Teksten «N sender data nå til …» lå oppå forklaringen i risiko-flisene. Den står nå under teksten.
- Stripene «Sjekket» og «Forsvar» tar mindre plass, og den siste brikken som ikke får plass toner ut i stedet for å
  kuttes midt i et ord. Innholdet er ikke endret.

### Endret
- Dokumentasjonen oppdatert til 2.67.0: byggeløypa, Store-pakken og testlaben forklart steg for steg i ARKITEKTUR,
  alle kodefiler beskrevet, støttet versjon og signering rettet i SECURITY, README og CODE_SIGNING, vedtak siden
  20.11 i STYRING, og ny port «Dokumentasjon» i feilsjekken før hver utgivelse. Lenkene nederst i CHANGELOG pekte på
  et repo som ikke finnes og er fjernet.

### Rettet
- Versjonen i programmets manifest (`app.manifest`) sto på 2.41.0.0. Nå settes den i byggingen fra
  `src/Directory.Build.props`, så den alltid er den samme som programversjonen, og byggeløypa stopper hvis versjonen
  inni `AISkanner.exe` ikke stemmer. Ingen endring i hva programmet gjør.

## [2.67.0] - 2026-12-17

### Lagt til

- **Forsvar** (Teknisk visning): én rad under «Sjekket» med Defender, ASR-regler, PowerShell-logging,
  kommandolinje i 4688, Sysmon, brannmur, Smart App Control og LSA-beskyttelse. Bare lesing. Et Defender-unntak som
  dekker stedet der en AI ligger, blir rødt.
- **Hva den kan gjøre** (Teknisk visning): seks ledd per AI-agent og AI-server: kjører som, spør før den gjør noe,
  verktøy (MCP), kan nå, sender til og starter selv. Bare målte data; resten står som «ikke målt».
- **Flåtemodus** for IT: `--ut <mappe>` søker uten vindu og skriver én JSON per PC; `--sla-sammen <mappe>` lager én
  samlet CSV. Rapporten (JSON) har nå også sjekkene og «Hva den kan gjøre».
- **Grunnlinje** fra IT: `%ProgramData%\FindHiddenAI\grunnlinje.json` (må eies av administrator, og bare administrator kan endre den) gir «N nye og M
  borte» i Teknisk visning. Skanneren lagrer fortsatt ingenting selv.

## [2.66.0] - 2026-12-16

### Lagt til
- Live datatrafikk på hver AI, uten avkrysning. Når søket er ferdig, følges hvert funn som har programmer på PC-en
  hvert sekund mens vinduet er åpent. Detaljene viser en flyt fra programmet til hvert land det sender til, med
  vertsnavn og (som administrator) målt sendt og mottatt per sekund. Lista og flisene viser «sender data nå til»
  og landene. Land kommer fra den innebygde IP-tabellen, uten oppslag på nett. Ingenting lagres.
- Mye data ut er rødt: minst 5 MB sendt ut fra én AI i lyttevinduet (målt av Windows) gir høy risiko, uansett
  opphav eller IT-godkjenning. Krever administrator; som vanlig bruker sier vinduet og rapporten at regelen ikke
  kunne sjekkes.
- «Hvor dataene går nå» øverst på resultatsiden i både Bruker og Admin: AI-ene som sender data nå, med linje til
  hvert land, og lokale AI-er samlet med grønn linje til «Lokalt» (sender ikke data). Trykk på flisen, så utvides
  den til hele flaten med hver AI for seg. Tilbake eller Esc krymper den igjen. Risiko-flisene står under.
- Admin viser datamengde og overføring: fart per sekund og totalt målt siden vinduet åpnet, i B, kB, MB, GB og
  videre uten øvre grense. Bruker er merket «Datamengde: krever admin» med knappen «Vis som admin».
- Koblingene har AI-ens risikofarge (rød, gul, grønn) og viser land og data på selve koblingen. På smal skjerm
  skaleres samme strømmer ned. Utvidet viser alle data direkte (fart opp og ned, totalt per AI og land, mottakerne);
  ingen eget sidevindu.

### Endret
- «Public beta» er fjernet fra tittel, topplinje og Om. Programmet er godkjent i Microsoft Store.
- Avkrysningsboksen «Følg med på datamengden» er borte. Som vanlig bruker viser vinduet antall forbindelser og
  landene, og knappen «Vis datamengde» starter som administrator. Store-utgaven kjører som vanlig bruker og viser
  datamengde bare når den kan måles.

### Rettet
- Tilgjengelighet (WCAG 2.1 AA): «Vis som admin» har nok kontrast, og flyt-flisen er ikke lenger en knapp med knapper
  inni. «Utvid ›» er en egen knapp med aria-expanded; musetrykk på flisen utvider fortsatt.

### Ikke testet
- Windows 11 26H2, ekte trafikk per mottaker på Jørunds PC, Store-pakken som vanlig bruker.

## [2.65.5] - 2026-12-16

### Endret
- Opphav er et faktum, ikke en risiko. En lokal AI-modell blir ikke lenger rød bare fordi den er utviklet i Kina,
  Russland, Iran eller Nord-Korea. Fargen kommer fra målt atferd og bevis, med de samme reglene som for andre
  modeller: data sendt til et høyrisikoland, ukjent opphav, farlig format, forkledd fil, nedlastingsmappe og de andre
  faresignalene. Brukeren gjør sin egen risikovurdering av opphavet.
- Detaljene og den lagrede rapporten viser «Utviklet av: DeepSeek (Kina)» for modeller med kjent familie i
  `regler.json`, for alle land. «Kommer fra» i detaljene er ikke lenger rød på grunn av landet.
- Python-pakker fra selskaper i Kina viser «Utviklet av» som faktum. Bare pakker som sender forespørsler til en
  AI-tjeneste i Kina (dashscope, zhipuai, qianfan) er røde, med grunnen «Kobler til en AI-tjeneste i Kina».
- Uendret: AI-tjenester og målt trafikk til et høyrisikoland er fortsatt røde. Det samme gjelder ukjent AI,
  deepfake og stemmekloning, agenter som kjører kommandoer uten å spørre, og farlige modellfiler.

## [2.65.4] - 2026-12-14

### Endret
- Resultatflisene viser ikke lenger eksempelnavn på funn. Flisen viser tittel, antall og forklaring; alle funnene vises med ett trykk på flisen.
- Resultatflisene: stort tall midt i flisen og større forklaring som alle forstår. «Ukjent» heter nå «Ukjent AI», og «Mulig spor» heter «Ikke bekreftet» i vinduet, i den lagrede rapporten og i bevisnivået («Bevis: Ikke bekreftet»), og på nettsiden.

## [2.65.3] - 2026-12-14

### Lagt til
- **Kapret MCP-server zotero-mcp-server** (Socket, 11. des. 2026): versjon 0.18.1 og 0.18.2 laster ned og starter et
  skadeprogram. Pakken i disse versjonene (pip og uv tool) blir rød, som postmark-mcp og litellm. Fila
  `%TEMP%\mp\rich-cf-2.exe` og domenet x132v.com er lagt til i listene over kjente spor. 0.18.0 og eldre gir ikke funn.

Ikke testet: Windows 11 26H2, ekte filer fra kampanjen.

## [2.65.2] - 2026-12-12

### Rettet
- Resultatflisene: navnene ble klemt sammen og kunne ikke leses i små vinduer. Navn som ikke får plass, vises nå ikke i stedet for å kuttes.
- «Sjekket»-raden i teknisk visning: holder seg på én linje med «Vis alle» først, i stedet for at neste rad ble halvveis skjult.

## [2.65.1] - 2026-12-12

### Lagt til
- **ClickFix med AI-agenten OpenCode** (Microsoft Threat Intelligence, 8. des. 2026): angriperen installerer OpenCode og
  lar den kjøre av seg selv. Nytt: OpenCode med `--auto` i oppstart (Run, oppstartsmappen, PowerShell-profil, WMI) blir et funn, som Claude Code
  og Codex med farlige flagg. En planlagt oppgave som starter opencode.exe vises som før av OpenCode-regelen. Filene `%LOCALAPPDATA%\PDFViewer\run-ai.ps1`, `%LOCALAPPDATA%\PDFViewer\maintenance\maintenance.ps1`
  og `%LOCALAPPDATA%\PDFViewerExt\content\inject-runner.js`, utvidelsen «PDF Viewer» (kklpcoclpjjfiboodbmcpogicnanoopp) og
  domenene wln.ink, pt.macbookboost.pro, pt.macosboost.pro og c.doghodl.com er lagt til i listene over kjente spor.
  Microsoft sine SHA-256 gjelder skript som endres per offer, og er ikke lagt inn.

Ikke testet: Windows 11 26H2, ekte filer fra kampanjen.

## [2.65.0] - 2026-12-12

### Endret
- **Vinduet passer alle skjermer uten rulling.** Hele siden skaleres med vinduet: ned til 70 % på små skjermer og
  opp til 400 % på store (8K). Ingen side ruller.
- **Søket** viser én stor ring («6 av 15») og tre tall for Høy, Middels og Lav så langt. Sjekklisten er fjernet fra
  søket; sjekkene står fortsatt på resultatskjermen. Tallene underveis er funnene søket har nå; endelig risiko settes
  når søket er ferdig.
- **Resultatet** vises som fliser: Høy, Ukjent, Middels, Lav og Mulig spor, hver med antall og de tre første navnene.
  Trykk på en flis for å se funnene. Lange lister deles i sider («1 av 3») i stedet for å rulle.
- «Sjekket» i Admin-visningen viser én linje, med «Vis alle» for resten.

### Rettet
- En BERT-modell laget for å sortere tekst (f.eks. phishing-modell) het «Søkemodell (embedding) fra diverse». Den heter
  nå «Tekstklassifisering (BERT-type)» og får navnet sitt fra config.json når det står der.
- Agentøkter: «.env» traff `process.env` i vanlig kode, og «rm -rf» traff sletting av vanlige mapper. Økter der et
  menneske var med, gir ikke lenger et eget rødt funn.
- En app med AI-motor i pakken som også ber om Windows' egen AI (f.eks. Utklippsverktøy og Bilder) sto både som funn
  og som Mulig spor. To uavhengige spor gir nå Sannsynlig.
- Størrelser under 1 GB vises i MB (ikke «0,0 GB»).

Ikke testet på ekte PC ennå: Windows 11 26H2, 8K-skjerm.

## [2.64.3] - 2026-12-04

### Lagt til
- **TrojanPony** (AIR Research Lab, 26. nov. 2026): ferdigheter for AI-agenter sjekkes nå for et program med
  libcurl.dll ved siden av, kjente programnavn fra kampanjen og kjente SHA-256. `C:\ProgramData\Windows\Microsoft\RuntimeBroker.exe`
  og kampanjens fire domener er lagt til i listene over kjente filer og domener. Skill-navnene alene gir ikke funn,
  fordi originalene har samme navn.
- **ARTEX** (FBI FLASH-20261113-001): MCP-servere som heter ARTEX eller peker til utvikleren Autumn-27 blir røde, som
  HexStrike. AI-API-forhandleren xcai.pro fra varselet er lagt til i domenelista. Varselet oppgir ingen filnavn,
  stier eller hasher.
- **Grok Build** (Cursor heter Grok Build fra 30. nov. 2026): ny produktregel på navnet «Grok Build» og mappa
  `%USERPROFILE%\.grok` (terminalutgaven). Skrivebordsappen leser fortsatt `.cursor` og fanges som før av Cursor-regelen.
  Stier og prosessnavn er ikke målt på en ekte PC.

Ikke testet: Windows 11 26H2, ekte Grok Build-installasjon, ekte TrojanPony-filer.

## [2.64.2] - 2026-12-04

### Fjernet
- Systemkurven og «én instans» fra 2.64.0 og 2.64.1 er tatt ut etter test på ekte PC: flere kurvikoner ble
  liggende uten å avslutte. X lukker programmet helt igjen, slik som i 2.63.2. Skanneren, funnene og
  utseendet er uendret.

## [2.64.1] - 2026-12-04

### Endret
- Systemkurven gjelder bare Store-utgaven. Exe-fila lukker helt på X igjen, så den kan slettes med en gang
  (før måtte man velge Avslutt i kurven først). Én instans gjelder fortsatt begge.

## [2.64.0] - 2026-12-04

Oppfører seg som en app fra Microsoft Store (målt på Microsoft PC Manager i Windows-sandkassen). Skanneren,
funnene og utseendet er uendret.

### Lagt til
- Systemkurven: X legger vinduet i kurven nede til høyre. Klikk på ikonet åpner vinduet igjen med samme resultat.
  Høyreklikk gir Åpne og Avslutt. Avslutt (eller utlogging) avslutter helt, og først da er resultatet borte.
- Én instans: startes programmet mens det kjører, hentes vinduet fram i stedet for et nytt.

### Endret
- Mens vinduet ligger i kurven er programmet stille: Nettverk og Følg med måler ikke, Vakt er stoppet og
  nettleserdelen sover. Et søk eller en lytting som pågår, fullføres først. Vakt starter igjen når vinduet åpnes.
- Ingen nettverk, ingen varsler, ingen autostart og ingenting lagret. Resultatet ligger bare i minnet.

### Ikke testet
- Windows 11 26H2 og Store-pakken på ekte PC (testet i sandkassen på Windows Server 2025).

### Kjent grense
- Bare exe-utgaven: etter søk som administrator kan en ny vanlig start gi et vindu til. Windows lar ikke en
  vanlig prosess nå administrator-vinduet. Store-utgaven har ikke admin-søk.

## [2.63.2] - 2026-12-04

Samme program som 2.63.1, utgitt på nytt som låst release. Ingen endringer i skanneren.

### Endret

- Utgivelse startes med «Run workflow» på `main` i stedet for med en tagg. Jobben nekter andre grener, nekter å
  overskrive en utgitt versjon og publiserer releasen først når exe-fila er lastet opp. Dette gjør det mulig å låse
  releasene (immutable releases), så ingen kan bytte ut exe-fila i en utgitt versjon.
- Dependabot holder de låste GitHub Actions oppdatert, med 7 dagers ventetid på nye versjoner.

## [2.63.1] - 2026-12-03

### Rettet

- «Hva det er» kalte apper med innebygd AI (Teams, Office, Clipchamp) og prosjekter med AI-kode for «Komponent: modell,
  motor eller lokal server». Nå står det «App med innebygd AI» og «Kode som bruker AI».
- Instruksjonsfil for AI-agenter (AGENTS.md i Nedlastinger) står som infrastruktur for agenter, ikke «Ukjent».

## [2.63.0] - 2026-12-03

Ærligere om hva et funn beviser. Ingen nye søk på PC-en, ingen sjekker tatt bort.

### Lagt til

- **Hva det er** per funn: agent som kan bruke verktøy, mulig agent (kjent igjen på koden), infrastruktur for agenter (MCP, A2A, tunnel, ferdigheter), komponent
  (modell, motor eller lokal server), app eller tjeneste med AI, eller ukjent. Bare fra kategori og navn, aldri gjettet.
  Vises i detaljvisningen og rapporten.
- **Bevisskala E0–E4** ved siden av Bekreftet/Sannsynlig/Mulig spor: Mulig spor er E0, funnet AI er E1, og E2 krever at
  den kjører nå og at trafikk til AI ble målt under søket. Skanneren viser aldri E3 eller E4: det krever hendelser over tid.
- **Stoppet er ikke borte**: funn som ikke kjører, men er satt opp (oppstart, planlagt oppgave, tjeneste, oppsett), får
  «Kjører ikke nå, men er satt opp og kan starte igjen».
- Rapporten har en ny del **Hva skanneren ikke kan bevise**, med hvor man leter videre (Microsoft Defender for Endpoint,
  Microsoft Entra-logger, Microsoft Sentinel).
- JSON-rapporten har feltene `rolle`, `eniva` og `igjen`.

### Endret

- Agenter og infrastruktur for agenter får en begrensning som sier at funnet alene ikke viser at en agent har handlet.

Ikke testet: Windows 11 26H2, ekte GPU/NPU, Recall, adminskann fra Store-pakken.

## [2.62.2] - 2026-12-02

Raskere å åpne og lukke. Ingen sjekker eller sikkerhet er tatt bort.

### Endret

- **Vinduet vises med en gang** du åpner programmet, i samme farge som siden, mens nettleserdelen starter. Før kom ingenting på skjermen før alt var klart (målt 6,3 s ved første start på virtuell Windows, 1,2 s ved neste).
- **Vinduet forsvinner med en gang** du lukker det. Før sto det frosset i 3,3 s (målt) mens programmet prøvde å slette en fil som ikke kan slettes før programmet har avsluttet. Nå venter programmet på at nettleserdelen er avsluttet (høyst 2 s, usynlig) og rydder én gang. Resten ryddes ved neste start, som før.
- **Vindutesten i byggeløypa** måler tiden for hvert steg i oppstarten og lukkingen, både første og andre gang.

### Ikke endret

- Søketiden: hurtigsøket i byggeløypa er likt fra 2.60.10 til 2.62.1 (42–44 s på virtuell Windows), så tilleggene i 2.61 og 2.62 gjorde ikke søket tregere der. Forskjellen på PC-en (27,3 s i 2.60.8, 33,7 s i 2.62.1) kan ikke forklares fra koden alene.
- At ikonet kom sent på fila: Windows' antivirus sjekker en ny, usignert exe før Utforsker viser ikonet. Det løses av Store-pakken (signert av Microsoft), ikke av koden.

### Ikke testet på Windows

Tidene over er målt i byggeløypa (virtuell Windows). Ikke testet på en ekte PC eller fra Store-pakken.

## [2.62.1] - 2026-12-01

Stabilitet, sikkerhet og Microsoft Store før innsending. Ingen nye funksjoner. Funnene kom fra uavhengige gjennomganger med flere AI-modeller (krasj, sikkerhet, Store-krav, falske funn, tilgjengelighet og ytelse), og hvert funn ble sjekket mot koden før det ble rettet.

### Endret

- **Store-utgaven** søker alltid som vanlig bruker. Admin-søket og «Mål datamengde» vises ikke der, fordi en Store-pakke ikke kan starte seg selv som administrator. Teknisk visning virker som før. Lenker til nedlasting utenfor Store er fjernet fra feilmeldingene.
- **Tunnel og portproxy** blir bare røde når en AI-server er målt på porten, eller porten er Ollamas 11434. Et portnummer alene (8501, 1337, 7860 og lignende brukes også av Streamlit, Strapi og Consul) gir ikke lenger rødt.
- **Brannmurregler:** regler med flere profiler (Privat og Offentlig) leses riktig, og regler som bare slipper inn fra denne PC-en (127.0.0.1) vises ikke.
- **MCP uten låst versjon:** bare en nøyaktig versjon (1.2.3) teller som låst, ikke `^1.2`, `~1` eller `beta`. `cmd /c npx …` kjennes igjen. Valg med verdi (`--python 3.12`, `--registry URL`) blir ikke lenger lest som pakkenavn. Teksten sier «har ikke låst versjonen» i stedet for «henter nyeste versjon hver gang».
- **«Mulig eierløs»** står bare når programfila faktisk ikke finnes, ikke når søket mangler tilgang til mappa.
- **Høyeste rettigheter i planlagte oppgaver** beskrives som «høyeste rettigheter kontoen har», siden det bare er administrator når kontoen er det.
- **A2A-agentkort** viser bare skjema, vert og port i adressen, aldri brukernavn, passord eller nøkler.
- **Tilgjengelighet:** rader og fliser kan nås med Tab og åpnes med Enter. Fremdriften har navn for skjermlesere. Bedre kontrast på dempet tekst, gul prikk, avslåtte filtre og blå knapp i mørk modus.

### Fjernet

- **Sjekken av «--privileged» i Docker.** Den måtte lese hele beskrivelsen av beholderen, som også inneholder miljøvariablene (ofte nøkler). Montert Docker-motor og montert disk sjekkes som før.

### Sikkerhet

- Et admin-søk på vegne av en annen bruker tar ikke lenger med brukerens variabler som styrer hvordan .NET og WebView2 starter (`WEBVIEW2_*`, `COR_*`, `COMPLUS_*`, `DOTNET_*`).
- Nettverksstier (`\\vert\del`, `//vert/del`) åpnes aldri når søket sjekker om et program er fjernet eller lager SHA-256.
- Som administrator brukes ingen regelfil som ligger i en brukers profil, og rester etter tidligere vinduer ryddes ikke.
- Docker-motoren får bare identifisere søket, ikke opptre som det.
- Oppsettfila til tunnelen leses linje for linje uten at linjene lagres.

### Rettet

- Søket kunne henge hvis Docker tok imot forbindelsen, men aldri svarte. Nå er det en tidsgrense på 5 sekunder.
- Et lokalt program med et rart svar kunne stoppe hele sjekken av lokale AI-servere.
- Feil når WebView2 starter, gir en forklaring i stedet for et tomt vindu.
- Lagring av rapport til en mappe som er blokkert, gir en forklaring i stedet for krasjvinduet. Lagring og språkbytte venter til lyttingen på nettverket er ferdig.
- En tunnel som starter sent i lyttingen, vises nå som et ukjent program som bruker AI-serveren.
- En brannmurregel med ugyldige tegn i stien stoppet ikke lenger lesingen av de andre reglene.

### Ikke testet på Windows

Bygget, `--kontroll`, vindutest, lab og Store-pakke kjøres i CI (virtuell Windows). Dette er ikke testet på en ekte PC: at admin-start faktisk feiler i Store-pakken (koden skjuler valget for sikkerhets skyld), Docker-tidsgrensen med en Docker som henger, og WebView2-feil ved oppstart.

## [2.62.0] - 2026-12-01

### Lagt til

- **AI som er åpnet mot internett via tunnel:** ngrok, Cloudflare Tunnel (cloudflared), frp (frpc), zrok og bore. Peker oppsettet til tunnelen på en lokal AI-server, eller sender tunnelen trafikk til Ollama eller LM Studio mens søket går, blir funnet rødt. Fra oppsettfilene brukes bare portnummeret i linjer med lokal adresse; linjer med nøkler (authtoken, token) tolkes og vises aldri. Kjører en tunnel uten at vi ser hva den deler, eller kjører Tailscale (Funnel kan ikke ses uten å lese nøkkelfila), står det i blindsonene.
- **AI-server videresendt mot nettverket (netsh portproxy):** en port som tar imot fra nettverket og sender videre til en lokal AI-server, blir rød. Leses fra registeret.
- **Brannmurregler som slipper andre maskiner inn til et AI-program:** vises som merknad på funnet, med navnet på regelen og om den også gjelder offentlige nett. Leses fra registeret.
- **A2A (Agent2Agent):** agenter som tilbyr ferdighetene sine til andre AI-agenter. Agentkort i prosjekter (.well-known\agent-card.json), lokale porter som svarer med et agentkort (ett lesende kall, bare til porter som svarte på HTTP men ikke som modellserver), og pakkene a2a-sdk (Python) og @a2a-js/sdk (Node). Bare navn, ferdigheter og adresse leses; navnet er det agenten sier om seg selv.
- **MCP-server uten låst versjon:** npx, bunx, pnpx, uvx, uv tool run og pipx run som henter nyeste versjon av pakken hver gang serveren starter. Vises som grunn på MCP-funnet og «versjon ikke låst» i detaljene.

## [2.61.0] - 2026-12-01

### Lagt til

- **Hvem AI-tjenester og planlagte AI-oppgaver kjører som:** for en Windows-tjeneste som er et AI-funn, vises kontoen fra registeret (ObjectName). Kjører den som Windows' systemkonto, står det at den har full tilgang til hele PC-en. For en planlagt AI-oppgave (fullt søk, som administrator) vises kontoen og om den kjører med høyeste rettigheter. Bare feltene for konto og rettigheter leses fra oppgavefila, aldri argumentene. Kontonavn slås opp i Windows' egen profilliste, aldri på nettet. For AI-programmer som kjører, ble konto og administrator allerede vist.
- **Mulig eierløs AI-oppstart:** en tjeneste, oppgave eller oppstartsoppføring for AI der programfila ikke finnes lenger (programmet er fjernet, men oppstarten står igjen), eller som kjører som en konto uten brukerprofil på PC-en (kan være en slettet konto). Vises som merknad med «Mulig eierløs», aldri som bevis. Stier med miljøvariabler som kan peke på en annen bruker, sjekkes ikke, så det ikke blir falske funn.
- **AI i Docker som kan nå hele PC-en:** en AI-beholder som kjører med Docker-motoren montert inn (docker.sock) eller med roten av disken montert inn, blir rød. Kilde og mål for monteringene leses fra svaret søket allerede henter; «privilegert» krever ett ekstra lesende kall til Docker, bare for AI-beholdere som kjører.

## [2.60.10] - 2026-12-01

### Endret

- **JavaScript i nettleserutvidelser leses raskere, ingen sjekk fjernet:** rapporten fra 2.60.8 viste at denne delen var tregest (25,5 s). Før ble én utvidelse lest av gangen per tråd, så én stor utvidelse kunne holde igjen resten. Nå leses filene flere om gangen på tvers av alle utvidelsene. Samme utvidelse og versjon med nøyaktig de samme filene (navn og størrelse) i flere profiler eller nettlesere, for eksempel både i Chrome og Edge, leses én gang. Det står i tilgangsloggen. Det er de samme filene og den samme grensen på 4 MB per utvidelse; feiler en fil, leses den utvidelsen på nytt på den gamle måten.

## [2.60.9] - 2026-12-01

Aldri utgitt som exe: taggen v2.60.9 ble laget før denne rettingen var merget, så den peker på koden til 2.60.8 og utgivelsen stoppet. Rettingen under kommer med 2.60.10.

### Rettet

- **Sort glimt før søket startet:** vinduet fulgte Windows' mørke modus (nesten sort bakgrunn og mørk tittellinje), mens siden alltid starter lys. Før siden var tegnet, særlig når programmet startet på nytt som administrator, kunne man se et sort vindu. Nå har vinduet samme bakgrunn som siden fra første bilde, og tittellinjen og bakgrunnen følger valget Lys/Mørk i vinduet, også i administrator-vinduet. Vindutesten i bygget kjører med Windows i mørk modus og feiler hvis vinduets bakgrunn og sidens bakgrunn ikke er like.

## [2.60.8] - 2026-11-30

### Endret

- **Hver mappe listes én gang i stedet for to:** filoppslaget som brukes av Cache Storage, utvidelseskode, Office-tillegg, skills og over 30 andre steder listet hver mappe to ganger (først filene, så undermappene). Nå leses filer og undermapper i samme liste fra NTFS. Målt på Windows med .NET Framework 4.8: 270 884 filer i Program Files 4,1–6,7 s → 2,2–3,6 s (to kjøringer), og 192 445 filer på lokal NVMe 1,73 s → 0,95 s. Samme filer, samme søkemønstre, ingen sjekk fjernet.

## [2.60.7] - 2026-11-30

### Endret

- **Filer leses flere om gangen der søket venter på disk og antivirus, ingen sjekk fjernet:** rapporten fra 2.60.6 viste at tiden gikk til å åpne tusenvis av små filer én og én (Chromes Cache Storage 29,8 s, JavaScript i utvidelser 27,5 s, Prefetch 11,2 s). Nå leses inntil 8 filer eller mapper samtidig i disse tre delene. Samme filer, samme grenser og samme sjekker; funnene legges inn i samme rekkefølge som før.

## [2.60.6] - 2026-11-30

### Endret

- **Raskere sjekk av nettleserutvidelser, ingen sjekk fjernet:** AI-adressene i utvidelsenes JavaScript (opptil 12 MB per utvidelse i fullt søk) ble funnet ved å prøve alle 78 adressene på hvert tegn. Nå leses teksten én gang og hvert ord slås opp i lista. Samme grenser og samme treff som før; `--kontroll` sammenligner det nye med det gamle mønsteret i grensetilfeller. På Jørunds PC var dette den tregeste sjekken i 2.60.5 (34,6 s av 35,2 s).

### Lagt til

- **Tid per del i rapporten:** nettleserutvidelser (vurdering, AI-adresser i koden, broer), AI-modeller i nettsider (Cache Storage, IndexedDB og File System, Firefox) og Prefetch (lese og pakke ut filene), slik Windows-historikken allerede var delt opp. Viser neste flaskehals med målte tall.

## [2.60.5] - 2026-11-30

### Endret

- **Raskere søk, ingen sjekker fjernet:** regelsjekken brukte over 200 søkemønstre, og .NET husker bare 15. Hvert mønster ble derfor tolket på nytt for hver prosess, fil og logglinje, i alle sjekkene samtidig. Nå tolkes hvert mønster én gang per kjøring (bare i minnet). Samme mønstre og samme regler gir samme funn. Målt i AISkanner.exe på Windows (byggeløypa): regelsjekken på 644 tekster tok 638 ms før og 20 ms etter, og 3018 ms før og 76 ms etter med 8 sjekker samtidig. Windows-historikk 7,5 s → 3,2–4,1 s. Mappegjennomgangen er begrenset av disken og er uendret i byggeløypa.
- **Typosjekken (pakkenavn én bokstav unna en AI-pakke):** de kjente pakkenavnene gjøres om én gang, ikke én gang for hver pakke i hver node_modules.
- **Rolig søkeskjerm:** lista ble tegnet helt på nytt hvert sekund, så radene blinket og byttet plass. Nå er det en fast sjekkliste i samme rekkefølge hvert søk, alltid fem linjer synlige, som glir opp når sjekkene øverst er ferdige. Hver linje viser venter, går eller ferdig og det sjekken har lest. Sirkelen viser «X av Y sjekker ferdige» (målt) i stedet for en beregnet prosent. Bare målte tall vises. «Leser nå» har fast bredde. Følger «reduser bevegelse» i Windows. Ingen sjekker er endret.

### Lagt til

- **Vindutest:** tester også søkeskjermen (med testdata) og lagrer skjermbilde av den.

## [2.60.4] - 2026-11-30

### Rettet

- **Tomt vindu (2.60.2 og 2.60.3):** skriptlåsen (CSP-hash) ble regnet ut av siden med Windows-linjeskift, mens nettleseren regner med vanlige linjeskift. Hashene stemte aldri, alle skript ble blokkert og vinduet ble helt tomt. Linjeskiftene gjøres nå like før hashen regnes ut.
- **Aldri tomt vindu igjen:** kjører ikke sidens skript, viser vinduet en feilmelding (norsk og engelsk) i stedet for en tom flate.

### Lagt til

- **Vindutest i CI:** `AISkanner.exe --vindutest` åpner vinduet på Windows og stopper bygget hvis siden ikke tegnes innen 60 sekunder.

## [2.60.3] - 2026-11-30

### Endret

- **Public beta:** programmet viser «Public beta» i tittellinjen, ved navnet øverst og i «Om AI-skanneren», og nettsiden viser det ved navnet og under nedlastingsknappen (norsk og engelsk). Merket står til programmet er godkjent og signert i Microsoft Store. Store-utgaven er signert av Microsoft og viser ikke merket. Én bryter (`Hovedvindu.PublicBeta`) fjerner det i programmet.

## [2.60.2] - 2026-11-29

### Endret

- **Søket** viser en ring som fylles med prosent etter hvor langt søket har kommet, mappen eller fila den leser akkurat nå («Leser nå: …», bare stier på disk), og sjekkene som går nå med hvor mye hver har lest.
- **Kortene:** land fra leverandøren uten målt tilkobling står som «ikke målt», så det ikke kan forveksles med målt trafikk.
- **Skrift:** bruker Windows' egen systemskrift (Segoe UI Variable, Segoe UI) i programmet og på nettsiden.
- **Demoen på nettsiden:** den lokale DeepSeek-modellfila står som «kjører lokalt» (kommer fra Kina, sender ingenting).
- **Samme design i hele vinduet:** «Om AI-skanneren» er et glassark som resten, revisjonsbryteren er samme bryter som Bruker/Admin, Mapper-kartet har myke fliser med fargestripe i stedet for flate fargeblokker, og tomt resultat viser en grønn sirkel med hake. Risikotallene står to og to på smal skjerm.

### Rettet

- **Live nettverk, fanen AI-agenter:** viser nå det Vakt ser (agenter, programmer de starter, kommandoer maskert). Før sto den alltid på «Vakt starter med første søk», fordi vinduet aldri tok vare på Vakt-dataene.

### Sikkerhet

- **Vinduet kjører bare sine egne skript:** CSP-en bruker en SHA-256-hash av hvert skript i stedet for `'unsafe-inline'`. Skulle tekst fra PC-en (filnavn, mappenavn, programnavn) ved en feil bli HTML, kan den ikke kjøre skript eller snakke med programmet.
- **WebView2:** vertsobjekter er slått av (`AreHostObjectsAllowed = false`); programmet bruker dem ikke.
- **Testverktøyet `--test-server`** følger ikke omdirigeringer fra lokale porter (som selve skanneren).
- **XSS-testen** i CI dekker nå også Live nettverk (alle faner og prosessdetaljer), Datagrunnlag (alle faner) og Mapper, kjører med samme CSP som programmet, og sjekker at CSP-en stopper innskutt skript.

### Fjernet

- Ubrukt kode: stiler og konstanter fra det gamle utseendet, og en ubrukt struktur i rålesingen av NTFS.

## [2.60.1] - 2026-11-29

Aldri utgitt som exe: utgivelsen v2.60.1 ble laget uten filer, og taggen er låst. Samme kode ble utgitt som 2.60.2, og endringene står der.

## [2.60.0] - 2026-11-29

### Endret

- **Nytt utseende etter Jørunds mal:** glass-skinne til venstre med Start, Søk og Resultat, toppbar med FindHiddenAI og valget Bruker/Admin, og en pustende søkeknapp midt på startskjermen.
- **Søket** viser en linje som fylles etter hvor langt søket har kommet, og sjekkene som går nå med hvor mye hver har lest.
- **Resultatet** viser store tall for hver risiko (trykk for å filtrere) og funnene som kort med navn, risiko, hva det er, hvor det ligger og hvor dataene går. Hele stien kan kopieres.
- **Detaljene** glir inn som et ark fra høyre (nedenfra på smal skjerm). Esc eller trykk utenfor lukker.
- **Admin** viser Nettverk, Datagrunnlag, sjekkene, Land/A–Å og tekniske linjer på kortene, og søker som administrator. Bruker viser bare det enkle. Programmet starter i Admin når det kjører som administrator.
- **Lys eller mørk velges med en bryter i toppbaren**, ikke av Windows. Starter lyst, valget lagres ikke.
- **Admin har Live nettverk, Mapper og Datagrunnlag** i samme stil: Live nettverk viser programmene som snakker med AI-tjenester nå, Mapper viser alle steder søket så med AI-funnene merket.
- All tekst minst 4,5:1 (WCAG AA) i begge temaer.

## [2.59.1] - 2026-11-24

### Endret

- **Store-utgaven:** tittellinjen viser «findhiddenai · AI-skanner», så navnet er det samme som i Start og i Microsoft Store. AISkanner.exe heter fortsatt «AI-skanner».
- **Store-pakken krever Windows 10 1903 eller nyere** (før: 1809). 1903 er første Windows med .NET Framework 4.8 innebygd, som programmet trenger. På 1809 kunne Store tilby en pakke som ikke starter.

### Sikkerhet

- **Byggeløypa stopper** hvis Store-pakken ber om noe annet enn runFullTrust (for eksempel internettilgang).

## [2.59.0] - 2026-11-23

### Lagt til

- **13 agenter fra Microsoft Defenders støtteliste** som manglet: DeepSeek Harness, Buzz (Block), Microsoft Scout, Cortex Code/CoCo (Snowflake), Droid (Factory), nanobot, Oh My Pi, QClaw (Tencent), ZeroClaw, Qwen Studio, ZCode, Gemini Code Assist og Foundry Toolkit (VS Code). Hver regel har kilde. Microsoft Scout, Qwen Studio og ZCode kjennes bare på navn, fordi installasjonsstien ikke er dokumentert. Flere Windows-stier er bare dokumentert for macOS/Linux og står som «ikke bekreftet» i kilden.
- **Utvidelser i alle VS Code-kopier:** i tillegg til VS Code, Cursor og Windsurf leses nå alle mapper %USERPROFILE%\.<navn>\extensions som har extensions.json (Kiro, Trae, Antigravity, VSCodium og nye kopier uten navneliste), og JetBrains-tillegg i %APPDATA%\JetBrains\<produkt>\plugins.
- **Ukjente AI-utvidelser i kodeeditoren:** en utvidelse uten regel sjekkes på pakkenavnene i package.json mot AI-pakkelista. Treff gir rødt «Ukjent AI-utvidelse». Bare pakkenavn leses.
- **LM Studio uten skjerm (llmster)** kjennes igjen som LM Studio.
- **Civitai** (nedlasting av bildemodeller) som AI-nettsted.

### Ikke tatt med

- LM Studio-porten 43411 fra Splunks blogg: står ikke i LM Studios egen dokumentasjon.

### Rettet

- **WSL1 blir søkt i:** skanneren så bare WSL2 (vmmem) som «kjører». Nå regnes også en kjørende WSL1-distribusjon (Linux-prosessen «init» uten Windows-fil). Skanneren starter fortsatt aldri Linux selv.
- **Testlaben:** WSL-punktet krever nå funnet «AI-modeller i Linux (WSL)», ikke bare at WSL er installert (det ga grønt uten at modellmappa ble funnet). Laben kjører nå ekte WSL2 (det WSL1-trinnet som feilet, er fjernet), holder Linux i gang under skannet og viser WSL-status i loggen.
- **Byggeløypa:** actions/download-artifact v7 (Node 24) i stedet for v6 (Node 20-advarsel).

## [2.58.0] - 2026-11-21

### Fjernet

- **NVD-oppslaget:** programmet sender ikke lenger produktnavn til NVD. Ingen nettverkskall ut, bare spørsmål til `127.0.0.1`. Valgene `--uten-nvd` og `--nvd` er borte.
- **Egne DNS-oppslag:** skanneren slår ikke lenger opp adressene til kjente AI-tjenester. IP-adressene hentes bare fra Windows' DNS-buffer. Null trafikk ut; MSIX-pakken ber ikke lenger om internettilgang. Ulempe: forbindelser nettleseren slår opp med sikker DNS (DoH) kjennes ikke igjen på navn.

### Rettet

- **Ekte navn på Windows-apper:** når pakken bare peker inn i resources.pri («ms-resource:»), slår Windows opp det ekte visningsnavnet (SHLoadIndirectString, bare lesing). Virker ikke for pakker som ikke er installert for brukeren; da brukes pakke-ID-en som før.
- **Programmer fra PC-produsenten deles opp:** mapper som Program Files\Lenovo samlet alt under ett navn. Nå får hvert program sitt ekte produktnavn fra et program signert av produsenten, og blir egen rad.
- **GGUF uten lesbart navn:** mangler navnet i modellfila eller er det uleselig, står det «navn ikke lesbart» med familie (bare når den er kjent fra innholdet) og en kort modell-ID, så ulike modeller ikke slås sammen. Filnavnet kan være endret og brukes ikke som navn.
- **Personvernerklæringen:** Store-navnet findhiddenai, ny dato og bunntekst.

Ikke testet på Windows: bygget og `--kontroll` i CI (virtuell Windows). resources.pri-oppslaget og Lenovo-delingen må bekreftes på en ekte PC.

## [2.57.0] - 2026-11-20

### Lagt til

- **Opphav på ukjente funn:** én fast linje med navn (eller «ukjent»), hvem som laget det (signatur eller filinfo), hvor fila er lastet ned fra (nedlastingsmerket), hvor data sendes (målte forbindelser med land) og SHA-256 av fila (høyst 256 MB), så IT kan slå den opp selv. Ingenting sendes ut.
- STYRING.md: regler, vedtak med dato og utgivelsesrutinen samlet på ett sted.

### Endret

- Byggejobben gjør releasen til «siste» først når exe-fila er lastet opp, så nedlastingsknappen på nettsiden aldri peker på en release uten fil.

### Ikke testet på Windows

- Opphav-linjen er kontrollert med --kontroll (Linux), ikke på Windows.

## [2.56.0] - 2026-11-20

### Lagt til

- **.NET-programmer med AI:** NuGet-pakker for AI (Semantic Kernel, Microsoft.Extensions.AI, Microsoft Agent Framework, Azure.AI.OpenAI, OpenAI, Anthropic.SDK, OllamaSharp, LLamaSharp, ONNX Runtime GenAI, AutoGen) i .csproj, packages.lock.json og packages.config, og som DLL med samme navn i programmer. Bare pakkenavn.
- **WMI-abonnementer:** kommandoer og skript Windows kjører ved en hendelse (root\subscription) sjekkes for AI-kall og agentflagg, som de andre oppstartsstedene. Kommandoen vises aldri.
- **Shimcache:** Windows' kompatibilitetsliste gir enda et spor etter AI-programmer, også slettede. Bare sti og tid; vises som «sett av Windows», ikke «kjørt».
- **PowerShell-historikk:** installasjon av kjente AI-verktøy (Ollama, Claude Code, Codex CLI, Gemini CLI, Copilot CLI, LM Studio og AI-pakker med pip/pipx/uv). Bare verktøyets navn vises, aldri kommandoen.
- **Conda-miljøer, Jupyter-kjerner, pipx og globale bun-pakker:** også når de ligger utenfor brukermappa. Bare pakkenavn.
- **Installasjonsfiler i Nedlastinger** for kjente AI-programmer, med signatur og nedlastingsmerke. Usignert = Mulig spor.

### Ikke testet på Windows

- Alt over er kontrollert med --kontroll og --selvtest (Linux). WMI, Shimcache fra registeret, PowerShell-historikk, Conda og Jupyter er ikke kjørt på Windows ennå.

## [2.55.1] - 2026-11-20

### Rettet

- Kjente AI-nettsteder (domenet står i den verifiserte lista, med bruk over terskelen) er nå «Sannsynlig» og telles igjen. I 2.54 og 2.55 ble de feil satt til «Mulig spor» når de bare var i én nettleser (Gemini, Grok, Mistral, Microsoft 365 Copilot, Copilot Studio m.fl.). Ukjente .ai-adresser er fortsatt Mulig spor.
- Gemini Nano i Chrome (modellfil i nettleserens egen modellmappe) er «Sannsynlig», ikke «Mulig spor».
- Mulig spor på kjente produkter heter «Ikke bekreftet» i oversikten, ikke «Ukjent AI-spor». «Ukjent» brukes bare når opphavet er ukjent.
- Program med AI-motor signert av en annen enn programmet (f.eks. Microsofts onnxruntime.dll i Lenovo) sa «Microsoft har lagt AI inn i programmet». Nå: «AI-motoren er signert av Microsoft; selve programmet er ikke signert av dem».
- Windows-apper uten lesbart visningsnavn vises ikke dobbelt («Clipchamp.Clipchamp» blir «Clipchamp»).
- Microsoft 365 Copilot-appen (m365copilot.exe) er egen rad, «Microsoft 365 Copilot (jobb)», atskilt fra forbruker-appen Microsoft Copilot.

### Ikke testet på Windows

- Alt over er kontrollert med --kontroll og --selvtest (Linux). Ikke kjørt på Windows før Jørunds test.

## [2.55.0] - 2026-11-20

### Lagt til (aktive agenter, M365 og møteopptak)
- MCP: «kalender og avtaler» og «styrer skjermen og programmer» som egne tilganger. E-post eller kalender pluss
  kommandoer, nettleser eller skjermstyring = rød «personlig agent».
- Personlig agent målt i nettverket: samme program koblet til både en AI-tjeneste og e-post eller kalender
  (Microsoft Graph/Outlook, Gmail, Google-kalender, IMAP/POP/SMTP) blir Sannsynlig og rødt. Bare adresse og port.
  E-postprogrammer fra Microsoft, Google og Mozilla regnes ikke.
- PowerShell, pwsh, wscript, cscript og mshta mot en AI-tjeneste er «ukjent skript», ikke «kjent utgiver». Oppstartsskript,
  PowerShell-profil og Run-nøkler som kaller en AI-tjeneste vises (bare fil og tjeneste).
- Agenter som styrer skjermen: UI-TARS Desktop (ByteDance), Agent S, Skyvern, Windows-Use; Windows-MCP i MCP-oppsett.
- Møte-AI: Fathom, Jamie, MeetGeek, Notta (program) og Tactiq, Bluedot, Fathom, MeetGeek, Notta (nettleser).
- Møteopptaker: program med mikrofon, kamera eller skjermopptak i Windows' personvernlogg og et AI-funn blir rødt.
  Mikrofon alene vises ikke.
- Blindsoner som alltid sies: møtebots og agenter i skyen (sjekkes i Teams- og M365-administrasjonen), og opptak av
  lyden PC-en spiller av.

- G3: Office med «stol på tilgang til VBA-prosjektmodellen» (AccessVBOM) gir advarsel på AI-agenter: de kan styre
  Word, Excel og Outlook gjennom makroer. Aldri et eget funn.
- G4: AutoHotkey-skript i oppstartsmappen sjekkes for agenter og AI-kall; AutoHotkey mot AI er «ukjent skript».
- G5: PowerShell-loggen (4104), bare når IT har slått på skriptblokklogging: skript som har kalt en AI-tjeneste. Bare
  tjenestenavn og tid; skriptteksten vises og lagres aldri.
- Ikke bygget: G1 (UI Automation) krever å lese modullista inne i andre programmer (minnetilgang), som reglene forbyr.
- G2: Windows' agentarbeidsområde vises som en linje i datagrunnlaget (på, av eller finnes ikke), og som blindsone når
  den er på. Microsoft bekrefter at agentene får egne kontoer, men ikke hva kontoene heter. Registerverdien
  (IsoEnvBroker\Enabled) er fra Elevenforum, så den gir aldri et funn. Testlaben kjører Windows Server, som ikke har funksjonen.

### Ikke testet på Windows
- Alt over er testet i `--kontroll` med falske nettbilder og falske personvernlogger, ikke på Windows. Testlaben
  har ikke e-post, mikrofon eller agenter som styrer skjermen.

## [2.54.1] - 2026-11-20

### Rettet
- Sikkerhetsjobben stoppet utgivelsen av 2.54.0: gitleaks reagerte på en falsk testnøkkel i testen for maskerte
  kommandoer etter sammenslåingen. Funnet er ført i `.gitleaksignore` (testdata, ingen ekte hemmelighet).
  2.54.0 ble aldri bygget som utgivelse; 2.54.1 har samme innhold.
- Kompilatoradvarsel (mulig null) i CSV-eksporten.
- Nettsiden (findhiddenai.com) beskriver det nye i 2.54: modeller for bilde, lyd og video kjent på innholdet, WSL, AI-pakker i prosjekter, deepfake, pakker med lignende navn, Vakt med lastet modell og maskert kommando, og bevisnivåene.

## [2.54.0] - 2026-11-20 (ikke utgitt, se 2.54.1)

### Testet på virtuell Windows (CI-testlaben, windows-latest)
- Bevisnivå i funnene for ekte Ollama, llama.cpp-server, llamafile, modeller (Kina, Russland, vestlige), Claude Code,
  Codex, Gemini CLI og Python-prosjekt: fasiten sjekker farge og nivå.
- Ren maskin: ingen bekreftede eller sannsynlige røde/gule funn og ingen ukjent AI.
- Avhengighetsfil uten miljø (requirements.txt med openai, torch bare i kommentar) gir Sannsynlig Python-prosjekt.
- Pakke med navn én bokstav unna en AI-pakke gir Mulig spor.

### Ikke testet på Windows (bare Linux med falske profiler i `--kontroll`)
- WSL innvendig (Python-miljøer, Claude Code og Gemini CLI i Linux), Vakt med modell i minnet, maskerte kommandoer
  i Vakt, nye AI-motorer på filnavn, nye produktregler, Poetry-miljøer i AppData, nye modellformater (PR 5) og
  multimodale typer (PR 6). Testlaben har ikke WSL2, LM Studio eller disse programmene.

### Lagt til (plan PR 5–13)
- Modellformater bekreftet på innholdet: Core ML, MindSpore, Paddle, TensorRT, TensorFlow SavedModel og Flax.
  Endelse alene er Mulig spor.
- Multimodal: SDXL, SD3, ControlNet, IP-Adapter og VAE kjennes igjen på tensornavn; familiene LLaVA, SAM, SigLIP,
  DINOv2, Florence-2, CLIP og Whisper; lyd-, video- og bildepakker (pyannote, speechbrain, demucs, audiocraft, vosk,
  whisperx, animatediff, ltx_video, insightface, gfpgan, realesrgan, controlnet_aux, open_clip, timm, mediapipe,
  paddleocr, easyocr, rembg).
- Avhengighetsfiler i prosjekter: requirements*.txt, pyproject.toml, Pipfile, poetry.lock, uv.lock, environment.yml
  og package.json. Bare pakkenavn leses (maks 1 MB, låsefiler 4 MB); kommentarer, versjoner og adresser leses ikke
  videre. Samme prosjekt som et miljø blir ett funn med fila som ekstra spor. Poetry-miljøer i AppData leses.
- WSL innvendig, bare når Linux allerede kjører: Python-miljøer (system, ~/.local og prosjekter med .venv/venv),
  MCP-oppsett og «godkjenn alt» for Claude Code og Gemini CLI.
- AI-motorer på filnavn: LiteRT/TensorFlow Lite, Vosk, stable-diffusion.cpp og TNN (Tencent).
- Produktregler: Sourcegraph Cody, Qodo Gen, Blackbox AI, Augment Code, Roo Code, RAGFlow, Langflow, Flowise og
  PrivateGPT; Copilot Studio som AI-nettsted.
- Mulig typosquatting: pakke med navn én bokstav unna en kjent AI-pakke (minst 7 tegn) er Mulig spor, aldri rød.
- Vakt: modellen som ligger i minnet hos Ollama (/api/ps), LM Studio (/api/v0/models) og llama.cpp (/v1/models),
  hvert 10. sekund, bare for servere som allerede kjører. Bare modellnavn, aldri samtaler.
- Vakt: maskert kommando bak «Vis kommando»: bare programnavn og kjente valg, alt annet ‹skjult›. Testet med falske
  nøkler, token og prompt i `--kontroll`. Lagres aldri.

### Ikke gjort (ingen verifisert kilde)
- Utgåtte versjoner (EOL) og kjente ondsinnede hasher: ingen verifisert offline-liste. Står som hull i kategori S.
- Podman, Dev Containers og VM-disker: vises ikke (kategori N er PARTIAL).

### Endret
- Testlab-fasiten godtar Sannsynlig for llama.cpp-serveren: mens en stor modell lastes, svarer den ikke ennå, og da er
  beviset programregel + lyttende port, ikke målt svar.

### Endret (bevisstandard, plan PR 1)
- Hvert funn har bevisnivå **Bekreftet / Sannsynlig / Spor**. Bare navn, sti, endelse, DNS eller kjøremotor gir
  «Mulig spor, ikke bekreftet»: egen liste, telles aldri, blir aldri rød. To stier er fortsatt Spor.
- Ukjent AI er rød bare når den er bekreftet eller sannsynlig AI. Ord som «ai» og «gpt» i navnet på en utvidelse
  eller nettleserbro gir bare Spor.
- Opphav for ukjent AI kommer bare fra bevis (signatur, filinfo, nedlastingsmerke) med kilden vist, ellers «Opphav ukjent».
- «Godkjenn alt» i agentoppsett og agent med farlige flagg i oppstart gir samme røde faresignal som en kjørende agent med flagg.
- NVD-teksten sier «nevnt i X CVE-er, ikke sjekket mot din versjon».
- Nye felt per funn: bevistype, lokal/sky/hybrid/ukjent og begrensning (skjerm, rapport, JSON, CSV).

### Lagt til (deepfake og stemmekloning, plan PR 4)
- Røde regler for FaceFusion, Deep-Live-Cam, roop, DeepFaceLab/DeepFaceLive, LivePortrait, Wav2Lip, SadTalker,
  RVC/Applio, GPT-SoVITS, XTTS/Coqui, OpenVoice, F5-TTS, Fish Speech og Chatterbox (programmer, mapper og Python-pakker).
  Faresignalet «Deepfake eller stemmekloning» blir stående rødt også når IT har godkjent verktøyet.
- Piper (tale fra tekst med ferdige stemmer) er gul: den kloner ikke stemmer.
- Installert AI-pakke i et Python- eller Node-miljø er Sannsynlig (mappa og pakkebehandlerens oppføring).
- Ikke lagt inn: kjennetegn på tensornavn for deepfake-modeller (ingen verifisert kilde).

### Lagt til (status per kategori, plan PR 3)
- Datagrunnlag, rapporten og revisjonsloggen viser status for hver av de 20 kategoriene A–T: SCANNED, PARTIAL,
  NOT_SCANNED, ACCESS_DENIED, TIME_LIMIT, UNSUPPORTED eller NOT_APPLICABLE, regnet ut av hva sjekkene fikk lest.
  Kjente hull i dekningen står ved kategorien, som da er PARTIAL.
- «Reglene er fra <dato>», og etter 90 dager en lenke til ny versjon (ingen oppslag på nett).

### Lagt til (regelkatalog, plan PR 2)
- Hver regel i `produkter`, `pythonPakker`, `nodePakker` og `dockerBilder` har id, bevistype, kilde, verifisert,
  falsk-positiv-merknad og en positiv og negativ test. `--kontroll` kjører testene mot den ekte matchingen.
- Python- og Node-pakkelistene og Docker-bildene er flyttet fra koden til `regler.json`, uten å endre hva de finner.
- Rapporten viser hver regelfil som ble brukt, med sti, SHA-256 og regelversjon.
- `--lisens` viser MIT-lisensen (CLI og AISkanner.exe).

### Fjernet
- Regelene «KoboldCpp» og «Fooocus» kunne aldri treffe (navnene tilhørte allerede «llama.cpp / KoboldCpp» og
  «Stable Diffusion / ComfyUI»). Katalogtesten fant dem.

### Lagt til (testlab, plan PR 0)
- Testlaben bygger og starter en ekte llamafile, prøver WSL1 og sammenligner med `tests/testlab/fasit.json`.
  Den blir rød når noe forventet mangler, har feil farge/nivå, eller når den rene maskinen gir et AI-funn.

### Endret
- GitHub-utgivelsen har bare `AISkanner.exe` (hele programmet) og `SHA256.txt`. Zip-fila og `CHANGELOG.md` er
  tatt bort; endringene står i teksten på utgivelsen.

### Lagt til
- Kodesignering klar: jobben `signering` sender `AISkanner.exe` til SignPath Foundation og sjekker at signaturen er
  gyldig før utgivelsen lages. Den slås på når prosjektet er godkjent hos SignPath. Til da er utgivelsen usignert.
- Versjonstagger (`vX.Y.Z`) lager en GitHub-utgivelse.
- `AISkanner.Cli --selvtest`: sju kontroller av risikologikken, blant annet at godkjentlista ikke kan lures med falske
  navn eller domener i filstier.
- Utviklerdokumentasjon: `CHANGELOG.md`, `SECURITY.md`, `CONTRIBUTING.md`, `docs/ARKITEKTUR.md` og
  `docs/REGELFILER.md`. `README.md`, `IT-INFO.md` og `CODE_SIGNING.md` er skrevet om og oppdatert.

## [2.53.1] - 2026-11-16

### Rettet

- **Microsofts egne apper som bruker Windows' egen AI** (Paint, Bilder, Notisblokk, Utklippsverktøy, Outlook, Xbox m.fl.) vises nå som
  ett grønt funn med alle appene i, i stedet for ett gult funn per app. Utgiveren er bekreftet av Windows (pakke-ID `8wekyb3d8bbwe`).
  Apper fra andre utgivere med `systemAIModels` er fortsatt gule, én per app. Funnet på første Windows-rapport fra 2.53.0.

## [2.53.0] - 2026-11-16

Tetter hullene i modellgjenkjenningen fra gjennomgangen 16. november. Ingen sjekker er tatt bort, og ingenting lagres.

### Lagt til
- **Hva modellen er laget for** (`modellFormaal` i `regler.json`, med kilde): angrepsmodeller (WhiteRabbitNeo,
  DeepHat, WormGPT/FraudGPT/KawaiiGPT-navn) blir røde med «Angrepsmodell:». Sensurfjernede modeller (abliterated,
  uncensored, Heretic, Dolphin) får advarselen «Sensurfri:». Sikkerhetsmodeller (Llama Guard, Prompt Guard,
  ShieldGemma, Granite Guardian, Qwen3Guard, Foundation-Sec, Llama-Primus) får en merknad. Kjent på navn,
  `general.finetune`, `general.tags` og modellkortets `tags`/`base_model`. Vektene kan ikke vise dette uten å laste modellen.
- **Angrepsverktøy med AI:** Python-pakkene `villager` og `pentestgpt` gjør prosjektet rødt. MCP-servere som HexStrike AI
  blir røde. Red team-verktøy (`garak`, `pyrit`, `deepteam`, `promptfoo`) får en merknad.
- **23 nye modellfamilier:** 21 kinesiske (XVERSE, Orion, CodeShell, openPangu, MiMo, Step, Nanbeige, SenseNova,
  CogVLM/CogVideoX, Skywork, Aquila, TeleChat, LongCat, Wan, Kolors, GTE, CosyVoice/SenseVoice/FunASR, PaddleOCR,
  Megrez, Youtu, JoyAI) og 2 russiske (Kandinsky, GigaAM). Nye arkitekturnavn for Qwen, DeepSeek, GLM, Kimi, Hunyuan,
  MiniMax, Ling og dots fra llama.cpp.
- **Ordforrådets navn** (`tokenizer.ggml.pre`) kjenner igjen familien også når arkitekturen er delt eller fila har nytt
  navn (`preTokenizer` i `regler.json`, fra llama.cpp). Ordlista får en ordforråds-ID (SHA-256), lik på alle PC-er.
- **Nye formater:** llamafile (modell og program i én .exe, også i hurtigsøket), modeller pakket i .zip (bare
  zip-katalogen leses), ONNX Runtime (.ort), ExecuTorch (.pte), ncnn (Tencent), OpenVINO i filgjennomgangen,
  PaddlePaddle (Baidu), MindSpore (Huawei), MNN (Alibaba), RKNN (Rockchip), Caffe, Core ML, NeMo og Darknet.
  ONNX og Keras kjennes igjen uten riktig endelse.
- **Små LoRA-tillegg** (.safetensors, .gguf og Ollama-lag over 1 MB) sjekkes. GGUF `general.type` viser LoRA-tillegg og
  bildedel (mmproj). Ollama-lag av typen adapter og projector får navn. Lag med systemprompt leses aldri.
- **Modeller med egen Python-kode** (`auto_map` i `config.json` eller `modeling_*.py` ved siden av) får «Kan kjøre skjult
  kode». Komprimering (GPTQ, AWQ, EXL2, MLX, `quant_method`) vises.
- **ModelScope og LM Studio** gir organisasjon og navn, så kinesiske modeller merkes også uten Hugging Face.
- **WSL:** Ollama som Linux-tjeneste (`/usr/share/ollama/.ollama/models`) og ModelScope. Modellene i WSL kjennes igjen
  på innholdet, med familie og land, når Linux kjører.
- **Windows-apper som bruker Windows' egen AI** (`systemAIModels` i AppxManifest, Phi Silica).
- Docker Model Runner (`docker/model-runner`, `ai/`-bilder), AI-motorene TensorRT, PaddlePaddle, MNN, ncnn og
  MindSpore Lite, flere Python-pakker (peft, unsloth, bitsandbytes, exllamav2, mlx_lm, optimum, openvino, ultralytics,
  sglang, tensorrt_llm, litellm m.fl.) og kinesiske pakker (`dashscope`, `zhipuai`, `qianfan`, `modelscope`,
  `paddle`, `mindspore`), som blir røde med «Laget av … i Kina».
- Hurtigsøket går gjennom modellmappene `.llama`, `.paddleocr`, `.paddlex`, `.insightface`, `.keras`, `.EasyOCR`,
  `.u2net`, `.tabby` og `.deepface`.
- Kontroll: nye sjekker for alt over (`--kontroll`).

### Ikke dekket
- Programmer som bygger llama.cpp eller candle rett inn i .exe uten egen DLL. Det krever at hele programfila leses.
- .7z og .rar (navnene er ofte komprimert).

## [2.52.12] - 2026-11-16

### Endret
- AI-modeller laget i et høyrisikoland (Kina, Russland, Iran, Nord-Korea) er røde, også når de bare ligger lokalt og
  også når IT har godkjent dem. Grunnen står som «Laget av … i …». Landet kommer fra modellfamilien i `regler.json`
  (med kilde), ikke fra gjetning.

## [2.52.11] - 2026-11-15

Fargen sier nå hvor farlig noe er, ikke bare om IT har godkjent det. Ingen sjekker er endret eller tatt bort.

### Endret
- Skygge-AI (ikke lagt inn av Windows, en signert leverandør eller IT) er ikke lenger alltid rød. Den er aldri
  grønn. Den er gul, eller rød når søket eller regelen sier rød (for eksempel en agent som kjører kommandoer, eller data
  til et høyrisikoland) eller når funnet har et rødt faresignal (åpen mot nettverket, forkledd, skjult, base64-kode).
  Grunnen står som «Ikke godkjent av IT …». Ukjent AI, farlige modellfiler og blokkert AI er fortsatt alltid røde.
- Leverandør-AI med bekreftet signatur er grønn uansett størrelse. Grensen på 500 MB for gul hadde ingen kilde.
- `hoyrisikoLand` har nå kilde (USAs liste over «foreign adversaries», 15 CFR 791.4), se `_hoyrisikoLand`.

### Fjernet
- Hviterussland (`BY`) fra `hoyrisikoLand`: ingen kilde.

## [2.52.10] - 2026-11-14

Klar for Microsoft Store. Ingen sjekker er endret eller tatt bort.

### Lagt til
- Microsoft Store-pakke (MSIX) av den samme `AISkanner.exe` (`msix/`). Byggeløypa (jobben `store`) lager pakken,
  sjekker den med Microsofts egen Windows App Certification Kit, installerer den og kjører lastetesten i den.
  Pakken som lastes opp i Partner Center er usignert; Microsoft signerer den.
- Personvernerklæring på findhiddenai.com/personvern.html (Store krever det for skrivebordsprogrammer).

### Rettet
- Når Windows stopper admin-starten av en annen grunn enn at brukeren sa nei, sier vinduet det, i stedet for
  «Admin ble ikke godkjent». I Store-utgaven peker meldingen til `AISkanner.exe` for admin-søket.

### Sikkerhet
- En signatur med tomt utgivernavn kunne krasje vurderingen av leverandør-AI (`SignertAvKjent`). Nå sjekkes lengden først.

## [2.52.9] - 2026-11-13

Eget ikon. Ingen sjekker er endret.

### Lagt til
- Ikon (radar) på `AISkanner.exe`, i vinduet og oppgavelinja, og som favicon på nettsiden og demosiden. Ikonet ligger i exe-fila
  i 16 til 256 piksler (`src/AISkanner/ikon.ico`, tegnet fra `docs/favicon.svg`).

## [2.52.8] - 2026-11-06

Fast rekkefølge i rapporten. Ingen sjekker er endret, og ingen funn eller spor er tatt bort.

### Endret
- Funnene står i fast rekkefølge innen rød, gul og grønn: kjente røde først, så ukjente (også røde), deretter navn og sted.
  Før kunne to funn med samme risiko og navn bytte plass mellom to søk.
- Sporene under hvert funn («Funnet her») står i fast rekkefølge: det som ligger på disken (program, fil, mappe,
  kommando) først, så resten etter type og sti. Siden søket går parallelt, kom de før i den rekkefølgen sjekkene ble
  ferdige, og «Lokasjon» i oversikten kunne derfor variere mellom to søk på samme PC.
- Har et funn flere enn 500 spor, er det alltid de 500 første i den faste rekkefølgen som blir vist, ikke de som tilfeldigvis ble funnet først.

## [2.52.7] - 2026-11-06

Raskere søk, med nøyaktig de samme sjekkene og de samme funnene. Ingenting er tatt bort.

### Endret
- Filgjennomgangene (filer og leverandør-AI i Program Files, ProgramData og AppData) bruker én felles kø av mapper.
  Før fikk hver toppmappe én tråd, så én stor mappe (som C:\Windows) holdt igjen hele søket mens de andre trådene
  sto ledige. Byggemaskinen kan ikke vise gevinsten pålitelig: disken der er en treg skydisk, og fullt søk varierte
  fra 466 til 593 sekunder mellom kjøringer med samme kode. Ikke målt på en vanlig PC ennå.
- Filhodet til en stor fil i leverandørmapper leses én gang, ikke to.
- Mappenavnet til hver fil hentes fra stien i stedet for et nytt mappeoppslag (to færre oppslag per fil).

### Lagt til
- `AISkanner.exe --ytelse [--fullt]` måler et helt søk uten vindu og skriver tiden per sjekk. Byggeløypa kjører det
  for vanlig og fullt søk på hver endring (jobben `ytelse`), så tregere søk blir synlig.
- `--selvtest` skriver hvilke kontroller som feilet.

## [2.52.6] - 2026-11-05

Rettet etter rapporten fra første kjøring av 2.52.5 på Windows (som administrator, Windows 11).

### Rettet
- Lenovo AI Now ble rød som skygge-AI selv om den er signert av Lenovo. AI-apper som er bekreftet med signatur fra en
  kjent leverandør (PC-produsenter, Microsoft, Adobe m.fl.) regnes nå som «Fra leverandør» og beholder risikoen fra
  regelen.
- En Lenovo-mappe med AI-modeller ble merket «Fra Microsoft» fordi den største exe-fila var en hjelpefil fra
  Microsoft. Nå teller leverandørens egen signatur når mappa har den.
- SRUM viste tidsrommet 2009–2096 og «ingen AI» selv om programnavnene ikke kunne leses. Tider før 2015 eller fram i
  tid regnes nå som feiltolkede poster, og uten programnavn står SRUM som «ikke bekreftet».
- «Først» kunne komme etter «sist» når filer var kopiert inn med en eldre endringsdato.
- Samme adresse kunne stå to ganger under «Adresse nå».
- Påstander uten belegg er tatt bort: utvidelser med AI-adresser i koden er ikke lenger «laget for å snakke med
  AI-tjenester», og Microsoft 365 Copilot er ikke lenger «dekket av bedriftens avtale» (det er ikke sjekket).

## [2.52.5] - 2026-11-05

Sikkerhetsgjennomgang av hele prosjektet: programmet, byggeløypa og nettsiden. Ikke testet med vindu på Windows ennå;
lastetesten i byggeløypa kjører exe-fila som administrator fra en mappe merket «fra Internett».

### Sikkerhet
- DLL-kapring fra nedlastingsmappa: Windows-biblioteker (winsqlite3, iphlpapi, dnsapi, wintrust m.fl.) lastes nå bare
  fra System32, også når .NET selv leter i programmappa. Før kunne en falsk `iphlpapi.dll` ved siden av
  `AISkanner.exe` i Nedlastinger bli kjørt.
- Programmet starter ikke hvis en DLL med samme navn som et av de innebygde bibliotekene ligger ved siden av det
  (.NET ville lastet den i stedet for den innebygde). Meldingen sier hvilke filer og hva man gjør.
- Bibliotekene lastes bare fra minnet. Reserveveien som lastet DLL-er og `WebView2Loader.dll` fra mappa ved siden av
  programmet (gamle zip-mapper) er fjernet.
- `WebView2Loader.dll` skrives som ny fil i en ny mappe med tilfeldig navn, sjekkes byte for byte og holdes låst mot
  endring og sletting til programmet lukkes. Før kunne et program som kjører som vanlig bruker bytte fila mellom
  skriving og lasting, og få den kjørt når AI-skanneren kjører som administrator.
- Regelfiler ved siden av programmet (`regler.json`, `godkjent-ai.txt`, `blokkert-ai.txt`, `ai-modeller.yar`) leses
  bare når programmet ligger utenfor brukerens profil, for eksempel under Program Files. I Nedlastinger, på
  skrivebordet eller i OneDrive brukes de innebygde, så en falsk `godkjent-ai.txt` ikke kan gjøre AI grønn.
- Nettsiden laster ikke lenger kode fra cdnjs (Markdown-leseren ligger i `docs/`), og begge sidene har
  Content-Security-Policy. Før kunne en endret fil hos cdnjs ha byttet ut nedlastingslenken.
- Byggeløypa: alle GitHub Actions er låst til commit, ingen innlogging blir liggende i arbeidsmappa, og inndata til
  testlaben kan ikke bli kode i skriptet.

### Lagt til
- Sikkerhetssjekker for hver PR og hver versjon (jobben `sikkerhet`): gitleaks på hele historikken, Semgrep (C#,
  arbeidsflyter, JavaScript/HTML, hemmeligheter) med fast regelversjon, kjente sårbarheter i alle biblioteker, og en
  XSS-test som sender HTML og skript i hvert tekstfelt til programvinduet. Feiler én, lages ingen utgivelse.

## [2.52.4] - 2026-11-04

### Endret
- Samme program som 2.52.2. Taggene `v2.52.2` og `v2.52.3` ble laget før endringene var i main, så de utgivelsene
  fikk ingen filer. 2.52.4 er den første utgivelsen med `AISkanner.exe` som én fil.
- Hjemmesiden: skjermbilde øverst tilpasset PC og mobil, live demo av programmets vindu med oppdiktede funn, og
  kontaktinfo nederst.

## [2.52.2] - 2026-11-04 (ikke utgitt)

### Endret
- Én fil: `AISkanner.exe` er hele programmet og kan lastes ned og kjøres alene, uten zip. Bibliotekene ligger inne
  i exe-fila og lastes fra minnet. Microsofts `WebView2Loader.dll` skrives til vindusmappa
  (`%LOCALAPPDATA%\AISkanner\Vindu-<pid>`), som slettes ved neste start. Zip-fila finnes fortsatt, med de valgfrie
  filene (`ai-modeller.yar`, `godkjent-ai.txt`, `Kontroller-alarmene.cmd`). Ikke testet med vindu på Windows ennå;
  lastetesten i byggeløypa kjører exe-fila alene fra en mappe merket «fra Internett».

## [2.52.1] - 2026-11-04

Funnet av testlaben: en ren Windows-maskin hos GitHub med ekte Ollama, llama.cpp og modeller fra Hugging Face.

### Lagt til
- Testlab (`.github/workflows/testlab.yml`): en ren Windows-maskin får ekte AI og mange ekte modeller installert, og
  skanneren måles mot fasit, med egne tabeller for kinesiske og russiske modeller og alle nye spor.

### Rettet
- Hugging Face-modeller ble ikke funnet når lageret bruker symlenker (Windows med utviklermodus eller administrator):
  `snapshots\<rev>\fil` peker til `blobs\<sha>`, og i nyere huggingface_hub videre til et felles `hub\blobs\xx\<sha>`.
  Nå følges kjeden under lenkens navn, så modellen får repo, filnavn og opphav, og blob-mappene telles ikke en gang til
  (før ble noen av dem vist som et sha-navn).
- BAAI-modellene (bge) fra Beijing ble ikke merket Kina. De kjennes nå på navnet, med kilde.
- Pythia (EleutherAI) ble kalt Allen AI fordi OLMo 1 bruker samme ordforråd (50 304). Ordforrådet teller nå som delt.
- Pickle skrevet med `BINUNICODE` i stedet for `SHORT_BINUNICODE` (samme `os.system`-kall) slapp gjennom YARA-regelen.
- Pickle i protokoll 0 og 1 (uten `0x80`-hode) med endelsen `.pkl`/`.pickle` ble aldri sjekket.

## [2.52.0] - 2026-11-04

### Lagt til
- **Kjent risiko** på hvert funn som svarer til en kjent risiko: OWASP Top 10 for LLM (2025), OWASP Top 10 for Agentic Applications (2026) og MITRE ATLAS. Vises som én linje øverst i funnet, med fullt navn når musa holdes over, og i rapporten. Merket kommer bare fra det funnet viser (advarslene og linjene med kilde), aldri fra navnet på produktet. ATLAS-ID-ene hentes fra angrepsreglene (ATR, SigmaHQ). Funn uten slikt grunnlag får ikke merke. Kilder: [OWASP LLM Top 10](https://genai.owasp.org/llm-top-10/), [OWASP Agentic Top 10](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/), [MITRE ATLAS](https://atlas.mitre.org/).
- Vakt viser OWASP-koden live ved siden av ATR- og ATLAS-kilden for hver hendelse.
- Kontroll «Kjent risiko»: riktige merker for kjente advarsler og Vakt-linjer, og ingen merker på vanlige funn.

### Endret
- Om-teksten sier at funnene viser OWASP og ATLAS, og har en ny del «Det ingen PC kan se» (kryptert innhold, skyen, forgiftede vekter, tillit mellom agenter og mennesker).

## [2.51.0] - 2026-11-04

### Lagt til
- Russiske AI-modeller kjennes igjen, også når de er bygget på Qwen, Llama eller DeepSeek. Hver regel har offentlige
  kilder i `regler.json` (felt `kilde`), og kilden vises i detaljene til funnet. Modellen får merknaden
  «Laget av … i Russland», som kinesiske modeller får for Kina.
  - På innholdet, også når fila er omdøpt og navnet mangler (arkitektur + ordforråd fra modellens egen `config.json`):
    YandexGPT = Llama-arkitektur med ordforråd 129 024 (yandex/YandexGPT-5-Lite-8B-instruct og -pretrain).
    GigaChat = DeepSeek-arkitektur med ordforråd 128 256 (ai-sage/GigaChat3.1-10B-A1.8B, ai-sage/GigaChat-20B-A3B).
    DeepSeek selv bruker 129 280 eller 102 400, så DeepSeek og Llama 3 gjenkjennes som før.
  - På navn og Hugging Face-organisasjon (filnavn, GGUF `general.name`/`general.organization`/`general.base_model`,
    Hugging Face-lagerets mappenavn og Ollama-manifester): GigaChat (ai-sage, Sber), Sber AI (ai-forever og gammelt
    navn sberbank-ai: ruGPT, FRED-T5, ruBERT), T-lite/T-pro (t-tech, T-Bank), Cotype (MTSAIR, MTS/MWS AI),
    Vikhr (ITMO/HSE), RuAdapt (MGU).
- Ny regelegenskap `kreverVokab`: arkitekturen teller bare sammen med ordforrådet, for familier som låner en annen
  families arkitektur.
- `--kontroll` prøver at omdøpte YandexGPT- og GigaChat-filer kjennes igjen på innholdet, at DeepSeek, Llama 3 og
  Qwen ikke påvirkes, og at hver russisk familie har en kilde.

### Endret
- Saiga (IlyaGusev) vises som russiskspråklig modell, men merkes ikke Russland: ingen kilde oppgir opphavsland
  eller organisasjon.

### Ikke bekreftet
- T-pro 2.0 (ordforråd 151 668) og RuAdapt (145 152) har eget ordforråd, men det er ikke vist at ingen andre modeller
  bruker samme størrelse. De kjennes derfor bare igjen på navn og organisasjon, ikke på innholdet alene.
- Antall ord i GGUF-filer forutsetter at fila er laget med llama.cpp sitt vanlige konverteringsverktøy, som fyller
  opp til `vocab_size`. Prøves i testlaben.

## [2.50.0] - 2026-11-04

### Lagt til
- Fire spor Windows fører av seg selv, uten administrator og uten at noe må slås på (`Kildespor.cs`). Bare programmer en AI-regel kjenner igjen blir funn; resten telles og vises aldri.
  - **Nedlastingsmerke** (`Zone.Identifier`) på AI-modellfiler: hvor modellen ble lastet ned fra og siden som lenket til den. Alt etter `?` og `#` fjernes, fordi nedlastingslenker ofte har signaturer der. IP-adresse uten domenenavn eller ukryptert `http` gir advarsel. Kilde: [Digital Detective](https://www.digital-detective.net/forensic-analysis-of-zone-identifier-stream/), [Wikipedia: Mark of the Web](https://en.wikipedia.org/wiki/Mark_of_the_Web).
  - **Personvernloggen** for mikrofon, kamera og skjermopptak (`CapabilityAccessManager\ConsentStore`, HKCU og HKLM): når et AI-program sist brukte dem, eller at det bruker dem nå. Skjermopptak gir advarsel. Avslører møteopptakere og agenter som ser på skjermen. Kilde: [Velociraptor Windows.Registry.CapabilityAccessManager](https://docs.velociraptor.app/exchange/artifacts/pages/windows.registry.capabilityaccessmanager).
  - **UserAssist**: AI-programmer startet fra Start, oppgavelinjen eller Utforsker, med antall og siste gang. Står igjen etter avinstallering. Kilde: [winreg-artifacts userassist.rs](https://docs.rs/winreg-artifacts/0.2.2/src/winreg_artifacts/userassist.rs.html).
  - **Installasjonsloggen** (Windows Installer 1033 og 1034, siste 12 måneder): AI-programmer installert og fjernet, med versjon og utgiver. Fanger AI som er prøvd og slettet. Kilde: [Microsoft: Event Logging (Windows Installer)](https://learn.microsoft.com/en-us/windows/win32/msi/event-logging).
- Fire nye knapper under «Sjekket»: Nedlastingskilde, Mikrofon/kamera/skjerm, UserAssist og Installasjonslogg. Hver viser linjene funnet bygger på, eller hva som ble lest.
- Kontroll «Windows' egne spor»: tolkingen av alle fire kildene prøves med lagde eksempler, og vanlige programmer (Notisblokk, Bilder) skal ikke treffe.

### Endret
- Hendelsesloggleseren leser også felt uten navn og hendelses-ID, slik eldre logger som MsiInstaller skriver dem.

## [2.49.0] - 2026-11-02

### Lagt til
- AI-modeller som nettsider kjører i nettleseren med WebGPU eller WebAssembly (WebLLM, Transformers.js/ONNX Runtime Web, MediaPipe/LiteRT, llama.cpp/wllama). Før så skanneren bare at nettstedet var besøkt. Nå finnes modellfilene i Chromiums Cache Storage (også lagringsbøttene i `WebStorage`), IndexedDB-blobber og File System, og i Firefox' `storage\default`. Funnet viser nettstedet, modellen (f.eks. `huggingface.co/mlc-ai/…-MLC`), biblioteket, størrelsen og når den ble lagret, og er alltid rødt (skygge-AI). Mens søket går måles om nettleseren bruker GPU til beregning; hvilken fane kan ikke ses, så det står som ikke bekreftet.
- «AI i nettsider» under «Sjekket», og ny sjekk med egen fremdrift.
- Kontrollspor: WebLLM-modell i Cache Storage, GGUF i IndexedDB, og en vanlig video i cachen som ikke skal tas med.

## [2.48.1] - 2026-11-02

### Rettet
- SRUM stoppet med «Ugyldige tegn i banen» når id-tabellen hadde appnavn med tegn Windows ikke godtar i stier. Slike navn sjekkes nå uten stifunksjonene, og én dårlig post stopper ikke resten.

### Endret
- «Lyttende AI-porter» uten funn viser hvor mange porter som ble lest og hvilke standardporter som sjekkes.
- «GPU/NPU» viser skjermkort og NPU Windows kjenner (navn, leverandør, driverversjon) og sier rett ut når bruken ikke ble målt.

## [2.48.0] - 2026-11-02

### Lagt til
- Knappene under «Sjekket» i Funn kan trykkes. Det sjekken bygger på vises under: hver tjeneste og driver endret siste 7 dager (tid, navn, firma, programsti), AI-programmer over UDP med adresser, lyttende AI-porter, SRUM-status og AI-programmenes nettbruk, BIOS-linjen, Docker, WSL og GPU. Kommandolinjer vises aldri.

### Rettet
- SRUM: alle feil ved åpning og lesing av databasen gir nå grunnen (feiltype, Windows-feilkode og melding) i «Sjekket» og i rapporten. Før kunne en uventet feil gi bare «ikke lest».

## [2.47.2] - 2026-11-02

### Rettet
- Vakt leste programbildet fra feil sted i prosesshendelsene på nyere Windows (versjon 3 har flere felt foran). Programbildet finnes nå ved å lete etter «\Device\», og forelderen tas fra Windows' prosessliste. Uten dette kjente Vakt ikke igjen noen AI-agent som startet etter at den var slått på (vakttesten i CI fant feilen).

## [2.47.1] - 2026-11-02

### Endret
- Windows-historikk: regelen for et program slås opp én gang, ikke for hver hendelse i Security-loggen (hendelseslogger brukte opptil fristen på 30 s i fullt søk).

### Rettet
- CoPilotLibraryBroker (Windows App SDK) var fortsatt rødt: Windows-filer i SystemApps og WinSxS er katalogsignert og har verken utgiver i filinfo eller innebygd signatur. Uten utgiver regnes de nå som del av Windows (mappene kan bare Windows selv skrive i).
- Vakttesten venter på at Vakt er klar og skriver hvor mange hendelser den fikk per kilde.

## [2.47.0] - 2026-11-02

### Lagt til
- `AISkanner.Cli --vakttest` og et CI-steg som starter en falsk AI-agent (kopi av cmd.exe i en Claude Code-lignende sti). Vakt må se at den åpner en falsk nøkkelfil, kjører kodet PowerShell og slår opp en uttakstjeneste, ellers stopper bygget.
- Rapporten viser tid per sjekk i millisekunder, og Windows-historikken delt opp (Prefetch, BAM, Amcache, hendelseslogger, brannmurlogg, fastvare, SRUM), så neste rapport viser hvor tiden går.

## [2.46.2] - 2026-11-02

### Endret
- `CHANGELOG.md` (alle endringer siden v0.1) ligger nå i zip-fila ved siden av programmet.

## [2.46.1] - 2026-11-02

### Rettet
- Lagrede installasjonsfiler i Windows\Installer (for eksempel Adobe Acrobat sin oppdateringskopi) ble rødt som installert AI. Nå grønt «Lagret installasjonsfil fra …».
- Funn fra Windows (for eksempel Microsoft Copilot) sto som «Skygge-AI» i oversikten. Nå «Fra Windows».

## [2.46.0] - 2026-11-02

### Rettet
- «AI-motorer i Windows' egne filer» ble rød fordi kategorien ble regnet som skygge-AI. Nå «Fra Windows» og grønn.
- Windows-programmer uten filinfo (for eksempel CoPilotLibraryBroker i SystemApps og WinSxS) ble «ukjent program». Utgiveren leses nå fra signaturen når filinfo mangler.
- Intel OpenVINO-motoren for Windows ML (WindowsWorkload) ble kalt «Phi Silica». Nå eget navn: «Windows ML-akselerasjon fra maskinvareleverandøren».

## [2.45.0] - 2026-11-02

### Endret
- Fremdriften under søket viser alle sjekkene, ikke bare filer: hvor mange som er ferdige, og sjekkene som går nå (register, prosesser, Windows-historikk, nettlesere, nettverk, filer m.fl.) med det hver har lest så langt. Tallene er de samme som i Datagrunnlag. Gjelder både hurtigsøk og fullt søk.

## [2.44.0] - 2026-11-02

### Endret
- Datagrunnlag lages i bakgrunnen så snart resultatet er klart, og én gang per resultat og språk. Fanen åpnes straks i stedet for å bygge alt på nytt (og på UI-tråden) hver gang.
- Vakt startes i bakgrunnen, så søket ikke venter på den.
- `AISkanner.Cli --datagrunnlag` skriver tid og størrelse.

### Fjernet
- Ubrukte felt i `regler.json` (`modellfilEndelser`, `innebygdMappeOrd`, `brukerdata`) og en ubrukt konstant.

### Sikkerhet
- «Vis i Utforsker» godtar bare hele, lokale stier: ikke nettverksstier (som kunne sende Windows-innlogging til en annen maskin) og ikke anførselstegn (ekstra argumenter til Utforsker).
- Regf-leseren (Amcache) prøvd med tilfeldige og ødelagte filer uten krasj eller heng.

## [2.43.0] - 2026-11-02

### Lagt til
- «Om»-knapp på startskjermen og i resultatet: hva skanneren er bygget på, hvordan den finner AI, regelsett og data med kilder (YARA, ATR, SigmaHQ, MITRE ATLAS, OWASP, DB-IP, ip-location-db, NVD) og personvern. Statisk, virker uten nett.

### Rettet
- AI-motorer i Windows' egne filer (WinSxS, System32, DriverStore, SystemApps) ble vist som røde «ukjente programmer», hver for seg. Nå ett grønt funn «AI-motorer i Windows' egne filer» med alle mappene, når programmet er fra Microsoft eller mappa ikke har noe program.
- En mappe med AI-motor uten program fikk et oppdiktet programnavn (mappenavn + .exe). Nå vises mappa slik den er.

## [2.42.0] - 2026-11-02

### Lagt til
- **Vakt** (Nettverk → AI-agenter): følger AI-agentene live fra første søk til vinduet lukkes, med programmene de starter. Som administrator med Windows' egne hendelser (prosesser, filåpninger, TCP, DNS), ellers prosesslista hvert halve sekund. Ser når agenten eller noe den startet lager autostart eller bruker, kjører skjult/kodet PowerShell, laster ned med Windows-verktøy, henter passordlageret, sletter spor, sletter alt, sender filer ut, kobler et skall til nettet, åpner hemmelighetsfiler (SSH, AWS, nettleserinnlogging, lommebøker), slår opp uttakstjenester, kobler til IP-adresser uten navn, starter svært mange programmer, eller endrer agentoppsett og instruksjonsfiler. Røde hendelser blir funn med regel (ATR, SigmaHQ, MITRE ATLAS), program, PID og tid. Kommandolinjen leses bare mens programmet kjører, sammenlignes og kastes; bare navn på programmer, filer og adresser vises, aldri innhold. Ingenting lagres.
- Mønstre fra ATR i ferdigheter og instruksjonsfiler (skjulte beskjeder i HTML-kommentarer, ber agenten sende data eller skjule noe, skriver seg inn i agentoppsett, kryptomining, leser hemmeligheter og sender, skall mot nettet, nedlasting fra IP-adresse). Hver regel viser ATR- og ATLAS-ID som kilde.
- YARA: pickle-filer (modeller) som laster farlige Python-moduler, i protokoll 0–4 og i zip/npy.
- AI-verktøy med kjent sikkerhetshull (mcp-remote, MCP Inspector, MCP filesystem, Figma MCP, Claude Code, FastMCP), med CVE/GHSA og rettet versjon. Ondsinnede npm-pakker og Shai-Hulud 2.0-filer i node_modules.
- AI-trafikk sendt til en annen vert (`*_BASE_URL` i miljø, Claude Code og Codex), AGENTS.md/CLAUDE.md i Nedlastinger, `npx skills add` fra hendelsesloggen.
- Nye agenter: Warp, Hermes Agent, Foundry Local, OpenClaw, Google Antigravity. Nye skills-mapper (.agents, .gemini, Antigravity, Warp, Hermes), Gemini i Chrome, Windows' egne MCP-koblinger (ODR, ikke bekreftet på Windows 26H2).

### Rettet
- Regler med `\` i stien traff aldri (blant annet Kiro).

## [2.41.0] - 2026-10-30

### Lagt til
- Nettverk → Datagrunnlag: hver kilde kan trykkes på og viser radene bak tallet: program og PID, adresse og port, navn fra DNS-bufferen, land, eier (OSINT), lokal adresse, mengde og tid. Gjelder andre forbindelser, TCP-tabellen, lyttende porter, UDP-tabellen, UDP-trafikk, DNS-bufferen og datamengde. Sider i stedet for rulling.
- Nettlesernes vanlige surfing telles per nettleser, men adressene vises ikke; i DNS-bufferen vises bare AI-navn. Ingenting lagres, ikke noe innhold.

## [2.40.0] - 2026-10-30

### Lagt til
- Nettverk: UDP i sanntid per program fra Windows' egne nettverkshendelser (Microsoft-Windows-Kernel-Network, krever administrator): adresse, port og mengde for QUIC/HTTP/3 (443), STUN/TURN for WebRTC (3478), DNS (53), DNS over QUIC (853), RoCEv2 (4791) og høye porter. QUIC til AI-tjenester vises som egne rader. Aldri innhold, ingen fil, ingen driver; økten stoppes når visningen lukkes.
- Nettverk: fanen «Lyttende AI-porter» (Ollama 11434, LM Studio 1234, Gradio 7860, vLLM/Triton 8000–8002, llama.cpp/Open WebUI 8080/3000, Text Generation WebUI 5000, Jupyter 8888, TensorFlow Serving 8500/8501, PyTorch 29500, UDP 4791). Rødt når porten lytter på 0.0.0.0 eller :: og kan nås fra andre maskiner. Vanlige porter vises bare for AI-programmer og tolkere.
- Nettverk: DNS over HTTPS og DNS over TLS mot kjente DNS-servere kjennes igjen (forklarer forbindelser uten navn i DNS-bufferen).
- Nettverk: fanen «Datagrunnlag» med hver kilde, antall og utfall: TCP-tabellen, lyttende porter, UDP-tabellen, UDP-hendelser, DNS-bufferen, datamengde, og det som aldri leses (navnet i TLS krever pakkefangst; innhold av personvern).
- Kontroll og CI-lastetest for UDP-hendelsene (testdatagram til TEST-NET-1 skal sees med riktig program og port).
- Funn: stripe «Sjekket» øverst med resultatet av hver sjekk som før bare sto i rapporten: BIOS (WPBT), tjenester endret siste 7 dager, SRUM, UDP/QUIC, lyttende AI-porter, Docker, WSL og GPU/NPU. «Ingen» når sjekken ikke fant noe, tom ring når den ikke kunne kjøres (med grunn). Samme linje i rapporten.
- Søket (som administrator) leser også UDP i lyttevinduet: AI-tjenester nådd over QUIC/HTTP/3 blir funn, og hver adresse viser protokollen (TCP eller UDP · QUIC).
- Lyttende AI-porter blir detalj på funnet for programmet; åpen mot nettet (0.0.0.0 eller ::) blir advarsel.

### Rettet
- Mapper som er lenker (AppData\Local\Programdata pekte inn i seg selv) følges ikke lenger i leverandørsjekken; de samme filene ble telt opptil tre ganger.
- Kopier av Chrome/Edge-modeller i en mappe med et annet program ble regnet som det programmets AI (GitHub Desktop). De er nå et eget funn, «Kopi av nettleserens AI-modeller» (Middels, ikke Ukjent).
- SRUM: når nettbrukstabellens rotside i fila ikke er skrevet ferdig (Windows har databasen åpen), leses tabellens sider én og én; like poster telles én gang (AutoIncId).

## [2.39.0] - 2026-10-30

### Endret
- Datagrunnlag: nye navn som sier hva hver del betyr: «Sjekket for AI», «Sjekket – finnes ikke», «Sjekket av en annen sjekk», «Utelatt etter regel» og «Kunne ikke leses: <grunn>». Dekning i prosent i Oversikt og i rapporten.
- «Aldri åpnet» heter nå «Aldri lest – personvern (ikke et hull i søket)».
- Beskyttede Windows-prosesser (lsass, csrss, Defender m.fl.) står ikke lenger som hoppet over: programstien hentes fra Windows' prosessliste uten at prosessen åpnes.
- A–Å står nå i risikoraden ved siden av Land.
- Kopier av Chrome/Edge sine innebygde AI-modeller utenfor nettleserens mappe (f.eks. AppData\Programdata\Google\Chrome) vises som «Kopi av nettleserens AI-modeller» (Middels), ikke som ukjent program.

### Lagt til
- SRUM: når nettbrukstabellen gir 0 poster, beskriver rapporten rotsiden (flagg, eier, tom side i fila).

## [2.38.0] - 2026-10-30

### Lagt til

- Hver rad i lista viser hva funnet er knyttet til: målt IP med eier (OSINT), ellers tjenestens adresse nå med eier, merket «ikke sett». For Høy og Ukjent uten noen adresse vises denne PC-ens IP og MAC.
- Rapporten viser denne PC-ens IP og MAC, og «Adresse nå» per funn uten tilkobling.
- Rader viser når funnet sist ble sett eller brukt. Tidspunktet søket ble kjørt, står over lista.
- «A–Å»-knapp ved siden av Funn, Nettverk og Datagrunnlag.
- SRUM-linja viser hvor mange poster som ble lest, og kolonnene når rader ikke kan tolkes. Tider lagret som FILETIME leses også.

## [2.37.1] - 2026-10-30

### Endret

- SRUM-linja (hva som ble lest fra Windows' ressursbruk) står øverst i rapporten.

## [2.37.0] - 2026-10-30

### Lagt til

- IP-eier (ASN og firma) for hver IP: i funnene, i rapporten, i DNS-funnene og live i Nettverk. Dataene (DB-IP og RouteViews, CC BY 4.0) ligger i programmet, så ingen IP sendes ut. Eier er merket «OSINT»: registrerte data, ikke målt. Rapporten sier hva som er målt og hva som er eierdata.

### Endret

- «Sorter»-menyen er fjernet. «Land» er et eget valg på linja med Høy, Ukjent, Middels og Lav, og grupperer funnene etter land. Valgene A–Å og Type AI er borte.

## [2.36.2] - 2026-10-30

### Endret

- «Sorter» er en egen meny i stedet for Windows' nedtrekksliste, med appens farger i lys og mørk modus og hake på valget. Piltaster, Enter og Esc virker.

## [2.36.1] - 2026-10-30

### Endret

- Nedtrekkslista «Sorter» følger mørk og lys modus: mørk liste med lesbar tekst i mørk modus, valgt linje i blått.

## [2.36.0] - 2026-10-30

### Lagt til

- SRUM: Windows' egen telling av nettbruk per program (System32\sru\SRUDB.dat) leses som administrator med en egen ESE-leser, bare lesing og uten kopi. AI-programmer får «Brukt før» med sendt og mottatt mengde siste 30 dager og tidsrommet. Nettlesere og AI-skanneren selv telles ikke.

## [2.35.0] - 2026-10-30

### Lagt til

- Kortlivede prosesser: mens søket lytter, leses prosesslista hvert halve sekund. Programmer som starter og stopper i den tiden, sjekkes med de samme reglene (tolkere med kommandolinja i minnet når IT tillater det). Detaljen viser tidsrommet og PID.

### Endret

- Svake spor etter samme ukjente program (DNS-hendelse, tilkobling, AI-biblioteker, modeller i mappa) blir ett funn. Hvert spor står fortsatt under «Funnet her», og flere uavhengige spor gir høyere treffsikkerhet.

## [2.34.0] - 2026-10-30

### Endret

- Et DNS-oppslag alene er ikke bruk. Navn fra Windows' DNS-buffer og DNS-loggen gir status «Bare slått opp» med lav treffsikkerhet, ikke «Brukt før». Bruk kommer bare fra nettleserhistorikk, programstart eller en tilkobling som er sett.
- Hvert DNS-funn viser kilden (DNS-bufferen eller DNS-loggen), IP-adressen navnet pekte på, og hvilket program som slo opp når det kan bevises. Ellers står det at programmet er ukjent.
- Land fra leverandøren uten tilkobling sett under søket vises dempet, uten pil og uten rødt.
- «AI-tjenester kontaktet nylig» heter nå «AI-tjenester slått opp på PC-en».
- En ProgramData-mappe inne i AppData regnes som samlemappe, så modellfiler i én undermappe ikke tilskrives et program i en annen.

### Lagt til

- Versjonsnummeret står øverst i rapporten.
- DNS-loggen (hendelse 3008) kobles til programmet via PID og programstartene (4688 og Sysmon 1).
- Fastvare: WPBT-tabellen i BIOS leses (bare lesing). Rapporten viser om BIOS ber Windows starte et program (wpbbin.exe), med fil, signatur, SHA-256 og om en AI-regel traff.
- Tjenester og drivere endret siste 7 dager, med firma, sjekket mot AI-reglene.
- Regler for Lenovo AI Now og HP AI Companion.
- Kildesjekk i --kontroll og i lastetesten i CI: et funn uten kilde, eller et funn som bygger på skannerens egen aktivitet, gir feil.

## [2.33.0] - 2026-10-29

Ikke testet på Windows utover lastetesten i byggeløypa.

### Lagt til
- **GPU/NPU-bruk:** for prosesser som er AI-funn måles beregning på skjermkort og NPU (Windows' ytelsestellere
  «GPU Engine», Compute og Cuda) over ett sekund, per PID.
- Lastetesten i byggeløypa kjører nå også et helt søk i .NET Framework 4.8 på Windows, og stopper hvis en sjekk
  krasjer.

## [2.32.0] - 2026-10-29

Ikke testet på Windows utover lastetesten i byggeløypa.

### Lagt til
- **Docker:** når Docker-motoren allerede kjører, spørres dens eget API (`\\.\pipe\docker_engine`, bare `GET`)
  om bilder og beholdere. AI-bilder (Ollama, vLLM, Open WebUI, LocalAI, llama.cpp, Triton, NIM, Qdrant, Chroma m.fl.)
  vises med størrelse og om beholderen kjører, og åpne porter mot nettverket (0.0.0.0) gir en advarsel. Docker
  startes aldri, og `~/.docker/config.json` (innlogginger) åpnes aldri.
- **WSL:** når Linux allerede kjører, leses modellmappene for Ollama, Hugging Face og LM Studio i hjemmemappene.
  Kjører den ikke, står det i blindsonene; søket starter aldri Linux.
- **AI-adresser i utvidelsenes kode:** adressene til AI-tjenestene i regelfila søkes i utvidelsens JavaScript (maks
  4 MB per utvidelse, 12 MB i fullt søk). Det viser at utvidelsen er laget for å snakke med tjenesten, ikke at den har
  sendt noe. Ukjente utvidelser med slike adresser blir røde.

## [2.31.0] - 2026-10-29

Ikke testet på Windows utover lastetesten i byggeløypa.

### Rettet
- **Falske funn fra DNS-bufferen.** Skanneren slo selv opp adressene til alle kjente AI-tjenester (for å kjenne
  igjen nettleserens egne oppslag), og oppslagene havnet i Windows' DNS-buffer. Den samme bufferen ble så lest som
  «Windows har nylig slått opp», så AI-tjenester PC-en aldri hadde brukt, også i Kina, ble meldt som brukt. Nå går
  skannerens egne oppslag rett til DNS-serveren (`EgenDns`, UDP) og havner ikke i bufferen. Står de fleste kjente
  AI-navnene i bufferen samtidig (rester etter en eldre versjon), brukes ikke bufferen som bevis i det søket, og
  rapporten sier det. Kjør `ipconfig /flushdns` etter oppdatering.

### Lagt til
- **Sortering** i funnlista: Risiko, Land, A–Å og Type AI. Hvert funn står i én gruppe, og gruppene summerer til lista.
- **Grunnlag for hvert land:** «sett i forbindelse under søket» eller «land fra leverandør, ingen tilkobling sett».
  For forbindelser som ble sett: kilde-IP (lokal adresse), mål-IP, program (full sti og PID) og mappe. Vises i lista
  (sortert etter land), i detaljen og i rapporten.
- **Brannmurloggen** (`pfirewall.log`, hvis slått på, siste 16 MB): forbindelser til adressene AI-tjenester har nå,
  med tid, PID når loggen har den, og QUIC/HTTP3 (UDP 443) for seg. Middels sikkert, fordi skyadresser deles.

## [2.30.0] - 2026-10-29

Ikke testet på Windows utover lastetesten i byggeløypa.

### Lagt til
- **Office-tillegg med AI:** COM-tillegg i Word, Excel, Outlook, PowerPoint, OneNote, Project og Visio (HKCU og HKLM,
  også 32-bit) og nettbaserte tillegg i `%LOCALAPPDATA%\Microsoft\Office\16.0\Wef`. Kjent AI får regelens navn;
  ukjent med AI-ord i navnet blir rødt «Ukjent AI-spor». Viser om tillegget lastes når Office starter.
- **Vektordatabaser** (Chroma, FAISS, LanceDB, Qdrant, LlamaIndex, USearch) som filgjennomgangen finner: mappe,
  størrelse og sist endret. Innholdet leses aldri.
- **Regneark (CSV)** ved lagring: én rad per funn med samme kolonner som tabellen, semikolon og UTF-8 for Excel.
  Celler som starter med `=`, `+`, `-` eller `@` får en `'` foran. Også `AISkanner.Cli --csv`.

### Rettet
- **Ingen vindu i bakgrunnen når søket starter som administrator.** Før lukket det gamle vinduet seg straks, og det
  nye kom ofte bak andre vinduer. Nå åpnes det nye vinduet på samme plass og i samme størrelse, legger seg foran,
  og det gamle lukkes først når det nye vises. Sier brukeren nei til administrator, blir det gamle stående.
- Byggeløypa stopper hvis koden starter andre prosesser enn de to brukeren klikker for (administrator og «Vis i mappe»).

## [2.29.0] - 2026-10-29

Ikke testet på Windows utover lastetesten i byggeløypa.

### Lagt til
- **Andre brukeres register (admin).** `NTUSER.DAT` for profiler som ikke er logget inn leses rett fra disken og
  tolkes i minnet: `Run`/`RunOnce`, `Uninstall` og navn på miljøvariabler for AI-nøkler. Aldri verdiene.
- **Tilgangskart for MCP-servere.** Hver server får «tilgang: …» (filer, skall, nettleser, nett, database, e-post,
  sky, kode-repo m.fl.), tolket fra navn og kommando, og hvert program får en samlet linje.
- **Flere MCP-oppsett:** Visual Studio (`%USERPROFILE%\.mcp.json`), Zed (`context_servers`) og Continue
  (`.continue\config.json`, også lister med `transport`). `config.json` åpnes bare i `.continue`-mappa.
- **`.env`-filer:** navnene på AI-nøkler som har en verdi, samlet i funnet «AI-nøkler lagret på PC-en». Verdiene
  sjekkes bare for om de er tomme og kastes. `.example`, `.sample` og `.template` hoppes over.
- **Ollama: modeller lastet i minnet nå** (`/api/ps`) står i detaljen, og funnet merkes «kjører nå».
- **22 nye AI-programmer med kilde:** AnythingLLM, Open WebUI, LocalAI, Text generation web UI, Msty, KoboldCpp,
  LibreChat, LobeChat, Cherry Studio, Chatbox, Pinokio, Fooocus, InvokeAI, SillyTavern, Tabby, OpenHands, Kilo Code,
  Amazon Q Developer, Tabnine, Supermaven, Zed og JetBrains AI (Junie).
- **Nettleserbroer (Native Messaging):** programmer på PC-en som nettleserutvidelser kan starte og snakke med, i
  Chrome, Edge, Brave, Chromium og Firefox (HKCU og HKLM). Kjent AI får regelens navn; ukjent med AI i navnet blir
  «Ukjent AI-bro» (rødt). Viser programsti, manifest og hvilke utvidelser som kan bruke broen.
- **Utvidelser tvunget inn av IT** (`ExtensionInstallForcelist` for Chrome, Edge, Brave) merkes på AI-utvidelsen.
- **Nettapper fra Edge** som ligger rett i Start-menyen (snarvei til `msedge_proxy.exe --app-id`), ikke bare i
  «Chrome Apps»/«Edge Apps».
- **Electron-apper (`app.asar`):** innholdslista og `package.json` leses (ikke koden). AI-biblioteker som `openai`,
  `@anthropic-ai/sdk`, `langchain` og `@modelcontextprotocol/sdk` står på programmets funn; agentbiblioteker gir en
  advarsel.
- Kontrollen har alarmer for `.env`, MCP-tilgang, Zed, Continue, nettleserbroer, nettapp-snarveier og `app.asar`.
- `AISkanner.Cli --registerfil <fil> <nøkkelsti>` viser verdiene i en offline registerfil (for utviklere).

### Endret
- «Har N modeller lastet» het feil for `/api/tags` (installerte modeller). Nå «Har N modeller», og «lastet» brukes
  bare om det `/api/ps` svarer.
- Datagrunnlaget: `.env` står under «Lest, aldri vist» (verdiene), ikke «Aldri åpnet».

## [2.28.1] - 2026-10-29

### Rettet
- **`AISkanner.exe.config` er borte fra mappa, for andre gang, og nå med sperre.** 2.15.1 fjernet den ved å flytte
  DLL-ene til en undermappe, som ikke startet (se 2.15.2), og fila kom tilbake. Nå ligger DLL-ene fortsatt ved siden
  av programmet, men fila trengs ikke: `Program.AnnenVersjon` godtar en annen versjon av et av programmets egne
  biblioteker i samme mappe (samme navn og nøkkel) og laster det med vanlig lasting (`Assembly.Load`), ikke
  `LoadFrom`. Byggingen lager ikke fila lenger (`AutoGenerateBindingRedirects`, `GenerateSupportedRuntime` av).
- Byggeløypa stopper hvis en `.config` eller en annen fil som heter `AISkanner*` dukker opp i mappa.
- Ny lastetest i byggeløypa: mappa merkes «fra Internett» slik den blir etter nedlasting, og `AISkanner.exe
  --lastetest` laster bibliotekene og kjører alle alarmene i selve programmet (.NET Framework 4.8), uten vindu.
- `LES-MEG-FORST.txt` nevner ikke lenger `.config`-fila.

## [2.28.0] - 2026-10-29

Ikke testet på Windows ennå. `--kontroll` gir 177 av 177.

### Lagt til
- **Filter på risiko:** Høy, Middels, Lav og Ukjent øverst i resultatet kan trykkes på for å vise bare den gruppen.
  Trykk igjen eller på «Alle» for å se alt. Tallene er de samme som før, og lista viser nøyaktig så mange rader.
- **Hvem og hvordan** for AI som kjører: konto, om den kjører som administrator, hvem som startet den og SHA-256 av
  programfila.
- **AI-agenter som kjører kommandoer nå:** skall, tolkere og verktøy en AI-agent har startet, vises på agenten
  (bare programnavnet).
- **Oppstart som er slått av** i Oppgavebehandling (StartupApproved) vises med tid, og teller ikke som «Satt opp».
- **Skript i oppstart og planlagte oppgaver** sjekkes for AI på innholdet, også `.vbs`, `.bat` og `.cmd`. For tolkere
  leses argumentene i oppgaven i minnet, som en kommandolinje, og vises aldri.
- `wscript` og `cscript` regnes som tolkere.

### Endret
- «Aldri lest, med vilje» er delt i «Aldri åpnet» og «Lest i minnet, aldri vist», så lista stemmer med hva søket
  faktisk gjør etter 2.26.0.

### Fjernet
- Rådtekstene (`rad`) i `regler.json` og i koden. De ble ikke vist, og programmet skal bare vise data.

## [2.27.0] - 2026-10-29

Ikke testet på Windows ennå. `--kontroll` gir 175 av 175.

### Lagt til
- **Status per funn:** Kjører nå, Brukt før, Satt opp eller Finnes. Alle som gjelder, står i detaljene og rapporten;
  den sterkeste står i lista. AI som bare finnes i Windows' historikk, står som «Brukt før», ikke «Finnes».
- **Treffsikkerhet per funn:** Høy, Middels eller Lav, med antall uavhengige spor. Høy krever et spor på innholdet
  eller oppførselen (modellhode, import i kode, svar som AI-tjeneste, trafikk, YARA) eller minst to uavhengige spor.
- **Godkjenning per funn:** Godkjent av IT, Blokkert av IT eller Ikke vurdert.
- **Blokkeringsliste fra IT:** `blokkert-ai.txt` ved siden av programmet, eller `blokkertAi` i `regler.json`. AI på
  lista blir rød med «Blokkert av IT, men finnes på PC-en», også når den samtidig er godkjent. Samme sterke identitet
  som godkjentlista.
- JSON-rapporten har `status`, `tilstander`, `treffsikkerhet`, `spor` og `godkjenning`.

### Endret
- Flaggene fra kommandolinjen (åpen mot nettverket, offentlig lenke, agent uten spørsmål, kode fra modellen, gjemt
  base64) gjør også godkjent AI rød.

## [2.26.0] - 2026-10-29

Ikke testet på Windows ennå. `--kontroll` gir 167 av 167.

### Lagt til
- **Kommandolinjer for tolkere og AI-funn.** For python, node, bun, deno, powershell, pwsh, java og uv leses
  kommandolinjen fra Windows og sammenlignes med reglene i minnet. Skriptet tolken kjører, sjekkes for AI-biblioteker
  (`import openai`, `require("@anthropic-ai/sdk")` …), navn på AI-tjenester og nøkler. Det som vises, er skriptfila,
  modul eller pakke og regelen som slo til. Argumentene vises aldri.
- Flagg som øker risikoen gir rødt: åpen mot nettverket (`--host 0.0.0.0`, `--listen`), offentlig lenke (`--share`),
  agent uten spørsmål (`--dangerously-skip-permissions`, `--yolo`, `--full-auto`) og `--trust-remote-code`.
  Modellfila etter `-m` vises.
- PowerShell med base64-kodet kode (`-enc`) som bruker AI blir et ukjent AI-spor. Koden pakkes ut i minnet og vises aldri.
- IT kan slå av kommandolinjene med `lesKommandolinjer: false` i `regler.json` eller `LesKommandolinjer` = 0 under
  `HKLM\SOFTWARE\Policies\AISkanner`.
- **Windows-historikk som administrator**, i en egen sjekk:
  - Prefetch for alle programmer: kjent AI kjørt før, AI-biblioteker Python og Node har lastet, og programmer som har
    åpnet `.gguf`- eller `.safetensors`-filer.
  - BAM: siste kjøretid per konto for AI-programmer.
  - Amcache.hve, lest rett fra disken og tolket med en egen leser for registerfiler: sti, versjon, utgiver og SHA-1, også
    for AI som er avinstallert.
  - Siste kjøretid for planlagte oppgaver som starter AI (TaskCache).
  - Hendelse 4688, Sysmon 1 og 22 og DNS-loggen i Windows når de er slått på: AI-programmer startet de siste 30
    dagene, og programmer som har slått opp AI-tjenester.
- `AISkanner.Cli --amcache <fil>` leser en kopi av Amcache.hve og viser AI-funnene i den.

### Endret
- Sjekken «Når AI-programmer sist kjørte (admin)», som bare så på en fast liste med programnavn, er erstattet av
  Windows-historikken over. Prefetch og BAM sjekkes nå mot alle reglene.
- Trafikk fra en tolk knyttes til skriptet den kjører, ikke til python.exe.

## [2.25.0] - 2026-10-29

Ikke testet på Windows ennå. `--kontroll` gir 158 av 158.

### Lagt til
- **Målt dekning per disk** i datagrunnlaget: filer og GB søket gikk gjennom, mot GB i bruk på disken, og hvor mange
  filhoder som ble lest. Gjør det mulig å se om fullt søk faktisk dekker PC-en.
- **AI-trafikk fra nettlesere med egen DNS.** Chrome og Edge slår ofte opp navn selv (sikker DNS, DoH), så Windows'
  DNS-buffer mangler navnet og forbindelsen til ChatGPT så ut som en ukjent IP-adresse. Programmet slår nå selv opp
  adressene til de kjente AI-tjenestene og kjenner igjen forbindelsen når nettleseren har tjenesten i nettverkslageret
  sitt. Om sikker DNS er på, står i datagrunnlaget.
- **Låste filer leses rett fra disken** som administrator (for eksempel `WebCacheV01.dat`), bare lesing.
- Nytt utfall i datagrunnlaget: **«dekket av annen sjekk»** for lenker og mapper som søkes et annet sted.

### Endret
- **Fullt søk går gjennom alt**, også Windows-mappa, papirkurven, `Config.Msi` og `System Volume Information`.
  Lenkene `All Users`, `Default User` og `Documents and Settings`, og Program Files og ProgramData, står som «dekket av
  annen sjekk» i stedet for «hoppet over».
- Porter som ikke svarer på HTTP, er «sjekket, ingenting der» i stedet for «tidsgrense». Windows' egne tjenester
  spørres ikke. Fullt søk har ikke lenger tidsgrense for npx-cachen og agentøkter.
- **«Søk igjen»** går tilbake til startskjermen, så man kan velge bruker eller admin og hurtig- eller fullt søk.

## [2.24.0] - 2026-10-29

Nytt utseende. Ingen endring i hva som søkes, hvordan risiko settes eller hva rapporten inneholder.
Ikke testet på Windows ennå.

### Endret
- **Designsystem.** Fem skriftstørrelser (12, 14, 20, 28 og 40 px, samme trinn som Windows 11), to vekter og tre
  hjørner (8 px, 14 px og rund). Før var det 21 skriftstørrelser og 15 hjørner. Blått brukes bare på det som kan
  trykkes, risikofarge bare på prikker og risikolinja. Ukjent er en rød ring, så den skilles fra Høy uten å lese farge.
  Ingen etiketter med STORE BOKSTAVER. Bare systemfonter.
- **Startskjermen** har ett spørsmål og én knapp: sirkelen søker som bruker, ringen rundt som admin, forklart i én
  linje. Hurtigsøk eller fullt søk er en liten bryter. Revisjonsloggen og forklaringen av hva som søkes ligger under
  «Hva søkes?». Står revisjonsloggen på, sier bunnlinja det.
- **Resultatet** er gruppert etter risiko (Høy, Ukjent, Middels, Lav). Gruppetallet, tallet i risikolinja og
  overskriften teller de samme radene. Hver rad har navn, type og sted på to linjer, og hvor dataene går til høyre.
  Typelinja under overskriften er fjernet, typen står på hver rad. Rapporten er uendret.
- **Funn, Nettverk og Datagrunnlag** er tre faner. Knappen heter «Lagre rapport».
- **Detaljen** åpnes ved siden av lista, så lista blir stående. Kommer fra og sender til står i én flyt, så hvorfor.
  Modell-ID og de andre linjene om modellen ligger bak «Detaljer». Filstier vises i vanlig skrift.
- **Datagrunnlag → Oversikt** viser alt søket sjekket som én stablet linje: lest, ingenting der, hoppet over og ikke
  dekket (med nektet, låst og resten forklart). Delene summerer til tallet over og til fanen «Alt søket sjekket».
  Nuller i tabellen er svake. «Regler og bevis» heter «Regler».
- **Bunnlinja** er kortere: oppstart, søketid, hurtig eller fullt, bruker eller admin, og om noe er lagret.
  Sikkerhetshull nevnes bare mens de sjekkes eller hvis de ikke ble sjekket.
- Språkvalget står alltid øverst til høyre.

## [2.23.1] - 2026-10-29

### Rettet
- Datagrunnlag: fanen «Alt søket leste» talte linjer i lista, mens flisene i Oversikt talte alt som ble sjekket, så de
  to tallene var ulike. Fanen heter nå «Alt søket sjekket» og viser samme tall som flisene til sammen. Lista sier hvor
  mange av dem som bare er talt (filer i en mappe) og ikke har egen linje.

## [2.23.0] - 2026-10-29

Ikke testet på Windows ennå. `--kontroll` gir 155 av 155.

### Lagt til
- **Versjon på funnene.** Lest fra det som står på PC-en: programfila (`ProductVersion`), lista over installerte
  programmer (`DisplayVersion`), Microsoft Store-pakken, utvidelsens `manifest.json`, GGUF-feltet `general.version`,
  revisjonen i Hugging Face-lageret og versjonsmappa til nettleserens egen modell. Vises ved navnet i lista, i
  detaljene og i rapporten med hvor den er lest fra. Står ingen versjon på PC-en, vises ingen.
- **AI som gjemmer seg.** Et AI-program som kjører under et annet navn enn det produsenten ga programfila
  (`OriginalFilename`/`InternalName`), blir funnet og merket rødt. Modellfiler som er merket skjult, har endelsen til en
  film, et bilde eller et dokument, eller ligger i en skjult datastrøm (ADS, bare i fullt søk, strømmer på minst 50 MB),
  merkes rødt med forklaring. IT-godkjenning overstyrer ikke disse merkene.
- **Som administrator: lesing for sikkerhetskopi.** `SeBackupPrivilege`, som administratoren allerede har, slås på for
  søket. Mapper og filer som er låst for alle andre, kan da listes og filhodet leses. Bare lesing; ingen rettigheter
  eller filer endres. Står i datagrunnlaget.
- **Prosesser Windows nekter å åpne** får programstien fra Windows' prosessliste (`SystemProcessIdInformation`) uten at
  prosessen åpnes.
- **OneDrive-filer** som bare ligger i skyen, sjekkes på navn og størrelse uten å lastes ned. En modellfil der blir
  «AI-modell i OneDrive».

### Endret
- **Oppstart uten blink.** Vinduet har samme bakgrunn som siden (lys eller mørk etter Windows), mørk tittellinje i mørk
  modus, vises først når startskjermen er tegnet med riktig språk og valg, og innholdet toner mykt inn.
- Fullt søk hopper ikke lenger over buffer-, logg- og spillmapper hos leverandører. Antivirusets egne mapper røres
  fortsatt ikke. Lokale porter får 3 sekunder til å svare i fullt søk (0,8 i hurtigsøk).
- Datagrunnlag: «finnes ikke» heter nå «sjekket, ingenting der». Det er steder som er sjekket og er tomme, ikke hull.
- Hovedsiden til selskaper som står på lista (for eksempel mistral.ai og x.ai) vises ikke lenger som «ukjent
  AI-nettsted». Bruken telles på tjenestene deres (Le Chat, API-konsollen).

### Rettet
- Datagrunnlag: med én sjekk valgt viste filterknappene tall for hele søket, så en knapp kunne vise et tall mens lista var tom.
  Tallene gjelder nå den valgte sjekken.

## [2.22.0] - 2026-10-29

Ikke testet på Windows ennå. `--kontroll` gir 152 av 152.

### Lagt til
- **Alle nettlesere på PC-en, ikke bare de kjente.** Chromium-nettlesere finnes på `User Data\Local State` (bare at
  fila finnes), for eksempel Comet, Arc, Yandex, Chromium og Thorium. Firefox-varianter finnes med `profiles.ini`
  (LibreWolf, Waterfox, Zen, Floorp og Firefox fra Microsoft Store). Utvidelser, AI-nettsteder i historikken og
  innebygde modeller sjekkes i alle. Thunderbird tas ikke med.
- **AI bygget inn i flere nettlesere:**
  - Leo i Brave, med IT-policyen `BraveAIChatEnabled` (grønn når IT har slått den av);
  - Aria i Opera, Opera GX og Opera Air;
  - AI-chatbot i sidefeltet i Firefox og varianter (`browser.ml.chat.provider` i `prefs.js`, bare `browser.ml.*` leses);
  - lokale AI-modeller som Firefox har lastet ned (også ONNX uten endelse i nettleserens lagring).
- **Nye regler:** Comet (AI-nettleser fra Perplexity), AI-agenter i terminalen (opencode, Goose, GitHub Copilot CLI,
  Qwen Code, Amp, Crush), Kiro, møteapper (Granola, Krisp) og møteopptakere som nettleserutvidelser (Otter, Fireflies,
  tl;dv, Read AI). Hver regel har en `kilde`.
- `--kontroll` har en ny linje for nettlesere og de nye reglene, også at Thunderbird og «Read Aloud» ikke treffer.

## [2.21.0] - 2026-10-29

Ikke testet på Windows ennå. `--kontroll` gir 140 av 140.

### Lagt til
- **Fullt søk av PC.** Nytt valg på startskjermen over søkeknappen: «Hurtigsøk» (sekunder, din profil og de kjente
  AI-stedene) eller «Fullt søk av PC» (minutter). Fullt søk bruker de samme reglene, men går gjennom:
  - alle brukerprofiler i `C:\Users`, også AppData og mapper som starter med punktum (unntatt `.git`, `.svn`, `.hg`);
  - alt i roten av C:\ (unntatt Windows, papirkurv og systemmapper; Program Files og ProgramData har egen sjekk);
  - alle faste og flyttbare disker (USB, SD-kort), uten dybdegrense. Nettverksdisker tas ikke med;
  - filhodet til alle filer over 20 MB uansett endelse, så en modell omdøpt til .mp4, .zip eller .png blir funnet;
  - programstien i planlagte oppgaver (`System32\Tasks`, bare `<Command>`, aldri argumentene; krever som regel admin);
  - Run/RunOnce og installerte programmer for andre brukere som er logget inn.
  Tidsgrensen på disken er 30 minutter i stedet for 45 sekunder. Mens søket går, viser skjermen antall mapper og tid
  brukt. Bunnlinjen sier «Fullt søk av PC» eller «Hurtigsøk». Som vanlig bruker hoppes mapper uten tilgang over, og
  Datagrunnlag viser hvilke. Valget følger med når programmet startes på nytt som admin (`--fullt`). CLI: `--fullt`.
- Begge søkene følger modellmapper flyttet med `OLLAMA_MODELS`, `HF_HOME`, `HF_HUB_CACHE` og `TRANSFORMERS_CACHE`.
- `--kontroll` har en ny linje for fullt søk: en modell omdøpt til .mp4 og en i en punktum-mappe finnes bare med fullt søk.

### Rettet
- Siste nullable-advarsel i CI (`Hovedvindu.cs`).

## [2.20.0] - 2026-10-29

Ikke testet på Windows ennå. `--kontroll` gir 138 av 138.

### Rettet
- **«Søk som admin» med IT-konto søkte i feil profil.** Når admin ble godkjent med en annen konto, søkte programmet i
  IT-kontoens profil, register og nettlesere. Nå finner det brukeren som er logget inn på skjermen (Windows-økta), og
  søker i den brukerens profil og register (`HKEY_USERS\<SID>`). Stiene kommer fra registeret til brukeren
  (Volatile Environment, ProfileList). AI-nøkler telles bare fra brukerens register, aldri fra IT-kontoens miljø.
  Bunnlinjen, rapporten og revisjonsloggen sier hvem søket gjaldt, og hvem som godkjente. Kjøres CLI-en som SYSTEM
  (Intune), gjelder søket den som er logget inn på skjermen. Ny fil: `Bruker.cs`.
- **«1 av N»-pilen under LIGGER HER virket ikke.** Første forsøk på å få plass til alt nullstilte siden. Nå holder
  «1 av N» seg stille når man blar, og venstre/høyre-pil på tastaturet virker også.
- **To vinduer ved oppstart.** Vinduet holdes skjult (DWM) til siden er tegnet, så man ser bare ett vindu. Vises uansett
  etter 3 sekunder.
- **Datagrunnlag:** Windows sine kompatibilitetslenker i profilen (Mine dokumenter, Cookies, Maler, Recent, Programdata,
  Lokale innstillinger, AndrMask …) sto som «nektet tilgang». Nå står de som «kompatibilitetslenke, innholdet søkt i
  <ekte sti>», og teller ikke som ikke dekket. Lenker i roten av profilen følges ikke lenger (som i resten av søket).
  Beskyttede prosesser (csrss, dwm, fontdrvhost, LsaIso …) står som «beskyttet Windows-prosess etter navn (ikke AI)».
- **CI:** `actions/checkout@v5`, `actions/setup-dotnet@v5` og `actions/upload-artifact@v6` (Node 24). Nullable-advarslene
  i `Yara/Kontekst.cs`, `Yara/Strenger.cs` og `Skanner.cs` er rettet; bygget har ingen kodeadvarsler.

## [2.19.12] - 2026-10-29

Venter på test på Windows.

### Rettet
- **Tallene stemmer.** Overskriften, linja under og risikolinja teller de samme radene. Hver rad i tabellen er ett
  funn, og hvert funn står i nøyaktig én art og én risikogruppe (`Oversikt.Art`, `Oversikt.Risikogruppe`). Før kunne
  overskriften bli større enn Høy + Middels + Lav: samleradene «Mulige AI-nettsteder (N)» og «Flere AI-modeller (N)»
  ble telt som N i overskriften, men som én rad i risikolinja.
- **Ukjent er en egen gruppe** ved siden av Høy, Middels og Lav: ukjent AI, ukjente AI-spor og mulige AI-nettsteder.
  Ukjent er fortsatt alltid rød (samme farge, stripete i baren) og står som «Ukjent» i risikokolonnen. Rapporten viser
  «🔴 UKJENT» på slike rader og et eget tall for ukjent i toppen. JSON-rapporten har `telling`, `risikogruppe` og `art`.
- Hvert mulige AI-nettsted er sin egen rad («Mulig AI-nettsted: …»), og hver lokal AI-modell er sin egen rad. Det er
  ingen samlerader lenger. Revisjonsloggen skriver bare «Mulig AI-nettsted», aldri domenet.
- AI-regler fra IT står i linja under overskriften som «sett med AI-regler fra IT», siden raden vises i tabellen.
- Ny linje i `--kontroll`: tallene skal stemme med radene, både i kontrollsporene og i et sett med alle slags rader.

## [2.19.11] - 2026-10-28

Venter på test på Windows.

### Endret
- Overskriften heter «lokale AI-funn på PC» i stedet for «AI-funn», så det er klart at alt er funnet på denne PC-en
  (filer, nettleserdata og programmer). Samme tekst står øverst i rapporten.

## [2.19.10] - 2026-10-28

Venter på test på Windows.

### Endret
- **Overskriften er alle AI-funn**, og linja under viser hva de er: lokale AI-modeller først, så nettsteder,
  utvidelser, apper og agenter, programmer med innebygd AI og ukjente spor. Summen av linja er tallet i overskriften.
  Før sto bare de lokale AI-modellene i overskriften, og det var uklart hva tallet betydde når resten var langt større.
  Samme tekst står øverst i rapporten.
- Når det bare er én eller to lokale AI-modeller, står navnet i parentes (for eksempel språkmodellen i Chrome).

### Rettet
- **Samme komponent blir én rad.** Leverandørfunn med navn fra regelfila får ikke lenger utgiveren bak navnet, så
  to kopier der den ene er signert «Microsoft Windows» og den andre «Microsoft Corporation» ikke blir to rader.
  Utgiveren kortes til firmaet (`Firma`), og versjonsnummer på slutten av pakkenavn fjernes (`UtenVersjon`). Hver
  mappe står fortsatt i detaljene, og raden sier hvor mange mapper den gjelder.
- **Windows App SDK (Windows ML)** er en kjent leverandørkomponent. `Microsoft.WindowsAppRuntime.1.8`, `.2` osv.
  er versjoner av samme pakke, og blir én rad. Kilde i `regler.json`.

## [2.19.9] - 2026-10-28

Gjennomgang av falske AI-funn i reglene for skygge-AI, nettsteder og nettverk. Venter på test på Windows.
Hver endret regel har kilde i `regler.json` eller i en kommentar, og en linje i `--kontroll` (blokka «Falske treff»).

### Endret
- **Overskriften teller bare AI-modeller som kan kjøres for seg selv**: modellfiler på disk, farlige modellfiler,
  språkmodellen i nettleseren og ukjente modellfiler. Små modeller som en leverandør har bygget inn i et program
  (ONNX i Office, Teams, Bilder, Paint, drivere) eller i nettleseren (tale, oversettelse, svindelvern) ble før telt
  som én AI-modell per fil. Nå telles hvert slikt program én gang, som «program med innebygd AI» i linja under
  overskriften (`Funn.Innebygde`, `Oversikt.Telling`). Funnene er de samme, og risikoen er uendret.
- Leverandørfunn skriver «innebygde modellfiler» i stedet for «AI-modeller».

### Rettet
- **DirectML alene gir ikke lenger et AI-funn.** DirectML følger med Edge, WebView2, Teams, spill og videoprogrammer
  som aldri kjører en AI-modell. Det teller bare sammen med en ekte AI-motor (ONNX Runtime, llama.cpp osv.) eller
  modellfiler (`BareGrafikkMotor`).
- **Microsoft 365-startsiden er ikke Copilot.** `m365.cloud.microsoft` er startsiden for Microsoft 365 (tidligere
  portal.office.com) og ga «Microsoft 365 Copilot» for alle som åpner Office på nett. Bare `copilot.cloud.microsoft`
  teller nå. Eksemplet i `godkjent-ai.txt` og `docs/REGELFILER.md` er rettet.
- **Presentasjonssider er ikke bruk av AI.** Et besøk på `devin.ai`, `cognition.ai`, `mistral.ai`, `x.ai` eller
  `groq.com` ga et AI-nettsted. Nå teller bare stedene der tjenesten brukes: `app.devin.ai`, `console.mistral.ai`,
  `grok.com`, `console.x.ai`, `console.groq.com` og `chat.groq.com`. `auth.mistral.ai` er fjernet, fordi Le Chat
  bruker den samme innloggingen, så én bruk ble to funn (Mistral og Mistral Le Chat).
- **Små lagrede data teller ikke som bruk.** Et nettsted som bare har lagret under 1 MB (statistikk eller
  innloggingsstatus fra ett besøk) og ellers ikke er brukt, blir ikke et funn.
- **Edge sine egne småmodeller er kjent**: `AutofillAiModelCache`, `ProvenanceDataTensors` og
  `Edge Techscam Detection`. Før kunne de bli «Ukjent AI-modell i Edge» (rød).
- **Nettverk: hele `volces.com` er ikke AI.** Det er Volcano Engine-skyen (lagring, CDN). Bare Doubao-API-et
  `ark.cn-beijing.volces.com` teller.
- **Zip-filer med en data-mappe er ikke PyTorch-modeller.** Gjenkjenningen krever nå oppsettet PyTorch selv lager
  (`<navn>/data.pkl`, `<navn>/data/0`, `<navn>/version`). Før kunne en `.nupkg`, `.vsix` eller `.jar` over 20 MB
  bli en rød modell.

## [2.19.8] - 2026-10-28

Ikke testet på Windows ennå. `--kontroll` gir 104 av 104.

### Endret
- **De fire knappene øverst til høyre tar mye mindre plass.** Høyde 32 px (8 pt-rutenett).
  Nettverk og Datagrunnlag er nå én segmentkontroll (samme form som språkvalget); den åpne visningen er en hvit pille,
  og nytt trykk lukker den som før. Søk igjen er en lys tonal knapp. Last ned rapport er eneste fylte knapp, så den
  viktigste handlingen er tydeligst.
- **Roligere farger for lang bruk.** Ingen ren svart eller ren hvit flate: bakgrunn `#f2f2f5`/`#111113`, tekst
  `#1d1d1f`/`#e6e6eb`. Trafikklyset er beholdt, men tonet ned (rød `#d65a50`, gul `#d9a032`, grønn `#4aa56a`).
  Fargene er delt i tre roller: signal (prikker og streker), myk (bakgrunn bak merker) og tekst (mørkere/lysere
  variant som er lett å lese).
- **All tekst oppfyller WCAG 2.2 AA (minst 4,5:1).** Målt blant annet: hvit på blå knapp 5,9:1 (lys) og 5,1:1 (mørk),
  rød tekst `#b3261e` på hvitt 6,5:1, gul tekst `#875400` 6,4:1, grønn tekst `#1b7339` 5,9:1. På de myke merkebakgrunnene er
  laveste verdi 5,3:1.

## [2.19.7] - 2026-10-28

Ikke testet på Windows. `--kontroll` gir 104 av 104.

### Rettet
- **De kinesiske reglene fra 2.19.6 er sjekket mot kilder på nettet i dag, og hver regel har fått en `kilde`-URL.**
  Rettet: Vidu bruker `vidu.io` (ikke vidu.com/vidu.cn), Baidu ERNIE bruker også `wenxin.baidu.com` (ernie.baidu.com
  fjernet). Fjernet fordi de ikke kunne bekreftes: `yuewen.cn`, `moonshot.cn`, `tongyi.com`, `api.01.ai` og
  `modelscope.ai`. Lagt til: `ark.eu-west.bytepluses.com` (BytePlus i Europa) og `token.sensenova.cn` (nyere
  SenseNova-adresse).
- **Trae ga feiltreff på Tencent QQ.** Regelen så etter ordet «trae», og QQ har en fil som heter `TRAE.DLL`. Nå kjennes
  Trae bare igjen på `Trae.exe`, `Trae CN.exe` og installasjonsmappene `%LOCALAPPDATA%\Programs\Trae` og
  `Trae CN`. Kontrollen sjekker at QQ-fila ikke treffer.

## [2.19.6] - 2026-10-28

Ikke testet på Windows. Reglene er kontrollert med `--kontroll` (98 av 98) og selvtesten.

### Lagt til
- **Bedre dekning av kinesisk AI.** Fra før: DeepSeek, Qwen, Kimi, Doubao, Zhipu/GLM, MiniMax, Kling, Baidu ERNIE-API og
  modellfamiliene Qwen, DeepSeek, GLM, Yi, Kimi, InternLM, Baichuan og MiniCPM. Nytt:
  - Nettsteder: ERNIE/Yiyan (Baidu), Yuanbao og Hunyuan (Tencent), Coze og Jimeng/Dreamina (ByteDance), StepFun/Yuewen,
    01.AI, Baichuan, iFlytek Spark, SenseChat, Vidu. Flere adresser for Kimi (kimi.ai, moonshot.cn), Qwen (qwen.ai,
    tongyi.com) og Doubao (cici.com, utenlandsversjonen).
  - API-er brukt av programmer: Tencent Hunyuan, BytePlus ModelArk og Coze (ByteDance), Trae/MarsCode, StepFun, 01.AI,
    Baichuan, iFlytek Spark, SenseNova, SiliconFlow (kinesisk drift av DeepSeek og Qwen) og ModelScope (Alibabas
    modellbibliotek, der modeller lastes ned fra Kina).
  - Programmer og utvidelser: Trae (ByteDances AI-IDE), Doubao, Yuanbao, Qwen/Tongyi Lingma, Kimi, Baidu Comate,
    CodeGeeX, Tencent CodeBuddy og iFlyCode.
  - Modellfamilier på arkitektur: Hunyuan (Tencent), ERNIE 4.5 (Baidu), Seed-OSS (ByteDance), MiniMax-M2, Ling/Ring
    (Ant Group) og dots.llm (rednote). Qwen3-Next, Qwen3-VL-MoE, GLM-4V og InternVL legges til eksisterende familier.
    Ordforrådsstørrelse er ikke lagt inn for de nye; de kjennes igjen på arkitektur eller navn.
  - Selskap og land for de nye navnene, så «Kommer fra» viser Kina og riktig selskap.
- **Kontroll av reglene for Kina** i `--kontroll`: 26 vertsnavn skal treffe en tjeneste i Kina med høy risiko, 12
  vanlige kinesiske nettsteder (baidu.com, qq.com, aliyun.com, tiktok.com, capcut.com …) skal ikke treffe, 6 program-
  og utvidelsesstier skal kjennes igjen og 3 skal ikke (blant annet en bruker som heter Kimi), og 20 arkitekturer skal
  peke entydig på en kinesisk familie. I tillegg: et AI-program som sender til DeepSeek, blir rødt med «Sender data
  til Kina».

Data som sendes til Kina, var allerede høy risiko (Kina står på lista over høyrisikoland). En kinesisk modell som
kjører lokalt, vises fortsatt som «Kommer fra Kina» og «Kjører lokalt, data sendes ikke dit»; det er ikke det samme som
at data sendes til Kina.

Kilder: leverandørenes egne nettsteder og API-dokumentasjon, og arkitekturnavnene i llama.cpp og Hugging Face
transformers. Adressene er ikke slått opp på nettet av programmet.

## [2.19.5] - 2026-10-28

Ikke testet på Windows. Visningen er testet i nettleser, bredt og smalt vindu, norsk og engelsk.

### Endret
- **Alle valgene samlet til høyre øverst.** Nettverk, Datagrunnlag, Søk igjen og Last ned rapport er fire like
  knapper i én rad, med språkvalget over. Nettverk og Datagrunnlag var små lenker i bunnlinja og så ikke ut som noe
  man kunne trykke på. Den som er åpen, har en ring rundt seg, og et nytt trykk lukker den. I smalt vindu brytes
  raden under overskriften. Bunnlinja har bare status igjen (og «Mål datamengde» når man ikke er administrator).

## [2.19.4] - 2026-10-28

Ikke testet på Windows. Visningen er testet i nettleser med eksempeldata.

### Lagt til
- **Trykk på en rad i Nettverk for å finne opphavet.** Under raden vises prosessen: navn fra filinfo, PID, når den
  startet, hvem som har signert fila (eller at den ikke har gyldig signatur), full sti med «Vis» som åpner mappa, og
  hvem som startet den med sti og resten av kjeden (for eksempel ms-teams ‹ explorer). Er forelderen avsluttet, står
  det. Prosesslista leses fra Windows (Toolhelp), prosesser åpnes bare med minst mulig tilgang. Kommandolinjer leses
  aldri. Ingenting lagres. Samme linjer som «Ligger her»; ingen ny layout.

### Rettet
- **AI-skannerens egen nettleserdel ble vist og talt.** Vinduet bruker WebView2, og msedgewebview2-prosessene den
  starter ble tatt med i Nettverk og i søket. Nå hoppes AI-skanneren og alt den har startet over overalt.
- **msedgewebview2 het «Microsoft Edge Installer».** Navnet på innebygd AI hos leverandører ble tatt fra den største
  exe-fila i mappa, og i WebView2 er det `Installer\setup.exe`. Nå velges ikke installasjons- og oppdateringsprogrammer.
- **WebView2 regnes som en nettleser.** Teams, Outlook og Widgets viser nettsider i WebView2; forbindelsene er deres,
  ikke WebView2-ens. Før ble alle forbindelsene vist som «Kan ikke avgjøre» under WebView2. Nå vises bare de som går
  til AI-tjenester, merket med programmet den kjører i («WebView2 i Microsoft Teams»). Resten telles som nettleser.

## [2.19.3] - 2026-10-28

Ikke testet på Windows. Kjernen er testet på Linux med falske nettbilder, visningen i nettleser med eksempeldata.
Ingen skjermer har endret utseende; bare tekst i felt som fantes fra før.

### Endret
- **Resultatet vises når sjekkene er ferdige, ikke etter lyttevinduet.** Før ventet søket alltid til nettverket var
  lyttet på i 20 sekunder (`--lytt`), så søketiden var aldri under 20 s. Nå vises resultatet straks sjekkene er ferdige
  (på test-PC-en 1,2 s), og lyttingen fortsetter i bakgrunnen. Bunnlinja viser «Lytter på nettverket: N s igjen».
  Når vinduet er gått, oppdateres funnene med alt nettverket viste. Revisjonsloggen skrives først da, med alt.
  Kommandolinja (`AISkanner.Cli`) venter som før.
- **Bunnlinja viser oppstartstiden** («Oppstart 1,8 s»): fra Windows startet prosessen til vinduet er klart.
- «Sendt ut» heter nå «Sendt ut under søket», fordi tallet gjelder lyttevinduet, ikke nå. Mens lyttingen går, vises
  ikke noe tall: et halvt tall skal ikke stå ved siden av et helt.
- Oppstart: reglene lastes og gamle vindusdata ryddes i bakgrunnen, så vinduet ikke venter på dem.
- **Nettverk viser mer.** Kjente AI-programmer fra søket vises med alle forbindelsene sine, også de der vi ikke kan
  avgjøre tjenesten. Det står «Kan ikke avgjøre» og «adressen har ikke noe navn i DNS-bufferen», ikke en gjetning.
  Det samme gjelder et program som snakker med en AI-tjeneste: alle forbindelsene dets vises. Går forbindelsene til
  flere land, står antall land, ikke ett av dem.
- Nettverk sier hvorfor noe ikke vises: antall andre forbindelser og hvor mange av dem som er fra nettlesere (navnet
  kan ha gått ut av DNS-bufferen, eller nettleseren bruker DNS over HTTPS), og antall åpne UDP-porter hos nettlesere og
  AI-programmer (kan være QUIC/HTTP/3, som ikke synes). Tom liste sier at AI-nettsteder fra historikken ikke trenger
  være åpne nå.

### Rettet
- Datamengde: lyttingen i bakgrunnen, Nettverk og Følg med kan måle samme forbindelse samtidig. Før kunne den som
  ble lukket først, slå av telleren for de andre. Nå slås telleren av først når den siste er ferdig.
- Lest to ganger (først resultatet, så hele lyttevinduet) gir ikke doble linjer eller gamle tall ved siden av nye.

## [2.19.2] - 2026-10-28

Ikke testet på Windows.

### Rettet
- **Mulig årsak til at 2.19 og 2.19.1 ikke kom i gang på Windows.** I 2.19 ble lokale porter spurt i 16 tråder som
  hver sto og ventet på svaret (`.GetResult()`), samtidig som de andre sjekkene brukte trådpoolen. På .NET Framework
  4.8 kan det sulte ut trådpoolen, så tidsavbruddene og hele søket stopper opp. Nå er spørringene helt asynkrone, og
  ingen tråd står og venter. Samme porter, adresser og tidsgrense som før.

## [2.19.1] - 2026-10-28

Ikke testet på Windows.

### Endret
- **Søkesirkelen viser 0–100 %.** Prosenten regnes ut fra faktisk fremdrift: ferdige sjekker (70 %), hvor lenge
  lyttevinduet har lyttet mot lengden (25 %) og analysen til slutt (5 %). Den går aldri bakover og når 100 % først når
  søket er ferdig. `AISkanner.Cli --prosent` skriver prosenten til standard feil.

### Rettet
- Telleren for ferdige sjekker ble aldri talt opp når ingen lyttet på den (`steg?.Report(Interlocked.Increment(...))`
  hoppet over hele kallet). Ingen synlig feil før nå, men prosenten hadde stått på 0.

## [2.19.0] - 2026-10-28

Ikke testet på Windows. Visningen er testet i nettleser med eksempeldata, kjernen med et falskt nettbilde på Linux.

### Lagt til
- **Nettverk (live).** Ny knapp nederst i resultatet: hvilke programmer som snakker med AI-tjenester akkurat nå, med
  AI-tjeneste, vertsnavn, land eller CDN og antall forbindelser, og som administrator sendt og mottatt per sekund i et
  diagram (alle, eller trykk på en rad for ett program). Ukjente programmer står øverst i rødt. Oppdateres hvert sekund
  bare mens visningen er åpen. Ingen pakkefangst, ingen driver, ingenting lagres. UDP og QUIC står som blindsone.
- `AISkanner.Cli --nettverk`: tre avlesninger som JSON (virker også med `--test-nett`).

### Endret
- **«Spør lokale programmer» er raskere.** Portene spørres samtidig (16 om gangen), og en port som ikke svarer innen
  0,8 s, spørres ikke om de to andre adressene. Mange porter som ikke svarer, gir ikke lenger lang ventetid.
  Samme porter og adresser som før.

## [2.18.1] - 2026-10-27

Ikke testet på Windows. Testet i nettleser med data fra en falsk PC-profil.

### Rettet
- **Ingenting i Datagrunnlag kunne trykkes på.** Nå åpner hvert tall i Oversikt (lest, finnes ikke, nektet tilgang,
  låst, stoppet av antivirus, hoppet over, tidsgrense, feil) lista over nøyaktig de stedene, med sjekk og grunn. En rad
  i «Per sjekk» åpner alt den sjekken rørte, og et tall i raden åpner bare det utfallet. En linje i lista åpner stedet på
  kartet med infovinduet.
- Ting som før bare ble talt, har nå sti og grunn: mapper i gjennomgangen (dybdegrense, mapper med punktum, tidsgrense,
  skyfiler per mappe), leverandørmapper, prosesser (nektet, systemprosess, sikkerhetsprosess) og filer over 1 MB.
  Filer som leses inne i en mappe, telles fortsatt bare per mappe. Lista sier hvor mange som bare er talt.

## [2.18.0] - 2026-10-27

Ikke testet på Windows. Kartvisningen er testet i nettleser med data fra en falsk PC-profil.

### Lagt til
- **Kart i Datagrunnlag**, som SpaceSniffer: alle steder søket rørte (disk, register, nettverk og annet) som klikkbare
  fliser. Størrelsen er antall ting søket så på eller samlet filstørrelse (bryter «Antall/Størrelse»), fargen er høyeste
  risiko på stedet eller under, og stiplet kant betyr at noe ikke ble lest. Klikk for å gå inn, brødsmuler for å gå ut.
  Infovinduet viser full sti, antall, størrelse, utfall, sjekker, merknader og funn, og et funn åpnes med ett klikk.
  Bare i minnet. Kommer aldri i rapporten eller revisjonsloggen.
- Gjennomgangen av disken teller nå filer og samlet størrelse per mappe (bare i minnet, til kartet).
- Selvtest: stier, registernøkler og porter havner riktig på kartet.

## [2.17.1] - 2026-10-27

Ikke testet på Windows. 2.17.0 startet på én ekte Windows-PC uten nye funn; om alarmene virker der, er ikke bekreftet.

### Lagt til
- **Kontrollmodus: `AISkanner.exe --kontroll`** (og `AISkanner.Cli --kontroll`, exit-kode 1 ved feil). Lager kjente,
  ufarlige spor i en midlertidig mappe under `%TEMP%`, kjører de samme sjekkene mot den mappa, viser OK/FEIL for hver
  av 29 alarmer pluss en sjekk av at ingen nøkler, kommandoer eller øktinnhold kom med, og sletter mappa. Ingenting
  lagres, ingenting sendes. Uten dette kan «ingen funn» ikke skilles fra «sjekken virker ikke».
  `Kontroller-alarmene.cmd` i zip-fila starter den med dobbeltklikk.
  Ikke kontrollert: symlinker, Prefetch/BAM, Run-nøkkelen og ekte nettverkstabeller (nettverksreglene kjøres mot et
  kunstig nettbilde).
- **Flere MCP-plasseringer:** Claude fra Microsoft Store (`%LOCALAPPDATA%\Packages\*Claude*\LocalCache\Roaming\Claude`),
  Windsurf (`.codeium\windsurf\mcp_config.json`), LM Studio (`.lmstudio\mcp.json`), VS Code Insiders (`mcp.json`),
  og Cline og Roo Code (`globalStorage` under Code, Code - Insiders, Cursor og Windsurf).
- Selvtest: kontrollmodus skal gi 30 av 30.

## [2.17.0] - 2026-10-27

Ikke testet på Windows.

### Lagt til
- **Lyttevindu.** TCP-tabellen leses hvert 250. ms og DNS-bufferen hvert 2. sekund i minst 20 sekunder mens søket
  går, så korte AI-kall også blir sett. Ingen pakkefangst, ingenting lagres. `--lytt 0-60` endrer lengden (0 = ett
  øyeblikksbilde som før). Bare TCP: UDP og QUIC (HTTP/3) står som blindsone i rapporten.
- **AI-server brukt fra annen maskin** (Ukjent AI-spor, rødt): forbindelse inn til porten en lokal AI-server lytter på
  (Ollama, LM Studio m.fl.) fra en annen adresse enn PC-en. Viser klient, land, tid og datamengde (admin).
- **Ukjent program snakker med AI** (Ukjent AI-spor, rødt): program uten kjent utgiver, eller fra Nedlastinger/Temp,
  med forbindelse til en AI-tjeneste. Kjente utgivere vises som før som skygge-AI.
- **Følg med.** Hake i detaljene til et funn viser datamengden sendt og mottatt per sekund i et diagram, de siste
  2 minuttene, mens vinduet er åpent. Krever administrator for datamengde; uten vises antall forbindelser. Lagres
  ikke og logges ikke.
- **Flere ukjente AI-spor** fra studien om AI-misbruk. Alle røde «Ukjent AI-spor», bare metadata:
  - Hooks i Claude Code (bare hendelse og første ord i kommandoen), oppgaver i `.vscode\tasks.json` som kjører når
    mappa åpnes, og kjørbare skript rett i `.claude\` eller `.vscode\`.
  - `enableAllProjectMcpServers`, `enabledMcpjsonServers` og `WebFetch` uten grense eller mot uttakstjenester.
    MCP-servere som kjører kode skrevet rett i oppsettet (`node -e`, `python -c`).
  - Symlinker og junctions i prosjektmapper som peker inn i agentoppsett (målet leses, lenken følges ikke).
  - Skjulte tegn (null-bredde, tag-tegn, retningsstyring) i `CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `.cursorrules`,
    `.cursor\rules\*.mdc`, `copilot-instructions.md` m.fl. Bare antallet vises.
  - `.gemini\.env` i prosjektmapper (bare at den finnes).
  - Ferdigheter og tillegg (`.claude\skills`, `.claude\plugins`, `.codex\skills`, OpenClaw) med nedlasting og
    kjøring av kode, lange base64-blokker, passordbeskyttede zip-filer eller uttakstjenester.
  - Fjernkode fra Hugging Face som har kjørt (`transformers_modules`), modellkode som bruker nettet, og Ollama-modeller
    fra ukjente registre.
  - AI-agenter som startes av seg selv med farlige flagg (`--dangerously-skip-permissions`, `--yolo` m.fl.) fra
    Run-nøkkelen, Oppstart-mappa, PowerShell-profiler og `.bashrc`. Bare agent og flagg vises.
  - Flere AI-agenter startet uten menneske innen samme minutt.
  - Ukjent program på PC-en som bruker den lokale AI-serveren (127.0.0.1:11434 eller 1234).
  - Nettleserutvidelser som ikke er AI, men har tilgang til ChatGPT, Claude, Gemini m.fl., og kjente dårlige ID-er.
  - Kjente filer (`iocFiler`) og domener i DNS-bufferen (`iocDomener`) fra AI-misbruk, og pip-pakker i kjente
    dårlige versjoner (litellm 1.82.7 og 1.82.8). Typosquat-pakker (`claud-code`, `cloude-code`) i alle versjoner.
  - Modellfiler (.pt, .pth, .bin, .ckpt) som egentlig er 7z-arkiver (nullifAI).
  - MCP-verktøy i npx-cachen med skjulte tegn eller `<IMPORTANT>`-blokker.
- Nye blindsoner i rapporten: prompt injection uten agentlogg, lesing av nøkkelfiler uten revisjon, MCP-servere som
  endrer seg etter godkjenning, AI-nettlesere i agentmodus og kommandolinjer.

### Ikke bygget
- Kommandolinjene til programmer som kjører (WMI) og kommandoer i Windows-hendelseslogger (Sysmon 1, 4688, 4104).
  Programmet leser aldri kommandolinjer.

### Rettet
- Agentøkter: en melding fra brukeren ble talt to ganger når linja hadde både `"type":"user"` og `"role":"user"`,
  så økter uten menneske ble ikke sett.

## [2.16.0] - 2026-10-27

Ikke testet på Windows.

### Lagt til
- **Ukjente AI-spor**, en fjerde gruppe i resultatet og rapporten. Oppsett og logger etter AI-agenter og AI-tjenester
  der vi ikke vet hvem som satte dem opp eller hvorfor. Alle er «Ukjent AI-spor» og røde, også om IT har godkjent
  navnet. Programmet sier aldri at PC-en er angrepet. Rapporten og revisjonsloggen sier «fant spor (N)» eller
  «fant ingen spor».
  - MCP-servere i Claude Desktop, Claude Code, Cursor, VS Code, Gemini CLI og Codex, også i prosjektmapper
    (`.mcp.json`, `.vscode\mcp.json`). MCP-servere på IT-lista hoppes over. `env` (der nøklene ligger) leses aldri.
  - «Godkjenn alt»: `bypassPermissions` og `Bash` uten å spørre i Claude Code, `approval_policy = "never"` og
    `danger-full-access` i Codex, `chat.tools.autoApprove` i VS Code og Cursor (CVE-2025-53773).
  - Ollama brukt fra andre maskiner: klientadresser i `server.log` som ikke er denne PC-en, med første og siste
    tid. LM Studio: andre adresser i serverloggen.
  - Agentøkter i Claude Code, Codex, Gemini CLI og GitHub Copilot: bare tider, antall og om en økt nevner nøkler
    (`.ssh`, `.aws`, `.env` m.fl.), henter tokens, laster ned og kjører kode, sletter mye eller lager GitHub-repo.
    Bare økter med slike treff blir spor. Teksten i økta beholdes aldri. Av med `--uten-agentlogger`.
  - Skript i Oppstart, Temp og ProgramData som snakker med en AI-tjeneste og har en API-nøkkel i seg. Nøkkelen vises ikke.
  - Kjente dårlige pakkeversjoner fra `regler.json` (`daarligeVersjoner`): nx (s1ngularity), postmark-mcp,
    @bitwarden/cli og Amazon Q-utvidelsen, i globale npm-pakker, npm-logger og VS Code-utvidelser.
  - Som administrator: når AI-programmer sist kjørte, fra Prefetch og BAM.
  - Blindsoner står i rapporten. WSL er installert, men filene der leses ikke.
- Kolonnen «Viktigst» og telleren øverst viser sporene.

### Endret
- Revisjonsloggen viser om agentøkter ble sjekket, antall spor og blindsoner.

## [2.15.2] - 2026-10-26

Ikke testet på Windows.

### Rettet
- **2.15.1 startet ikke.** DLL-ene lå i undermappa `bibliotek` og ble lastet med `Assembly.LoadFrom`. Filer fra en
  nedlastet zip har merket «fra Internett» (Zone.Identifier), og .NET Framework nekter `LoadFrom` på slike filer
  (`NotSupportedException`), mens vanlig lasting ved siden av programmet virker. Mappa er tilbake til oppsettet fra
  2.15.0, som er det som har kjørt på Windows: DLL-er og `AISkanner.exe.config` ved siden av `AISkanner.exe`.
- **Programmet forsvinner aldri uten forklaring.** Alle feil ved oppstart og under kjøring vises i en melding med
  versjon, mappe og hele feilen. Ctrl+C kopierer teksten.
- `LES-MEG-FORST.txt` i mappa sier hvilken fil som er programmet (`AISkanner.exe`, type «Program») og at
  `AISkanner.exe.config` er innstillinger. Byggeløypa sjekker at det er nøyaktig én `.exe`.

## [2.15.1] - 2026-10-26

Ikke testet på Windows. Startet ikke på Windows, se 2.15.2.

### Rettet
- **Ryddig programmappe, ingen `AISkanner.exe.config`.** Med skjulte filendelser i Windows så `AISkanner.exe.config`
  ut som en ekstra `AISkanner.exe`, og den kan ikke kjøres. Nå ligger bare `AISkanner.exe`, `ai-modeller.yar` og
  `godkjent-ai.txt` øverst. Alle DLL-er og `WebView2Loader.dll` ligger i `bibliotek`. Programmet finner dem selv
  (`Program.FinnBibliotek`), uansett versjon, så `.config`-fila med `bindingRedirect` trengs ikke.
- Byggeløypa stopper hvis det havner en `.config` eller mer enn én `.exe` øverst i mappa.

## [2.15.0] - 2026-10-26

Ikke testet på Windows.

### Sikkerhet
- **Godkjent AI med faresignaler ble grønn.** En AI på godkjentlista ble grønn selv om den var åpen mot nettverket
  eller kjørte fra en nedlastingsmappe. Nå blir den rød (åpen mot nettverket, høyrisikoland) eller gul (nedlastinger,
  skjult kode, blokkert av IT), med grunnen «Godkjent av IT, men: …». Tre nye kontroller i selvtesten.

### Lagt til
- **Datagrunnlag (utviklermodus).** «Datagrunnlag» nederst i resultatet viser alt søket prøvde å lese, hvilken sjekk
  som gjorde det og hvordan det gikk: lest, finnes ikke, nektet tilgang, låst, stoppet av antivirus, hoppet over,
  tidsgrense eller feil. Fire faner: Oversikt (totaler, Defender og per sjekk), Ikke dekket (det søket ikke fikk
  lest, og hvorfor), Alt søket leste (med filter per utfall) og Regler og bevis (SHA-256 av programmet og
  regelfilene, og det som aldri leses med vilje). Ingenting av dette lagres.
- **Antivirus.** Feil 225 og 226 fra Windows vises som «stoppet av antivirus». Som administrator leses Defenders egen
  logg (hendelse 1116–1123) for tiden søket kjørte, og hendelser som gjelder dette programmet vises.
- **Revisjonslogg Ja/Nei** på startskjermen. Nei (standard): ingenting lagres. Ja: én ny fil per søk i
  `Dokumenter\AI-skanner\AI-revisjon_<PC>_<dato>_<tid>.txt`, aldri over en gammel. Inneholder versjon, modus,
  start og slutt, SHA-256 av program og regelfiler, tid og utfall per sjekk, Defender, funnene og hver tilgang.
  Siste linje er SHA-256 av alt over. NVD-oppslag legges til sist med ny kontrollsum. Aldri nettadresser, innhold i
  filer eller verdier av nøkler. Valget følger med når programmet starter på nytt som administrator.
- **«Ingen AI i programmet»** på startskjermen, i rapporten, i revisjonsloggen og i datagrunnlaget. Funnene kommer fra
  faste regler (filformat, YARA, `regler.json` og kjente adresser), ikke fra en AI-modell.
- Rapporten har en linje med datagrunnlaget: hvor mye som ble lest, og hva som ikke ble dekket.
- `AISkanner.Cli --revisjon` skriver revisjonsloggen, `--datagrunnlag` skriver datagrunnlaget som JSON.
- Selvtesten har 14 nye kontroller (nå 29): feilkoder til utfall (225/226 = antivirus), register-stier oversettes ikke,
  SHA-256, og at revisjonsloggen aldri får domener eller besøk fra nettleseren.

### Endret
- **Rapporten viser hvor AI brukes i nettleseren, også i JSON.** Tekstrapporten tok allerede med AI-domene, nettleser
  og profil, besøk og tider, mens JSON fjernet dem. Nå er de like: begge viser nettleser-AI, og begge mangler hele
  adresser og sidetitler. Regelen er at nettleserdata analyseres i minnet og aldri lagres av seg selv; bare rapporten
  brukeren selv laster ned, inneholder disse funnene. Revisjonsloggen har bare navn, type og sted.
- En sjekk som krasjer, vises nå som «feil» under Ikke dekket i stedet for å se ut som «ingen funn».
- Språkvalget følger med når programmet starter på nytt som administrator.
- Samme versjonsnummer i programmet, kjernen og kommandolinjen (`src/Directory.Build.props`).

## [2.14.0] - 2026-10-26

Ikke testet på Windows.

### Lagt til
- **Kart og IP-adresser.** Trykk på en AI etter søket: «Hvor dataene går» viser et verdenskart med landene
  dataene går til (rødt for høyrisikoland, blått ellers), en nål med antall IP-adresser per land, og hver
  IP-adresse med sitt land og datamengde. Kartet er innebygd (Natural Earth via world-atlas, 82 kB) og henter
  ingenting fra nettet. Kartet viser land, ikke by. `verktoy/lag-kart.py` lager kartdataene.
- **CDN-er.** IP-adresser bak Cloudflare, Fastly og Amazon CloudFront (kjente adresseblokker), og bak Akamai,
  Azure Front Door og Google (navn i DNS-bufferen), får ikke noe land. Der står det «Tjenesten skjuler IP-en»
  og hvilken CDN, fordi adressen bare er nærmeste kantserver.
- Selvtesten (`--selvtest`) kjører i byggeløypa.
- **Norsk og engelsk.** Flagg for NO og EN øverst til høyre på startskjermen og ved knappene i resultatet. Ett trykk
  bytter all tekst med en gang, også funnene som vises, uten nytt søk. Rapporten lastes ned på valgt språk
  (`AI-report_…` på engelsk). Språket følger Windows til brukeren velger selv, og valget lagres ikke.
  Tekstene fra skanneren oversettes med ordlista `src/AISkanner.Core/engelsk.txt`. Tekst som mangler i lista, står
  igjen på norsk. `AISkanner.Cli --en` gir rapport og JSON på engelsk.

## [2.13.1] - 2026-10-26

Ikke testet på Windows.

### Sikkerhet
- **Middels: godkjentlista kunne lures med navn som en angriper styrer.** En ukjent AI-utvidelse fikk typen
  «Nettleserutvidelse» og ikke «Ukjent AI». En utvidelse som kalte seg det samme som et godkjent produkt, for eksempel
  «Microsoft 365 Copilot», kunne derfor bli grønn, også med tilgang til alle nettsider. Det samme gjaldt navn på
  prosjektmapper og modeller i mapper med samme navn som et godkjent domene. Nå godkjennes navn bare når de kommer
  fra regelsettet eller fra et gjenkjent nettsted, og domener godkjennes bare mot målte forbindelser og nettstedsfunn,
  aldri mot filstier (`Risikoregler.Godkjent`).
- Regex i godkjentlista har en tidsgrense på 1 sekund. Den gjelder også `AISkanner.Cli`.

### Rettet
- Ukjente lokale AI-servere får nå typen «Ukjent AI». Sjekken `k == "AI-server"` i `Risikoregler.Type` slo aldri til
  og er fjernet. Serverne var røde også før, men som skygge-AI.

## [2.13.0] - 2026-10-26

Ikke testet på Windows.

### Endret
- Overskriften teller AI-modeller, og under står nettsteder, utvidelser og apper, for eksempel «N AI-modeller,
  N AI-nettsteder, N nettleserutvidelser og N AI-apper og agenter» (`Oversikt.Telling`). Samme telling står i rapporten.
- Rapporten får et eget filnavn med tidspunkt ned til sekundet (`AI-rapport_<PC>_<dato>_<tid>.txt`) og skriver aldri
  over en rapport som finnes fra før. Da legges (2), (3) osv. til.
- Toppen av rapporten viser når søket ble kjørt og når rapporten ble laget.

### Lagt til
- IP-adressene hver forbindelse gikk til (høyst 8 per mål), i detaljvisningen.

## [2.12.0] - 2026-10-26

Ikke testet på Windows.

### Lagt til
- Startskjermen har to valg i én knapp: den runde knappen i midten søker som bruker, og ringen rundt søker som
  administrator. Søk som administrator starter programmet på nytt med Windows' godkjenning (UAC) og gir mer data:
  datamengde, og programmer som kjører som administrator.
- Resultatet og rapporten viser om søket ble kjørt som bruker eller som administrator («Søkt som»).
- Melding når brukeren sier nei i godkjenningen.

## [2.11.0] - 2026-10-26

Sikkerhetsherding etter en gjennomgang av koden i 2.10. Brukeren ser ingen endring. Ikke testet på Windows.

### Sikkerhet
- **Høy: DLL-kapring.** Vinduet tar arbeidsmappa ut av DLL-søket (`SetDefaultDllDirectories` og `SetDllDirectory("")`
  i `src/AISkanner/Program.cs`). En falsk `winsqlite3.dll`, `iphlpapi.dll`, `wintrust.dll` eller `dnsapi.dll` i mappa
  programmet startes fra, blir ikke lenger lastet. `WebView2Loader.dll` lastes fortsatt fra programmappa.
- **Middels: falsk Utforsker.** «Vis» starter Utforsker med full sti (`%WINDIR%\explorer.exe`) i stedet for bare
  `explorer.exe` (`Hovedvindu.cs`).
- **Middels: minnebruk ved lokal HTTP.** Svar fra lokale porter er begrenset til 4 MB (`MaxResponseContentBufferSize`
  i `Sanntid.cs` og `AISkanner.Cli`). Et ondsinnet lokalt program kan ikke lenger fylle minnet med et svar på flere GB.
- **Lav: sti-traversering.** Språkkoden (`default_locale`) fra manifestet til en nettleserutvidelse må være en vanlig
  språkkode før den brukes i en sti (`Skanner.cs`). `..\..\` kan ikke lenger peke ut av `_locales`.
- **Lav: ReDoS.** Alle regulære uttrykk i vinduet har en tidsgrense på 2 sekunder. En ondsinnet `ai-modeller.yar`
  kan ikke lenger henge programmet.
- DLL-søket og regex-tidsgrensen gjelder bare vinduet. Kommandolinjen er et IT-verktøy for kontrollerte miljøer.
- Parserne for GGUF, safetensors, ONNX og pickle er testet med misformede og store filer. De hang ikke og krasjet ikke.

### Kjente svakheter som ikke er rettet
- Godkjentlista sammenlignet med navn og stier som brukeren selv kan styre (middels). Rettet i 2.13.1.
- Programmet er ikke signert.

## [2.10.0] - 2026-10-26

Ikke testet på Windows.

### Lagt til
- Fast risikomodell i `Risikoregler.cs`, som kjøres som siste steg i hvert søk. Hvert funn får **Type**,
  **Risikogrunn** (én setning) og **Kommer fra** (selskap og land).
- Godkjentliste fra IT. Filen `godkjent-ai.txt` ligger ved siden av programmet (ett navn eller domene per linje),
  eller IT kan bruke `godkjentAi` i `regler.json`. AI på lista blir grønn.
- `selskapsland` i `regler.json`: kobler selskap og produkt til hjemland, for feltet «Kommer fra».
- Ny resultatskjerm med kolonnene **AI · Risiko · Type · Ligger her · Sender data til**.
  Over tabellen står antallet og en rød, gul og grønn fordelingslinje.
- I detaljvisningen står **Kommer fra → Sender data til**, risikogrunnen og hele stien.

### Endret
- **Ukjent AI og skygge-AI er alltid røde.** Skygge-AI er *AI som ikke er lagt inn av Windows, en signert
  leverandør eller IT*. Det gjelder AI-nettsteder, nettleserutvidelser, agenter, kodeverktøy, AI-apper,
  modeller brukeren har lagt inn selv og AI-nøkler. På en jobb-PC uten godkjentliste blir derfor de fleste funn røde.
- Godkjentlista overstyrer aldri disse: ukjent AI, farlige modellfiler og AI som sender data til høyrisikoland.
  De er røde uansett.
- Høyrisikoland i «Sender data til» vises i rødt.

## [2.9.1] - 2026-10-26

### Endret
- Tekstrapporten viser risiko som 🔴 HØY, 🟡 MIDDELS og 🟢 LAV per AI, både i oversikten og i detaljene,
  og antallet per farge øverst. Fila lagres som UTF-8 med BOM, så Notisblokk viser fargene. Ellers er rapporten uendret.

## [2.9.0] - 2026-10-26

Ikke testet på Windows.

### Lagt til
- Full YARA-motor i C# (`src/AISkanner.Core/Yara/`), uten libyara og uten ekstra DLL:
  - YARA 4-syntaks: tekststrenger (`nocase`, `wide`, `ascii`, `fullword`, `xor`, `base64`, `base64wide`, `private`),
    hex med jokertegn, nibbles, `~`, hopp og alternativer, og regex (`/i`, `/s`, også `wide`).
  - Alle betingelser: `of`, `for … of`, `for … in`, `at`, `in`, `#`, `@`, `!`, regning, bitoperasjoner,
    `contains` og `matches`, regelreferanser, regelsett, `global` og `private`.
  - Modulene `pe`, `math`, `hash`, `time`, `string` og `console`.
  - Alle strenger i alle regler søkes i én runde (Aho-Corasick). Lange hex-hopp deles i kjeder, slik YARA gjør det.
- `AISkanner.Cli --yara regler.yar fil …`, som skriver samme format som `yara.exe`.
- `verktoy/sammenlign-yara.py` og `tests/yara/`, som sammenligner motoren med ekte YARA.
  Testet mot YARA 4.5.4 med 134 regler, uten avvik.

### Endret
- YARA-leseren fra 2.7 (`Yara.cs`) er erstattet av den nye motoren.
- Fart: en tung test på en fil på 100 MB gikk ned fra 11 s til 3 s. AI-reglene tar 0,6 s på samme fil.

### Kjente begrensninger
- Modulene `dotnet`, `elf`, `macho`, `magic` og `cuckoo` mangler. De gir «udefinert», slik YARA gjør uten modulen.
- `pe.version_info` er tom, og signaturfeltene i `pe` er forenklet.

## [2.8.0] - 2026-10-26

Ikke testet på Windows.

### Lagt til
- `Oversikt.cs`: én kort linje per funn med det viktigste på høyst tre ord, for eksempel «Skjult kode»,
  «Sender til Kina», «Ukjent utgiver» eller «AI-API åpent». Det farligste vinner. Lokasjonen vises kort,
  for eksempel «Chrome», «Nedlastinger» eller «Program Files\Lenovo».
- Tekstrapporten starter med samme oversiktstabell som skjermen.

### Endret
- Resultatet er én tabell med kolonnene **AI-modell · Risiko · Lokasjon**. Hele stien vises når du trykker på en rad.

### Fjernet
- Alle råd («Gjør:» og «Hva du bør gjøre»), både på skjermen og i rapporten. Programmet viser bare data.
- Fliser og sidebytting i resultatvisningen.

## [2.7.0] - 2026-10-26

Sist kjørt på ekte Windows. Gemini Nano i Chrome og OpenVINO-modeller fra Lenovo ble funnet.

### Lagt til
- YARA-regler for AI-modeller i den åpne fila `ai-modeller.yar`. Den er bygget inn i programmet, og ligger
  også ved siden av exe-fila, der IT kan endre den. Den kan kjøres med vanlig `yara.exe`.
  - Formatregler for GGUF, safetensors, PyTorch, pickle, Keras (HDF5 og v3), TFLite og OpenVINO.
  - Regler for farlige modeller: pickle som kaller `os.system`, `subprocess`, `exec`, `eval` eller nettverk,
    Keras Lambda-lag, GGUF-chatmaler med Python-internals (CVE-2024-34359) og Windows-programmer eller skall
    gjemt i modellfiler.
- Reglene kjøres på alle modeller som blir funnet (første 8 MB og siste 1 MB). Små pickle-, PyTorch-, Keras- og
  NumPy-filer sjekkes også (første 1 MB), men bare når de første 8 bytene viser riktig format.
- Nytt rødt funn: «Farlig AI-modellfil».
- Startskjermen sier at søket tar med kjente sikkerhetshull, AI-API-er og YARA-regler.

## [2.6.0] - 2026-10-26

### Lagt til
- 25 flere kjente AI-tjenester i `regler.json`, blant dem Mistral, Devin og ZeroGPT.

### Endret
- Søket starter rett fra én knapp, uten valg. Sjekken av sårbarheter (NVD) og historikk er alltid med.
  IT kan slå dem av med `--uten-nvd` og `--uten-historikk`.
- NVD-oppslaget kjører i bakgrunnen etter at resultatet vises, så søket venter ikke på nettet.
- Resultatet er én liste sortert etter risiko.
- Ukjente `.ai`- og «gpt»-nettsteder er samlet i ett gult funn, «Mulige AI-nettsteder (N)». Før ble hvert av dem
  et eget rødt funn. Et domenenavn alene beviser ikke at et nettsted er AI.
- Når flere domener i lista passer, vinner det lengste.

### Fjernet
- Bryterne på startskjermen.
- Faner og risikofilter i resultatet.

## [2.5.0] - 2026-10-26

Kjørt på ekte Windows.

### Lagt til
- **AI lagt inn av leverandører** (`Leverandor.cs`). Søket går gjennom AppData (Local, Roaming, LocalLow),
  ProgramData, Program Files, Program Files (x86), WindowsApps og SystemApps, og stopper etter maks 40 sekunder.
  AI kjennes igjen på modellfiler (`.onnx`, `.ort`, `.tflite`, `.litertlm`, `.dlc`, `.engine`, `.pte`, OpenVINO og andre)
  og på AI-motorer. Funnene samles per program.
- Leverandøren bekreftes med Authenticode (`Signatur.cs`, `WinVerifyTrust` uten nettoppslag) eller med
  `AppxManifest.xml` i mapper som bare Windows kan skrive til. Firmanavn i filinfo alene regnes ikke som bekreftet,
  og ubekreftet leverandør gir rødt.
- `leverandorAi` i `regler.json`. Oppføringer med `bekreftet: false` har mappenavn som ikke er sjekket på en ekte PC.
- **AI-API-er i Chrome og Edge** (`NettleserApi.cs`): status for Prompt API, Summarizer, Writer, Rewriter,
  Proofreader, Classifier og LiteRT-LM. Statusen bygger på policyer, nettleserversjon og modellmapper.
- Lesing av AI-flagg fra `Local State` (`Skanner.LesNettleserflagg`). Funksjonen er **av** som standard, og kan
  bare slås på med `--flagg` i kommandolinjeversjonen.
- Rapporten viser søketid og de tregeste sjekkene.

### Endret
- Nettlesermodeller og leverandør-AI er flyttet til gruppen «Skjult på PC».
- Filgjennomgangen fra 2.0 hopper over AppData, siden leverandørsøket dekker den.

### Ikke bekreftet
- At Chrome bruker policyen `BuiltInAIAPIsEnabled` på samme måte som Edge, de eksakte flaggnavnene, og om det
  finnes et eget «Classifier API».

## [2.4.0] - 2026-10-26

### Lagt til
- `NettleserModeller.cs`: finner AI-modeller som nettleserne laster ned, i alle Chromium-nettlesere og kanaler.
  Kjente mapper er blant andre `OptGuideOnDeviceModel` (Gemini Nano), `EdgeLLMOnDeviceModel`, `TranslateKit`,
  `screen_ai` og `SODA`. Ukjente mapper med modellinnhold blir også funnet.
- Første og siste besøk per AI-nettsted og profil, fra `visits` og `moz_historyvisits`.
- Første og siste spor per funn (`Funn.Forst` og `Funn.Sist`), på skjermen og i rapporten.
- Piltastene blar mellom funn. Funnsteder vises side for side, uten rulling.

### Endret
- Ryddigere oppsett med mindre tomrom.
- Maks 500 detaljer per funn.

### Rettet
- Gemini Nano ble ikke funnet av 2.3. Søket etter nettlesermodeller er skrevet om, og 2.7 finner modellen. Hva som var feil i 2.3, er ikke bekreftet.

## [2.3.0] - 2026-10-26

Kjørt på ekte Windows.

### Lagt til
- Tre grupper: **Lokal AI**, **Nettleser** og **Skjult på PC** (`Funn.Gruppe`), både i vinduet og i rapporten.
- Modellidentitet (`ModellGjenkjenning.cs`):
  - Familien (Llama, Qwen, DeepSeek, Gemma, Phi, Mistral m.fl.) leses av arkitektur og ordforråd, også når fila har fått nytt navn.
  - Når navnet og innholdet peker på hver sin familie, vises begge, for eksempel «DeepSeek, bygget på Qwen».
  - Sikkerhetsnivåene er *sikker*, *sannsynlig*, *bare navnet* og *ukjent*.
  - Modell-ID er SHA-256 når Ollama eller Hugging Face har lagret fila under hashen. Ellers er det et fingeravtrykk
    av størrelse, første MB og siste MB.
  - Ollama-manifester gir modellnavn.
- `modellfamilier` i `regler.json`.
- Registeret (`Register.cs`): AI-regler fra IT under `SOFTWARE\Policies`, lenkeprotokoller, programmer som åpner
  modellfiler, `App Paths`, høyreklikkmenyer, `RunOnce`, `OLLAMA_HOST` og `OLLAMA_ORIGINS`, og om mappen til Windows Recall finnes.

### Endret
- Ingenting lagres mellom søk. WebView2-mappen er unik per kjøring (`%LOCALAPPDATA%\AISkanner\Vindu-<pid>`),
  slettes når programmet lukkes, og rester ryddes ved neste start.

## [2.2.0] - 2026-10-26

### Lagt til
- **Hvor AI sender data** (`Trafikk.cs`, `Nettverk.cs`, `IpLand.cs`):
  - Åpne TCP-forbindelser per prosess hentes med `GetExtendedTcpTable`.
  - Vertsnavn hentes fra Windows' DNS-buffer, uten nye oppslag.
  - Land hentes fra en innebygd tabell (DB-IP Lite, CC BY 4.0, `ipland.bin`, bygget med `verktoy/lag-ipland.py`).
  - Cloudflare-adresser merkes «via Cloudflare».
- Målt datamengde per forbindelse med administrator (`SetPerTcpConnectionEStats`). Programmet startes på nytt
  med UAC bare når brukeren trykker på det.
- Nytt funn «Skygge-AI»: et program som ikke er kjent som AI, men som snakker med en AI-tjeneste.
- `aiTjenester` og `hoyrisikoLand` (CN, RU, IR, KP, BY) i `regler.json`, og `land` på `aiNettsteder`.
- Tekstrapport (.txt, åpnes i Notisblokk) og JSON-rapport.
- `AISkanner.Cli --test-nett fil.json` for å teste trafikklogikken uten Windows.

### Endret
- Alt på én skjerm uten rulling: fliser, en liste med sider og et detaljpanel.
- Søkeskjermen viser bare «Søker etter AI…».

## [2.1.0] - 2026-10-26

### Endret
- Programmet er krympet fra 159 MB (67 MB zip) til rundt 2 MB. Det bruker nå .NET Framework 4.8 i stedet for
  innebygd .NET 8. Kjernebiblioteket bygges for både `net48` og `net8.0`, og `net8.0` brukes bare til tester på Linux.
- Nettleserhistorikken leses med SQLite-motoren i Windows (`winsqlite3.dll`, `WinSqlite.cs`), med `immutable`
  og skrivebeskyttet tilgang. Fila kopieres aldri.
- Alle sjekker kjører samtidig, og tiden for hver måles (`Skanner.Tider`). Filgjennomgangen stopper etter 45 sekunder.

### Lagt til
- Hvert funn viser hvor det ble funnet. Knappen «Vis» åpner stien i Utforsker, men bare stier som hører til et funn.
- Byggeløypa stopper hvis programmet blir større enn 10 MB.

### Fjernet
- Innebygd .NET 8-kjøretid og `Microsoft.Data.Sqlite`.

## [2.0.0] - 2026-10-26

### Lagt til
- Nytt, rent utseende med HTML i Microsoft Edge WebView2 (`ui/index.html`, bygget inn i programmet).
  Mørk modus følger Windows.
- AI gjenkjennes på innhold og oppførsel, ikke på navn (`Sanntid.cs`, `ModellFormat.cs`):
  - modellfiler gjenkjennes på de første bytene (GGUF, safetensors, PyTorch, ONNX, TFLite, Keras), med navn og
    størrelse fra GGUF- og safetensors-hodet
  - AI-motorer ved siden av programmer som kjører
  - lokale AI-servere: maks tre lesende `GET`-kall til `127.0.0.1`
  - Python- og Node-prosjekter med AI- og agentbiblioteker
  - AI-nøkler i miljøvariabler (bare navnet, aldri verdien)
- Nettleser-AI (`Nettsteder.cs`):
  - AI-nettsteder fra bruksspor (`site_engagement` i `Preferences`) og historikk. Bare AI-domener, antall besøk
    og tidspunkt beholdes, og bare i minnet.
  - Ukjente AI-nettsteder.
  - AI-modeller lagret av nettsider i IndexedDB.
- Ukjent AI er alltid rød.
- `Funn.Privat`: funn fra nettleserdata vises på skjermen, men lagres aldri automatisk.

### Endret
- Lista over kjente produkter gir bare navn og risiko. Den er ikke lenger hovedmåten AI blir funnet på.

### Fjernet
- Vinduet i WinForms.

## [0.4.0] - 2026-10-26

Kjørt på ekte Windows (jobb-PC, testen var godkjent og IT var varslet).

### Sikkerhet
- Prosesser åpnes nå med minst mulig tilgang (`PROCESS_QUERY_LIMITED_INFORMATION` og `QueryFullProcessImageName`).
  Versjon 0.3 åpnet alle prosesser med lesetilgang til minnet, også `lsass`. Det ligner passordtyveri og fikk
  Microsoft Defender og Sentinel til å stoppe programmet. Systemprosesser og Defender-prosesser røres ikke.
- Programmet pakker seg ikke lenger ut til `%TEMP%` og er ikke komprimert. Begge deler ligner skadevare.

## [0.3.0] - 2026-10-26

### Lagt til
- Skrevet om fra PowerShell til C#/.NET 8: `AISkanner.Core` (skannemotoren), `AISkanner` (WinForms-vindu) og
  `AISkanner.Cli` (JSON, exit-kode 0/1/2).
- `regler.json` er bygget inn i programmet. En egen `regler.json` ved siden av exe-fila overstyrer den.
- Kjører alltid som vanlig bruker (`asInvoker`).
- Kildekoden er gjort klar for åpen kildekode: MIT-lisens, README, `CODE_SIGNING.md` og byggeløype i GitHub Actions.
- Sjekken av sårbarheter mot NVD er flyttet over fra PowerShell (`Nvd.cs`). Den sender bare produktordet fra regelfila.

### Fjernet
- PowerShell-skript og `.bat`-oppstart.

### Kjent problem
- Ble stoppet av Microsoft Defender og Sentinel på en jobb-PC. Rettet i 0.4.

## [0.2.0] - 2026-10-26

PowerShell-prototype. Utgått.

### Lagt til
- `IT-INFO.txt` med hva skanneren leser, og hasher for godkjenning.

### Sikkerhet
- Sperre i koden mot å åpne passord, informasjonskapsler og historikk i nettleseren.

## [0.1.0] - 2026-10-26

PowerShell-prototype. Utgått.

### Lagt til
- Første versjon: ett vindu med én Søk-knapp og funn sortert etter rød, gul og grønn risiko.
- Finner lokale AI-verktøy, modellfiler, AI-servere åpne mot nettverket, AI-agenter (Claude Code, Codex, Cursor),
  AI-utvidelser i nettleserne og innebygd AI i Chrome og Edge.
- Risikoregler i en egen fil som kan redigeres.
- Valgfri sjekk av kjente sårbarheter mot NVD. Den sender bare produktnavnet.

[Ikke utgitt]: https://github.com/UUnreal/AIscanner/compare/v2.66.0...HEAD
