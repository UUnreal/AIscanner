# AI-skanner

**Finner AI på en Windows-PC, også den du ikke vet om, og viser hvor risikabel den er.**
*Finds AI on a Windows PC, including the kind you don’t know about, and shows how risky it is.*

**Bare for Windows 10 og 11.** Virker ikke på Mac, Linux eller mobil. *Windows only.*

[**Microsoft Store**](https://apps.microsoft.com/detail/9N1LCHBBT33G) · [**⬇ Last ned AISkanner.exe**](https://github.com/UUnreal/AIscanner/releases/latest/download/AISkanner.exe) · [findhiddenai.com](https://findhiddenai.com) · [Prøv demoen](https://findhiddenai.com/demo.html)

> [!WARNING]
> **Den eneste offisielle versjonen** kommer fra [Microsoft Store](https://apps.microsoft.com/detail/9N1LCHBBT33G) (ID 9N1LCHBBT33G), [findhiddenai.com](https://findhiddenai.com) og dette repoet, [github.com/UUnreal/AIscanner](https://github.com/UUnreal/AIscanner). Kopier med samme eller lignende navn andre steder er ikke laget herfra og kan inneholde skadevare. Ikke kjør dem. Store-versjonen er signert av Microsoft.
> *The only official version comes from the Microsoft Store, findhiddenai.com and this repository. Copies with the same or a similar name elsewhere may contain malware.*

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/demo-mork.webp">
  <img src="docs/demo-lys.webp" alt="Programvinduet til AI-skanner med AI sortert etter høy, ukjent, middels og lav risiko" width="800">
</picture>

<sub>Programmets eget vindu, vist med eksempeldata.</sub>

- **Leser bare.** Endrer, sletter og installerer ingenting. Lagrer ingenting mellom søk.
- **Sender ingen persondata.** PC-navn, brukernavn, stier og funn sendes aldri ut.
- **Ingen AI inni.** Faste, åpne regler. Samme PC gir samme svar.
- **Åpen kildekode, MIT.** Alle endringer blir gjennomgått og godkjent av vedlikeholderen før de kommer inn.
- **Sikkerhetstestet** med gitleaks, Semgrep og sårbarhetssjekk av avhengigheter før hver utgivelse.
- **I Microsoft Store**, signert av Microsoft. Eller som én fil uten installasjon fra GitHub; den er ikke signert, så SmartScreen varsler ved første start.

## Innhold

- [Hva den finner](#hva-den-finner)
- [Kom i gang](#kom-i-gang)
- [Risiko](#risiko)
- [Personvern og sikkerhet](#personvern-og-sikkerhet)
- [Tilpasse for en bedrift](#tilpasse-for-en-bedrift)
- [Kommandolinje](#kommandolinje)
- [Bygge selv](#bygge-selv)
- [Begrensninger](#begrensninger)
- [Status](#status)
- [Dokumentasjon](#dokumentasjon)

## Hva den finner

Funnene deles i fire grupper.

| Gruppe | Eksempler |
|---|---|
| **Lokal AI** | Modellfiler (GGUF, safetensors, PyTorch, ONNX, TFLite, Keras), også uten navn. Lokale AI-servere som Ollama og LM Studio. Programmer med AI-motor (llama.cpp, ONNX Runtime, PyTorch, OpenVINO; DirectML bare sammen med en av dem). |
| **Nettleser** | AI-nettsteder som er brukt (bruksspor og historikk), AI-utvidelser og ukjente AI-nettsteder. |
| **Skjult på PC** | AI-agenter og kodeverktøy, AI lagt inn av leverandører (Microsoft, NVIDIA, Adobe, PC-produsenten), nettlesermodeller som Gemini Nano, AI-API-er i Chrome og Edge, AI-nøkler, registeret og programmer som sender data til AI-tjenester i det skjulte. |
| **Ukjente AI-spor** | MCP-servere, «godkjenn alt» og hooks i AI-agenter, AI-servere brukt fra andre maskiner, ukjente programmer som snakker med AI, agentøkter som har vært borti nøkler, skjulte tegn i CLAUDE.md og AGENTS.md, ferdigheter som laster ned kode, agenter i autostart med farlige flagg, kjente dårlige pakker, filer og domener, mønstre fra kjente angrep på AI-agenter (ATR), AI-verktøy med kjent sikkerhetshull, AI-trafikk sendt til en annen vert, og (Vakt) hva AI-agentene gjør live mens vinduet er åpent. Alltid røde. Bare tider og stier, aldri innhold. |

For hver AI viser skanneren:

- **Type**, for eksempel lokal modell, AI-nettsted, AI-agent, fra leverandør eller godkjent av IT.
- **Ligger her**: kort sted i tabellen og full sti når du trykker. Knappen «Vis» åpner stedet i Utforsker.
- **Kommer fra**: selskapet og landet bak, fra signatur, modellfamilie eller tjenestelisten.
- **Sender data til**: land og tjenester programmet er koblet til akkurat nå, fra Windows' egne tabeller.
  Med administrator måles også hvor mye data som sendes.
- **Modellidentitet**: familien (Llama, Qwen, DeepSeek, Gemma, Phi, Mistral m.fl.) leses av arkitektur og ordforråd.
  Hver modell får en ID som er lik på alle PC-er (SHA-256 eller fingeravtrykk).
- **Farlige modeller**: YARA-regler finner modeller som kjører kode når de lastes. Reglene ligger i den åpne fila
  [`ai-modeller.yar`](src/AISkanner.Core/ai-modeller.yar).

## Kom i gang

1. Installer fra [Microsoft Store](https://apps.microsoft.com/detail/9N1LCHBBT33G), eller last ned `AISkanner.exe` fra GitHub. Det er én fil, ingen zip å pakke ut.
2. Start den. Programmet trenger ikke installasjon eller administrator.
3. Trykk den runde knappen i midten for å søke som bruker, eller ringen rundt for å søke som administrator.
   Som administrator får du også datamengde og programmer som kjører som administrator, men Windows ber om godkjenning.
   Søket starter. Filgjennomgangen stopper etter 45 sekunder uansett.
4. Trykk på en AI for å se detaljer. **Lagre rapport** lagrer en tekstfil (.txt) som åpnes i Notisblokk.

Krav: .NET Framework 4.8 og Microsoft Edge WebView2 Runtime. Begge følger med Windows 10 og 11.
Programmet er én fil på rundt 8 MB.

Exe-fila fra GitHub er ikke signert, så Windows SmartScreen viser en advarsel. Trykk «Mer info» og «Kjør likevel», eller bruk Store-utgaven.
På en jobb-PC må du spørre IT først (se [IT-INFO.md](IT-INFO.md)).

## Risiko

| Farge | Betyr | Eksempler |
|---|---|---|
| 🔴 Høy | Ukjent AI, skygge-AI med faresignal, farlig modellfil, data til høyrisikoland, AI åpen mot nettverket | Modell uten kjent familie, ChatGPT i nettleseren uten godkjenning, pickle med `os.system` |
| 🟡 Middels | Kjent AI fra Windows, nettleseren eller en signert leverandør, med noe å følge med på | Gemini Nano i Chrome, leverandørmodeller over 500 MB |
| 🟢 Lav | Kjent og bekreftet, eller godkjent av IT | AI på `godkjent-ai.txt`, signert leverandør-AI under 500 MB |

**Skygge-AI** er AI som ikke er lagt inn av Windows, en signert leverandør eller IT. Det gjelder AI-nettsteder,
nettleserutvidelser, agenter, kodeverktøy, AI-apper, modeller brukeren har lagt inn selv og AI-nøkler.
På en jobb-PC blir derfor de fleste funn røde helt til IT har fylt ut godkjentlista.

Se [docs/ARKITEKTUR.md](docs/ARKITEKTUR.md#risikomodell) for hele modellen.

## Personvern og sikkerhet

- **Leser bare.** Programmet endrer, sletter og installerer ingenting. Det kjører som vanlig bruker (`asInvoker`).
  Bare søk som administrator ber om det, og bare når du velger det.
- **Starter ingen skript eller kommandolinjer.** Bibliotekene ligger inne i exe-fila og lastes fra minnet. Bare Microsofts
  `WebView2Loader.dll` skrives til vindusmappa, som slettes. Ingenting skrives til `%TEMP%`.
- **Åpner aldri** passord, informasjonskapsler, `Web Data`, lommebøker i nettleseren eller verdien av API-nøkler.
  Det håndheves i koden (`Skanner.LovligeFiler`).
- **Nettleserhistorikken** leses direkte og skrivebeskyttet, og fila kopieres aldri. Bare AI-domener, antall besøk
  og tidspunkt beholdes, og bare i minnet. Fulle adresser og sidetitler beholdes aldri. Ingenting lagres av seg selv:
  bare rapporten du selv laster ned, viser AI-domenene, besøk og tider, så den viser hvor AI brukes.
- **Lagrer ingenting** mellom søk. Det eneste som blir igjen, er rapporten du selv laster ned, og revisjonsloggen
  hvis du velger Ja på startskjermen.
- **Ingen AI i programmet.** Funnene kommer fra faste regler (filformat, YARA, `regler.json` og kjente adresser),
  ikke fra en AI-modell. Samme PC og samme regler gir samme svar.
- **Datagrunnlag.** Knappen øverst til høyre i resultatet viser alt søket leste, hva det ikke fikk lest (nektet, låst,
  stoppet av antivirus, tidsgrense) og SHA-256 av reglene som ga resultatet.
- **Sender ingenting ut.** Ingen DNS-oppslag og ingen nettverkskall; bare lesing. PC-navn, brukernavn og
  stier forlater aldri PC-en. Lokale AI-servere spørres bare på `127.0.0.1`.

Se [SECURITY.md](SECURITY.md) for trusselmodellen og hvordan du melder fra om sårbarheter, og
[IT-INFO.md](IT-INFO.md) for nøyaktig hva som leses.

> **Jobb-PC:** Å lese ansattes nettleserhistorikk er innsyn etter e-postforskriften. Arbeidsgiver må følge
> reglene om kontrolltiltak eller slå av historikken med `--uten-historikk`.

## Tilpasse for en bedrift

Legg filer ved siden av `AISkanner.exe`. Da brukes de i stedet for de innebygde. Bare når programmet ligger utenfor
brukerens profil (for eksempel under Program Files): i Nedlastinger, på skrivebordet eller i OneDrive brukes alltid
de innebygde reglene, så en falsk regelfil som havner der ikke kan gjøre AI grønn.

| Fil | Hva den gjør |
|---|---|
| `godkjent-ai.txt` | AI bedriften har godkjent. Ett navn eller domene per linje. Blir grønt. |
| `regler.json` | Kjente produkter, AI-nettsteder, AI-tjenester, høyrisikoland, modellfamilier og selskapsland. |
| `ai-modeller.yar` | YARA-regler for modellfiler. Har fila en feil, brukes de innebygde reglene. |

Se [docs/REGELFILER.md](docs/REGELFILER.md) for format og eksempler.

## Kommandolinje

Vinduet tar disse valgene:

```
AISkanner.exe [--uten-historikk]
```

Kommandolinjeversjonen skriver JSON eller tekst. Den kan brukes til testing, eller til utrulling med for eksempel Intune:

```
AISkanner.Cli [--uten-historikk] [--regler sti\regler.json] [--txt] [--flagg]
AISkanner.Cli --yara regler.yar fil1 [fil2 …]
```

| Valg | Virkning |
|---|---|
| `--uten-historikk` | Leser ikke nettleserhistorikk. |
| `--regler <sti>` | Bruker en annen `regler.json`. |
| `--txt` | Skriver tekstrapport i stedet for JSON. |
| `--flagg` | Leser AI-flagg fra `Local State` i Chrome og Edge. Av som standard (se [SECURITY.md](SECURITY.md)). |
| `--yara` | Kjører YARA-regler på filer og skriver samme format som `yara.exe`. |
| `--selvtest` | Kjører selvtesten av risikologikken. Exit-kode 0 når alt er grønt. |

Exit-kode: `0` = ingen funn, `1` = bare gule eller grønne funn, `2` = minst ett rødt funn.

For mange PC-er (for eksempel med Intune) søker `AISkanner.exe --ut <mappe>` uten vindu og skriver én JSON-fil per PC
i mappa IT velger. `AISkanner.exe --sla-sammen <mappe>` samler dem i én CSV. Se [IT-INFO.md](IT-INFO.md).

## Bygge selv

Krever .NET 8 SDK. Den bygger også .NET Framework 4.8-programmet, også på Linux.

```
dotnet build AISkanner.sln -c Release
dotnet publish src/AISkanner -c Release -o publish
```

Byggeløypa (`.github/workflows/bygg.yml`) bygger på `windows-latest`, kjører en røyktest, stopper hvis programmet
er større enn 10 MB og skriver SHA-256 for alle filer til `SHA256.txt`. Se [CONTRIBUTING.md](CONTRIBUTING.md).
Alle jobbene, Store-pakken og testlaben er forklart i [docs/ARKITEKTUR.md](docs/ARKITEKTUR.md#bygg-test-og-utgivelse).

## Begrensninger

- Skanneren finner spor, ikke alt. Et tomt resultat betyr ikke at PC-en er fri for AI.
- Den skanner bare innlogget bruker.
- Filene inne i WSL leses ikke. MFT leses ikke.
- Forbindelser vises bare mens programmene er åpne. QUIC/UDP vises ikke.
- «Sender data til» viser hvor serveren står eller hvor selskapet hører hjemme, ikke nødvendigvis hvor dataene lagres.
- YARA-motoren mangler modulene `dotnet`, `elf`, `macho`, `magic` og `cuckoo`.
- Bare Windows. Mac og Linux er ikke støttet.
- Andre enheter på nettverket skannes ikke. Det står på gjøremålslista, men krever mer tilgang og godkjenning.

## Status

| Del | Status |
|---|---|
| Hver versjon | Bygges og testes på Windows i GitHub Actions: alle alarmer (`--kontroll`), falsk AI-agent (`--vakttest`), programmet slik det lastes ned (`--lastetest`), vinduet tegnes (`--vindutest`), fullt søk som administrator, og Store-pakken består Windows App Certification Kit og kjører som pakke. |
| Testlab | Ren Windows-maskin med ekte AI og ekte modeller, på hver endring i skanneren og hver natt. Avvik fra fasit stopper. |
| Ekte PC | Vedlikeholderen søker som administrator på egen Windows 11-PC før større versjoner. Det som ikke er testet, står under «Ikke testet» i [CHANGELOG.md](CHANGELOG.md). |
| YARA-motor | Testet mot YARA 4.5.4 med 134 regler, uten avvik. |
| Edge-modellmappe og `leverandorAi` med `bekreftet: false` | Mappenavnene er antatt, ikke sjekket på en ekte PC. |
| Kodesignering | Store-utgaven signeres av Microsoft. Exe-fila på GitHub er ikke signert ([CODE_SIGNING.md](CODE_SIGNING.md)). |

## Dokumentasjon

| Dokument | For hvem |
|---|---|
| [CHANGELOG.md](CHANGELOG.md) | Alle: hva som er endret i hver versjon |
| [IT-INFO.md](IT-INFO.md) | IT og sikkerhet: nøyaktig hva som leses, nettverk, EDR og godkjenning |
| [SECURITY.md](SECURITY.md) | Melde fra om sårbarheter, trusselmodell |
| [docs/ARKITEKTUR.md](docs/ARKITEKTUR.md) | Utviklere: komponenter, søkeflyt, risikomodell og YARA-motor |
| [docs/REGELFILER.md](docs/REGELFILER.md) | IT og utviklere: `regler.json`, `godkjent-ai.txt` og `ai-modeller.yar` |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Bidragsytere: bygging, testing, kodestil og utgivelser |
| [CODE_SIGNING.md](CODE_SIGNING.md) | Signeringspolicy |
| [STYRING.md](STYRING.md) | Faste regler, vedtak og feilsjekken før hver utgivelse |

## Lisens

MIT, se [LICENSE](LICENSE).
Landtabellen er IP to Country Lite fra [DB-IP.com](https://db-ip.com), lisensiert under CC BY 4.0.
Eiertabellen (IP → ASN og firma) er IP to ASN Lite fra [DB-IP.com](https://db-ip.com) og RouteViews, samlet av [ip-location-db](https://github.com/sapics/ip-location-db), lisensiert under CC BY 4.0. Den ligger i programmet; ingen IP sendes ut.
