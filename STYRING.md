# Styring av AI-skanner (FindHiddenAI)

Dette dokumentet styrer alt arbeid med prosjektet. Her står det som gjelder nå. Fulle tekster er Jørunds «AIscanner – Permanent Project Instructions» (18.11.2026) og «FindHiddenAI – Masterprompt 1.0» (20.11.2026), kortet ned nedenfor. Der de to sier noe annet enn **Vedtak**, gjelder vedtaket.

## 1. Faste regler

- **Bare lesing.** PC-en endres aldri. Ingenting lagres, lastes opp eller sendes ut. Ingen telemetri. Ingen nye nettverkskall (bare localhost for Vakt).
- **Aldri les** passord, informasjonskapsler, skjemadata, tokens eller nøkkelverdier, prosessminne eller lsass, prompter eller chat, e-post, lyd eller innhold i dokumenter.
- **Ingen AI i skanneren.** Bare faste regler med kilde: filformat, YARA, regelfil og kjente adresser.
- **Bevis før navn.** Bekreftet betyr innhold eller målt oppførsel. Sannsynlig betyr to uavhengige spor, eller treff på en verifisert regel. Mulig spor betyr bare navn, sti eller ett spor; det telles ikke og blir aldri rødt. Ukjent forblir ukjent: identitet, opphav og leverandør diktes aldri opp. Er produktet kjent men ikke bekreftet, står det «Ikke bekreftet», ikke «Ukjent».
- **Ekte navn** når de kan bestemmes (fra modellfila, signaturen eller produktets offisielle navn). Ellers «Navn: ukjent».
- **Hver regel** har ID, kilde, en positiv test, en negativ test og en merknad om falske funn (`regler.json`, `--kontroll`).
- **Hver sjekk** synes i grensesnittet (Tilgangslogg). Null funn betyr aldri null AI. Det som ikke er målt, står som «ikke bekreftet». Ble det bare gjort et DNS-oppslag, står det «Bare slått opp».
- **Opphav er et faktum, ikke en risiko (16.12.2026):** en lokal modell fra Kina, Russland, Iran eller Nord-Korea blir ikke rød på landet alene. Detaljene og rapporten viser «Utviklet av: X (Land)». Data sendt til disse landene er fortsatt rødt. Et godkjent produkt overstyrer aldri en alvorlig fare.
- **Minst mulig kode og færrest mulig tokens**, men aldri på bekostning av sikkerhet, korrekthet eller sjekker.
- **Sikkerhet ved hver endring:** Semgrep, gitleaks og avhengigheter, i tillegg til egen gjennomgang.
- **Påstå aldri at noe er testet på Windows** når det ikke er det. CHANGELOG skiller «testet på virtuell Windows» fra «ikke testet».
- Ingen AISkanner.exe.config. Antall funn nevnes aldri i repoet. Grensesnittet er rolig og enkelt, uten forstørrelsesglass og gnister.
- Nettsiden følger WCAG 2.1 AA og har automatisk mørk modus.

## 2. Vedtak (med dato)

- 2026-11-18: Merge til main når CI er grønn. Dette overstyrer «ingen commit, push eller release» i begge dokumentene.
- 2026-11-18: Deepfake og stemmekloning blir røde. Navn på avhengigheter i prosjektfiler kan leses. Vakt følger Ollama, LM Studio og llama.cpp, bare med lesing. Agentkommandoer vises maskert, med en «Vis kommando»-knapp. En agent som kjører kommandoer uten å spørre, blir rød.
- 2026-11-18: Testlaben er en virtuell Windows-maskin i CI, i tillegg til en rask sjekk på Jørunds PC før store versjoner.
- 2026-11-20: Ingen lesing av prosessminne eller innlastede DLL-er i andre prosesser. Skann lagres aldri, så det blir ingen sammenligning over tid. Dette er avvist fra masterprompten.
- 2026-11-20: Avvist for godt: prompter i sanntid og avlytting av HTTPS.
- 2026-11-20: PowerShell-historikk kan leses, men bare navnet på kjente AI-verktøy vises, aldri kommandoen.
- 2026-11-20: Ukjente funn får en Opphav-blokk: navn, hvem som laget det, nedlastingskilde, hvor data sendes (målt, med innebygd IP-database) og SHA-256.
- 2026-11-20: Microsoft Store ble satt på pause. Opphevet 29.11, se under.
- 2026-11-29: Programmet er gratis. Ingen lisens, ingen betaling. Det distribueres gjennom Microsoft Store, som signerer pakken.
- 2026-12-02: Ingen snarveier forbi Windows' egne sikkerhetssjekker. Varselet om ukjent utgiver løses med Store-pakken, ikke ved å omgå det.
- 2026-12-04: Systemkurv og bakgrunnsmodus er tatt bort for godt. Ingen varsler. Ingen egen installasjonspakke.
- 2026-12-04: Dekningen for versjon 1 er låst (kapabilitetslista). En ny sjekk legges bare til når en ekte bruker har savnet den, eller Jørund har sett verktøyet i et ekte miljø, ikke fordi en AI-modell foreslo den. Markedet gjennomgås ukentlig.
- 2026-12-04: Utgivelse bare fra main med «Run workflow». Utgitte versjoner er låst og kan ikke endres.
- 2026-12-12: Hver AI-trussel fra den ukentlige gjennomgangen legges inn uten å spørre, men bare med primærkilde (Bekreftet), konkrete spor (IOC) og hele feilsjekken i §5. Nye verktøy og agenter følger fortsatt regelen om låst dekning.
- 2026-12-16: Programmet er godkjent og ute i Microsoft Store. Store-oppdateringer samles, kritiske rettinger sendes med en gang.

## 3. Utgivelse

1. PR med grønn CI: bygg, store, sikkerhet, ytelse og laben, og oppdatert dokumentasjon (port 10 i §5). Kjør `--kontroll` og `--selvtest` før push.
2. Squash-merge. Etter en squash av en commit med falske testnøkler legges squash-SHA-en til i `.gitleaksignore` før det bes om tag.
3. Vent til bygg og sikkerhet er grønne på main.
4. «Lag vX.Y.Z nå» med lenken `https://github.com/UUnreal/AIscanner/actions/workflows/bygg.yml`: Jørund trykker «Run workflow», lar grenen stå på `main` og skriver `X.Y.Z`. Claude kan ikke starte utgivelser, lage tagger eller endre releaser.
5. Jobben lager taggen på commiten som ble bygd, laster opp filene til et utkast og publiserer det som siste release. En utgitt versjon kan aldri endres (immutable releases), så en feil gir nytt versjonsnummer.
6. Bare exe-fila: AISkanner.exe og SHA256.txt. Sjekk SHA-256 og lever som `AISkanner-X.Y.Z.exe`.
7. Store-oppdatering: MSIX-pakken fra artefakten `AISkanner-store` i samme kjøring lastes opp i Partner Center. Microsoft signerer den.

Hvordan byggeløypa og laben fungerer steg for steg, står i [docs/ARKITEKTUR.md](docs/ARKITEKTUR.md#bygg-test-og-utgivelse).

## 4. Arbeidsmåte (kortet ned fra masterprompten)

- Roller: Windows-sikkerhetsforsker, forsker på omvendt utvikling av AI, deteksjonsingeniør, arkitekt og uavhengig revisor. Utfordre egne antakelser, og si fra når en metode ikke virker.
- Finn AI-funksjon, ikke bare AI-navn. Det gjelder også AI som er innebygd, skjult, lokal, i skyen, i skript, i Office, i nettleseren, i agenter og MCP, i WSL og Docker, og AI som lastes ned midlertidig.
- Bruk primærkilder: Microsoft Learn, MITRE ATT&CK, NIST, OWASP, leverandørenes dokumentasjon, GitHub og MCP-spesifikasjonen. Dikt aldri opp stier, nøkler eller porter. Det som ikke kan bekreftes, merkes «ikke bekreftet».
- Dekningskart A–T med status per kategori (`Kategoristatus.cs`) og kapabilitetsmatrisen (`ai-skanner/dekning/kapabiliteter.md`). Sjekk hver ny idé mot dem før noe bygges.
- Selvrevisjon før store valg: Hva overser vi? Kan AI kjøre uten disse sporene? Skiller vi evne fra bruk? Samler vi mer enn nødvendig? Finnes det en enklere løsning?

## 5. Feilsjekk før hver utgivelse

Kjøres på hver versjon, som en profesjonell utvikler ville gjort det. Hver port må være grønn før neste. Feiler en port, rettes koden, aldri testen.

| # | Port | Hva | Hvem/hvor |
|---|------|-----|-----------|
| 1 | Bygg | Kompilerer uten feil, sårbare pakker (`dotnet list package --vulnerable`) | CI `bygg` |
| 2 | Statisk analyse | Semgrep (C#, arbeidsflyter, HTML/JS, hemmeligheter), gitleaks i hele historikken | CI `sikkerhet` + lokalt før push |
| 3 | Regler | `--kontroll` (hver regel: positiv og negativ test) og `--selvtest` | CI `bygg` |
| 4 | Gjennomgang med flere modeller | Uavhengige gjennomganger av endringene, hver med sin linse: krasj og heng, sikkerhet (AI-securevibe, OWASP, CWE Top 25, SDL, WebView2), Microsoft Store-krav, falske funn og bom, tilgjengelighet, ytelse. Funn slås sammen, hvert funn sjekkes mot koden før det rettes | Claude, før PR |
| 5 | Angrepstest | XSS-test av vinduet (hvert felt får skript som innhold), fiendtlige filer til tolkerne | CI `sikkerhet` |
| 6 | Vindu | `--vindutest` i lys og mørk: vinduet tegnes, skjermbilde som bevis | CI `bygg` |
| 7 | Lab | Ren Windows-maskin + ekte AI-installasjoner: treff mot fasit, null falske røde på ren maskin, skann under 15 min | CI `Testlab` |
| 8 | Ytelse | Fullt søk og lastetest, sammenlignet med forrige versjon (CPU-mål, ikke disktid) | CI `ytelse` |
| 9 | Store | MSIX bygges, WACK består, bare `runFullTrust`, installert pakke kjører `--lastetest` | CI `store` |
| 10 | Dokumentasjon | CHANGELOG har seksjon for versjonen. README, IT-INFO, SECURITY, CONTRIBUTING, STYRING, ARKITEKTUR og REGELFILER stemmer med endringen: ny kodefil, ny sjekk, ny CI-jobb, ny tilgang eller nytt vedtak. Støttet versjon i SECURITY.md følger siste versjon | Claude i PR-en |
| 11 | Merge | Squash-merge, vent til main er grønn, så «Run workflow» med versjonen | Claude → Jørund |
| 12 | Ekte PC | Jørund kjører adminskann på egen PC før store versjoner: tid, svart/blankt vindu, nye funn | Jørund |

Det sandkassen ikke kan teste, skrives i CHANGELOG som «ikke testet»: Windows 11 26H2, ekte GPU/NPU, Recall, adminskann fra Store-pakken.
