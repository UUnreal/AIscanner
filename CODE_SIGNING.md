# Kodesigneringspolicy

Målet er at alle utgivelser av AISkanner.exe signeres gjennom [SignPath Foundation](https://signpath.org),
med gratis sertifikat fra [SignPath.io](https://signpath.io). Til det er godkjent, er utgivelsene usignerte.

Free code signing provided by [SignPath.io](https://about.signpath.io), certificate by [SignPath Foundation](https://signpath.org).

- Alle exe-filer bygges automatisk av GitHub Actions fra kildekoden i dette repoet (`.github/workflows/bygg.yml`).
- Signering skjer bare når utgivelsen startes for hånd («Run workflow») på `main`, etter at bygg- og sikkerhetsjobben er grønne.
  Jobben `signering` sjekker at signaturen er gyldig og fra SignPath Foundation før utgivelsen lages.
- Hver utgivelse må godkjennes manuelt før signering.
- `main` og versjonstagger er låst: endringer bare via pull request med grønn byggeløype, ingen sletting eller omskriving.
- GitHub Actions kjører bare GitHubs egne steg og SignPath-steget, alle låst til full commit-SHA.
- Roller: Forfattere, Gjennomgåere og Godkjennere: Jørund (vedlikeholder).
- Alle med skrivetilgang må ha tofaktorinnlogging på GitHub.

## Personvern
Programmet sender ingenting ut: ingen DNS-oppslag og ingen nettverkskall. Det bare leser.
PC-navn, brukernavn og filstier sendes aldri. Rapporter lagres bare lokalt når brukeren ber om det.
Se [IT-INFO.md](IT-INFO.md) og [SECURITY.md](SECURITY.md).

## Installasjon og avinstallasjon
Programmet installeres ikke og endrer ingenting på maskinen. Slett mappa med AISkanner.exe for å fjerne det.
