# Kodesigneringspolicy

**Microsoft Store:** Store-utgaven er signert av Microsoft. Byggeløypa (`.github/workflows/bygg.yml`, jobben `store`)
lager en usignert MSIX-pakke av den samme `AISkanner.exe`. Pakken lastes opp i Partner Center, og Microsoft signerer
den før den kommer ut i Store.

**GitHub:** `AISkanner.exe` på GitHub er ikke signert. Kontroller fila mot `SHA256.txt` i samme utgivelse.
Jobben `signering` har et steg for SignPath Foundation, men det er ikke satt opp, og ingen utgivelse er signert med det.

- Alle exe-filer og pakker bygges automatisk av GitHub Actions fra kildekoden i dette repoet. Ingenting bygges for hånd.
- En utgivelse startes bare for hånd («Run workflow») på `main`, etter at bygg- og sikkerhetsjobben er grønne.
- Utgitte versjoner er låst (immutable releases) og kan ikke endres.
- `main` og versjonstagger er låst: endringer bare via pull request med grønn byggeløype, ingen sletting eller omskriving.
- GitHub Actions kjører bare steg som er låst til full commit-SHA.
- Roller: Forfattere, Gjennomgåere og Godkjennere: Jørund (vedlikeholder).
- Alle med skrivetilgang må ha tofaktorinnlogging på GitHub.

## Personvern
Programmet sender ingenting ut: ingen DNS-oppslag og ingen nettverkskall. Det bare leser.
PC-navn, brukernavn og filstier sendes aldri. Rapporter lagres bare lokalt når brukeren ber om det.
Se [IT-INFO.md](IT-INFO.md) og [SECURITY.md](SECURITY.md).

## Installasjon og avinstallasjon
Exe-fila installeres ikke og endrer ingenting på maskinen. Slett mappa med AISkanner.exe for å fjerne den.
Store-utgaven fjernes som andre Store-apper, under Innstillinger → Apper.
