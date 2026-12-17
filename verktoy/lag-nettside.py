# Lager den engelske nettsiden docs/en/index.html fra docs/index.html, og skriver søkemotordelen (<!-- seo -->) i begge.
# docs/index.html er kilden: endre bare den, og kjør  python3 verktoy/lag-nettside.py  etterpå.
# CI kjører skriptet og stopper hvis docs/ ikke er i takt.
import json, pathlib

DOCS = pathlib.Path(__file__).resolve().parent.parent / "docs"
NETT = "https://findhiddenai.com/"
STORE = "https://apps.microsoft.com/detail/9N1LCHBBT33G"
SPRAK = {
    "no": dict(url=NETT, locale="nb_NO", bilde="deling-no.jpg", valuta="NOK",
               tittel="Finn AI-agenter og skjult AI på PC-en | FindHiddenAI",
               beskrivelse="Gratis Windows-program som finner AI-agenter, MCP-servere, lokale AI-modeller og skygge-AI på PC-en, og viser hvor dataene sendes. Leser bare, lagrer ingenting.",
               bildetekst="FindHiddenAI viser AI-en på PC-en og hvor dataene går."),
    "en": dict(url=NETT + "en/", locale="en_US", bilde="deling-en.jpg", valuta="USD",
               tittel="Find AI agents and shadow AI on your PC | FindHiddenAI",
               beskrivelse="Free Windows tool that finds AI agents, MCP servers, local AI models and shadow AI on your PC, and shows where the data goes. Read-only, stores nothing.",
               bildetekst="FindHiddenAI shows the AI on your PC and where the data goes."),
}
# Semgreps «missing-integrity» treffer alle <link> med full adresse. Disse laster ingenting, de bare peker ut adressene.
LENKE = "<!-- nosemgrep -->"


def seo(l):
    s, a = SPRAK[l], SPRAK["en" if l == "no" else "no"]
    ld = {"@context": "https://schema.org", "@graph": [
        {"@type": "WebSite", "name": "FindHiddenAI", "url": NETT, "inLanguage": ["no", "en"]},
        {"@type": "SoftwareApplication", "name": "FindHiddenAI", "url": s["url"], "inLanguage": l,
         "description": s["beskrivelse"], "applicationCategory": "SecurityApplication",
         "operatingSystem": "Windows 10, Windows 11", "isAccessibleForFree": True,
         "offers": {"@type": "Offer", "price": "0", "priceCurrency": s["valuta"]},
         "downloadUrl": STORE, "installUrl": STORE, "image": NETT + s["bilde"],
         "license": "https://opensource.org/licenses/MIT",
         "author": {"@type": "Person", "name": "Jørund", "url": "https://no.linkedin.com/in/jorund"},
         "sameAs": [STORE, "https://github.com/UUnreal/AIscanner"]}]}
    return "\n".join([
        "<!-- seo -->",
        f"<title>{s['tittel']}</title>",
        f'<meta name="description" content="{s["beskrivelse"]}">',
        f'<link rel="canonical" href="{s["url"]}"> {LENKE}',
        f'<link rel="alternate" hreflang="no" href="{SPRAK["no"]["url"]}"> {LENKE}',
        f'<link rel="alternate" hreflang="en" href="{SPRAK["en"]["url"]}"> {LENKE}',
        f'<link rel="alternate" hreflang="x-default" href="{SPRAK["en"]["url"]}"> {LENKE}',
        '<meta property="og:type" content="website">',
        '<meta property="og:site_name" content="FindHiddenAI">',
        f'<meta property="og:title" content="{s["tittel"]}">',
        f'<meta property="og:description" content="{s["beskrivelse"]}">',
        f'<meta property="og:url" content="{s["url"]}">',
        f'<meta property="og:locale" content="{s["locale"]}">',
        f'<meta property="og:locale:alternate" content="{a["locale"]}">',
        f'<meta property="og:image" content="{NETT}{s["bilde"]}">',
        '<meta property="og:image:width" content="1200">',
        '<meta property="og:image:height" content="630">',
        f'<meta property="og:image:alt" content="{s["bildetekst"]}">',
        '<meta name="twitter:card" content="summary_large_image">',
        '<script type="application/ld+json">' + json.dumps(ld, ensure_ascii=False) + "</script>",
        "<!-- /seo -->"])


def bytt_seo(html, l):
    a, b = html.index("<!-- seo -->"), html.index("<!-- /seo -->") + len("<!-- /seo -->")
    return html[:a] + seo(l) + html[b:]


kilde = DOCS / "index.html"
no = bytt_seo(kilde.read_text(encoding="utf-8"), "no")
assert no.count('<html lang="no">') == 1, "docs/index.html må starte med <html lang=\"no\">"
kilde.write_text(no, encoding="utf-8", newline="\n")
(DOCS / "en").mkdir(exist_ok=True)
en = bytt_seo(no.replace('<html lang="no">', '<html lang="en">'), "en")
(DOCS / "en" / "index.html").write_text(
    en.replace("<!-- seo -->", "<!-- Laget av verktoy/lag-nettside.py fra docs/index.html. Ikke endre her. -->\n<!-- seo -->", 1),
    encoding="utf-8", newline="\n")
