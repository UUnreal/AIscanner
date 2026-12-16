// XSS-test av programvinduet (src/AISkanner/ui/index.html): hvert tekstfelt programmet sender til vinduet får
// HTML/skript som innhold. Testen feiler hvis noe av det kjøres eller blir HTML, eller hvis teksten ikke vises.
// Kjøres i CI (jobben «sikkerhet»): node tests/xss/xss.js src/AISkanner/ui/index.html
const { chromium } = require('playwright');
const P = (k) => `<img src=x onerror="window.__x=(window.__x||[]).concat('${k}')"><b class=XSS>${k}</b>"'>`;
(async () => {
  const b = await chromium.launch(); const pg = await b.newPage();
  const errs = []; pg.on('pageerror', e => errs.push(e.message));
  await pg.addInitScript(() => {
    const ls = []; window.__sendt = [];
    window.chrome = { webview: { addEventListener: (t, f) => ls.push(f), postMessage: m => window.__sendt.push(m) } };
    window.__motta = d => ls.forEach(f => f({ data: d }));
  });
  // Samme CSP som programmet bruker (Hovedvindu.cs): hash for hvert skript i stedet for 'unsafe-inline'
  const fs = require('fs'), os = require('os'), path = require('path'), crypto = require('crypto');
  let html = fs.readFileSync(process.argv[2], 'utf8');
  const hasher = [...html.matchAll(/<script>([\s\S]*?)<\/script>/g)].map(m => `'sha256-${crypto.createHash('sha256').update(m[1], 'utf8').digest('base64')}'`);
  if (!html.includes("script-src 'unsafe-inline'") || hasher.length !== 2) { console.log('XSS-TEST FEILET: fant ikke CSP eller skriptene'); process.exit(1); }
  html = html.replace("script-src 'unsafe-inline'", 'script-src ' + hasher.join(' '));
  const fil = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'xss-')), 'index.html'); fs.writeFileSync(fil, html);
  await pg.goto('file://' + fil);
  const funn = [0, 1, 2, 3].map(i => ({ id: i, risiko: ['rod', 'gul', 'gronn', 'ukjent'][i], gruppe: ['lokal', 'nettleser', 'skjult', 'lokal'][i],
    forst: P('forst'), sist: P('sist'), naa: true, navn: P('navn'), kortnavn: P('kortnavn'), versjon: P('versjon'), oppslag: [P('oppslag')],
    versjonKilde: P('versjonKilde'), status: P('status'), tilstander: [P('tilstand')], treffsikkerhet: P('treff'), spor: [P('spor')], godkjenning: P('godkj'), bevisniva: P('bevisniva'), bevistype: P('bevistype'), eniva: P('eniva'), rolle: P('rolle'), igjen: P('igjen'), begrensning: P('begrensning'),
    punkt: P('punkt'), lokasjon: P('lokasjon'), type: P('type'), grunn: P('grunn'), rammeverk: { kort: P('rkort'), alle: [{ kode: P('rkode'), navn: P('rnavn'), kilde: P('rkilde'), url: 'javascript:alert(1)' }] },
    kommerFra: P('kommerFra'), selskap: P('selskap'), kommerFraFarlig: true, senderTil: [{ land: P('land'), kode: P('kode'), farlig: true, sett: true }],
    ingenLand: P('ingenLand'), lokalt: false, kort: P('kort'), folgbar: true, merk: [P('merk')], steder: [P('sted'), 'C:\\x\\' + P('sti')],
    trafikk: [{ adresse: P('adresse'), tjeneste: P('tjeneste'), landKode: P('lk'), cdn: P('cdn'), ip: [{ ip: P('ip'), kode: P('ik'), cdn: P('icdn'), eier: P('eier'), land: P('iland'), farlig: true }],
      tilLand: P('tilLand'), land: P('tland'), farlig: true, antall: 3, kilde: [P('kilde')], proto: [P('proto')], prosesser: [{ pid: 4, fil: P('fil') }], data: P('data') }] }));
  const info = { sekunder: 3, dataMalt: true, maleSekunder: 5, sendtTekst: P('sendt'), enhet: P('enhet'),
    sjekker: [{ navn: P('sjnavn'), tekst: P('sjtekst'), niva: 'feil', linjer: [P('sjlinje')] }], kjort: P('kjort'), admin: true, fullt: true, bruker: P('bruker'),
    kjortAv: P('kjortAv'), brukerFeil: P('brukerFeil'), revisjon: P('revisjon'), revisjonFeil: false, lytter: false, lytteSekunder: 20,
    telling: { totalt: 4, modeller: 1, nettsteder: 1, utvidelser: 1, apper: 1, innebygd: 0, spor: 0 } };
  await pg.evaluate(([f, i]) => window.__motta({ type: 'resultat', funn: f, info: i }), [funn, info]);
  await pg.waitForTimeout(500);
  // Live på hvert funn: vertsnavn og land fra programmet, som bruker og som administrator
  await pg.evaluate(() => {
    const p = k => `<img src=x onerror="window.__x=(window.__x||[]).concat('${k}')"><b class=XSS>${k}</b>"'>`;
    for (let i = 0; i < 4; i++) { folg[i] = { p: [], admin: false }; for (const admin of [false, true]) window.__motta({ type: 'folgdata', id: i, admin, tid: p('ftid'), ut: 9, inn: 9, n: 2, til: [p('ftil')],
      mal: [{ vert: p('fvert'), land: p('fland'), ut: 9, inn: 9, n: 2, farlig: true }, { vert: p('fvert2'), land: p('fland2'), ut: 0, inn: 0, n: 0, farlig: false }] }); }
    risikoValg = 'rod'; tegnFordeling(); tegnListe(); risikoValg = null; tegnListe();
  });
  for (let i = 0; i < 4; i++) {
    await pg.evaluate(i => { try { apneArk(alle[i]); } catch (e) { window.__e = (window.__e || []).concat(String(e)); } }, i);
    await pg.waitForTimeout(150);
    for (const t of await pg.$$('#detalj [data-fane]')) { try { await t.click({ timeout: 500 }); await pg.waitForTimeout(100); } catch (e) {} }
  }
  await pg.evaluate(p => {
    const S = window.__motta;
    S({ type: 'fremdrift', mapper: 1, sekunder: 1, fullt: true, sted: p, steg: [{ navn: p, s: 1, n: 1 }] });
    S({ type: 'feil', tekst: p });
  }, P('melding'));
  await pg.waitForTimeout(300);
  // Live nettverk (alle faner, valgt rad med prosess), Datagrunnlag (alle faner) og Mapper (kart og infovindu)
  await pg.evaluate(() => {
    const p = k => `<img src=x onerror="window.__x=(window.__x||[]).concat('${k}')"><b class=XSS>${k}</b>"'>`;
    const S = window.__motta, kj = (k, pid) => ({ pid, navn: p(k + 'navn'), sti: 'C:\\x\\' + p(k + 'sti'), startet: p(k + 'startet'), egen: false });
    const rad = { nokkel: p('nokkel'), proto: p('proto'), program: p('nprogram'), sti: p('nsti'), pid: 9, tjeneste: p('ntjeneste'), vert: p('nvert'), land: p('nland'),
      eier: p('neier'), ipEiere: [p('ipeier')], farlig: true, ai: p('nai'), uavklart: false, n: 1, ut: 1, inn: 1, kjent: true, nettleser: p('nleser') };
    const nd = etw => ({ type: 'nettdata', admin: true, tid: p('tid'), ut: 1, inn: 1, andre: 1, andreNettleser: 1, etw,
      udp: [{ program: p('uprogram'), porter: 2 }], lyttere: [{ program: p('lprogram'), pid: 3, port: 1, udp: false, adresse: p('ladresse'), apen: true, hva: p('lhva'), ai: p('lai') }],
      udpTyper: [{ hva: p('uhva'), n: 1, programmer: 1, ut: 1, inn: 1 }], kryptertDns: [p('kdns')],
      vakt: { status: p('vstatus'), startet: p('vstartet'), starter: 1, agenter: [{ pid: 4, agent: p('vagent') }],
        hendelser: [{ tid: p('htid'), regel: p('hregel'), kilde: p('hkilde'), agent: p('hagent'), program: p('hprogram'), pid: 5, hva: p('hhva'), rod: true, kommando: p('hkmd') }] },
      kilder: [{ navn: p('knavn'), utfall: p('kutfall'), lest: false, aldri: false, n: 1, detalj: p('kdetalj'), rader: [{ t: p('kt'), m: p('km'), u: p('ku') }] }], rader: [rad] });
    apneNett();
    for (const etw of [false, true]) {
      S(nd(etw));
      for (const f of ['forb', 'lytt', 'udp', 'vakt', 'dg']) { nettFane = f; nettDg = null; tegnNett(); }
      nettFane = 'dg'; nettDg = 0; tegnNett();
    }
    nettFane = 'forb'; nettDg = null; nettValgt = rad.nokkel;
    S({ type: 'prosessinfo', pid: 9, navn: p('pnavn'), sti: 'C:\\x\\' + p('psti'), startet: p('pstartet'), produkt: p('pprodukt'), beskrivelse: p('pbeskr'),
      selskap: p('pselskap'), signert: p('psignert'), egen: false, brutt: true, av: [kj('a1', 10), kj('a2', 11)] });
    stoppNett();
    const post = k => ({ t: p(k + 't'), u: 'lest', ut: p(k + 'ut'), s: p(k + 's'), h: p(k + 'h'), m: 'C:\\x\\' + p(k + 'm'), d: p(k + 'd'), k: null });
    const node = (navn, c) => ({ n: navn, s: 'Disk\\C:\\' + navn, a: 5, b: 5, fi: 1, u: { lest: 5 }, k: [p('kartsjekk')], d: [p('kartd')], c });
    apneData();
    S({ type: 'logg', d: { totalt: [{ u: 'lest', tekst: p('ttekst'), n: 1, mangler: false }, { u: 'feil', tekst: p('ftekst'), n: 1, mangler: true }],
      sjekker: [{ navn: p('sjnavn2'), tid: 1, lest: 1, ikke: 0, hoppet: 0, mangler: 1 }], ikkeDekket: [post('ik')], poster: [post('po')], antallPoster: 1,
      disker: [], kategorier: [{ b: 'A', navn: p('katnavn'), kode: p('katkode'), begrensning: p('katbegr') }], regelalder: p('regelalder'), filhoder: [], avkortet: false,
      defender: p('defender'), defenderOk: false, defHendelser: [{ t: p('dt'), id: 1, tekst: p('dtekst') }], kilder: [{ navn: p('dknavn'), hvor: p('dkhvor'), sha: p('dksha') }],
      aldri: [p('aldri')], lestAldriVist: [p('lav')], ingenAi: p('ingenai'), revisjon: 'C:\\x\\' + p('revsti'),
      kart: { n: '', a: 10, b: 10, c: [node(p('mappe1'), [node(p('mappe2'), [])]), node(p('mappe3'), [])] },
      steder: [{ u: 'lest', ut: p('sut'), s: p('ss'), h: p('sh'), m: 'C:\\x\\' + p('sm'), d: p('sd'), n: 2, k: null }] } });
    for (const f of ['oversikt', 'alt', 'ikke', 'regler', 'kart']) { fane = f; tegnData(); }
    apneKartInfo(logg.kart.c[0]);
  });
  await pg.waitForTimeout(300);
  // CSP-en skal stoppe skript i HTML selv om en esc() skulle mangle
  await pg.evaluate(() => document.body.insertAdjacentHTML('beforeend', '<img src=x onerror="window.__x=(window.__x||[]).concat(\'csp\')">'));
  await pg.waitForTimeout(300);
  const x = await pg.evaluate(() => [window.__x || [], document.querySelectorAll('b.XSS').length, window.__e || [], (document.body.textContent.match(/kortnavn|sjtekst|grunn|tland|fil</g)||[]).length]);
  console.log('Skript kjørt:', JSON.stringify([...new Set(x[0])]), '| HTML laget:', x[1], '| feil:', JSON.stringify(x[2].concat(errs)), '| vist som tekst:', x[3]);
  await b.close();
  if (x[0].length || x[1] || x[2].length || errs.length || x[3] < 20) { console.log('XSS-TEST FEILET'); process.exit(1); }
  console.log('XSS-TEST OK');
})();
