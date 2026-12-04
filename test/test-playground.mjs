// Test jádra eet.js proti EET 2.0 Playground.
// Použití: node test/test-playground.mjs cesta/k/certifikatu.pem [id_jednotky]
// Testovací .p12 je v CAEET_Playground_2026_v1.zip na eet.gov.cz (Pro vývojáře → Dokumenty ke stažení),
// převod: openssl pkcs12 -legacy -in CA_EET-Playground-CZ00000019.p12 -nodes -out test.pem
import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const here = dirname(fileURLToPath(import.meta.url));
await import(join(here, '..', 'eet.js').replace(/\\/g, '/').replace(/^([A-Z]):/, 'file:///$1:'));
const EET = globalThis.EET;

const pemPath = process.argv[2];
if (!pemPath) {
  console.error('Chybí cesta k PEM souboru.');
  process.exit(2);
}
const idJednotky = process.argv[3] || '303';
const { key, certB64, eic, platnostDo } = await EET.importPem(readFileSync(pemPath, 'utf8'));
console.log('Certifikát:', eic, 'platí do', platnostDo?.toISOString());

function trzba(overeni, halere) {
  const now = new Date();
  return {
    uuid: EET.uuid4(),
    datOdesl: EET.formatDateTime(now),
    prvniZaslani: true,
    overeni,
    eic,
    idJednotky,
    idPokl: 'TEST-POKL-1',
    poradCis: '2026/T' + now.getTime().toString(36),
    datTrzby: EET.formatDateTime(now),
    celkTrzba: EET.formatCastka(halere),
  };
}

// 1) Uložit jednu podepsanou obálku pro nezávislou kontrolu kanonizace (check_c14n.py)
const env = await EET.buildSignedEnvelope(trzba(true, 12345), key, certB64);
writeFileSync(join(here, 'last-envelope.xml'), env);
console.log('Obálka uložena do test/last-envelope.xml (' + env.length + ' B)');

let fail = 0;
for (const [popis, t, ocek] of [
  ['ověřovací mód', trzba(true, 150000), (r) => r.overeniOk],
  ['ostrý mód (Playground)', trzba(false, 150000), (r) => r.ok && r.pok.endsWith('-ff')],
  ['záporná částka (storno)', trzba(false, -150000), (r) => r.ok],
]) {
  const r = await EET.odeslat(t, { key, certB64, prostredi: 'playground' });
  const pass = ocek(r);
  if (!pass) fail++;
  console.log(`${pass ? 'OK  ' : 'FAIL'} ${popis}:`, JSON.stringify(r));
}
process.exit(fail ? 1 : 0);
