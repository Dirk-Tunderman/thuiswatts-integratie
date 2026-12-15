// The add-on's run.sh against a stub Supervisor (DIR-2067-4): at a customer it was started four times in two minutes
// and restarted Home Assistant every time. Here: never a backup or restart when the integration is already in place,
// at most one restart per version, and "start at boot" switched off at the end.
// Run: node --test tests/   (needs bash, curl and jq, as the add-on image has)
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { cpSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync, existsSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';

const ROOT = new URL('..', import.meta.url).pathname;
const RUN = join(ROOT, 'thuiswatts_installatie/run.sh');
const BUNDLE = join(ROOT, 'thuiswatts_installatie/custom_components/thuiswatts');
const VERSIE = JSON.parse(readFileSync(join(BUNDLE, 'manifest.json'), 'utf8')).version;

/** A Supervisor that counts what the add-on asks. kent: 'ja' | 'nee' | 'fout'; herstart: http code. */
async function stub({ kent = 'ja', herstart = 200, kentNaHerstart = true } = {}) {
  const tel = { backup: 0, herstart: 0, opties: [], klaar: [] };
  let weet = kent;
  const srv = createServer((req, res) => {
    let body = '';
    req.on('data', (d) => { body += d; });
    req.on('end', () => {
      const json = (code, v) => { res.writeHead(code, { 'content-type': 'application/json' }); res.end(JSON.stringify(v)); };
      if (req.method === 'POST' && req.url === '/backups/new/partial') { tel.backup += 1; return json(200, { result: 'ok', data: { slug: `b${tel.backup}` } }); }
      if (req.method === 'POST' && req.url === '/core/restart') { tel.herstart += 1; if (herstart === 200 && kentNaHerstart) weet = 'ja'; return json(herstart, { result: herstart === 200 ? 'ok' : 'error' }); }
      if (req.method === 'POST' && req.url === '/addons/self/options') { tel.opties.push(JSON.parse(body)); return json(200, { result: 'ok' }); }
      if (req.method === 'GET' && req.url === '/core/info') return json(200, { result: 'ok', data: { port: 8123 } });
      if (req.method === 'GET' && req.url.startsWith('/ha/_my_redirect/config_flow_start')) { res.writeHead(200); return res.end('<html>'); }
      if (req.method === 'POST' && req.url === '/server/api/assistent/ha/integratie/klaar') { tel.klaar.push(JSON.parse(body)); return json(200, { ok: true }); }
      if (req.method === 'GET' && req.url === '/core/api/config/config_entries/flow_handlers') {
        if (weet === 'fout') return json(502, { message: 'bad gateway' });
        return json(200, weet === 'ja' ? ['hue', 'thuiswatts'] : ['hue']);
      }
      json(404, { result: 'error' });
    });
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  return { url: `http://127.0.0.1:${srv.address().port}`, tel, dicht: () => srv.close() };
}

function huis(versieOpDisk) {
  const d = mkdtempSync(join(tmpdir(), 'tw-run-'));
  const config = join(d, 'config'), data = join(d, 'data');
  mkdirSync(config); mkdirSync(data);
  if (versieOpDisk) {
    const t = join(config, 'custom_components/thuiswatts');
    cpSync(BUNDLE, t, { recursive: true });
    const m = JSON.parse(readFileSync(join(t, 'manifest.json'), 'utf8'));
    writeFileSync(join(t, 'manifest.json'), JSON.stringify({ ...m, version: versieOpDisk }));
  }
  return { config, data };
}

const start = (h, s) => new Promise((ok) => execFile('bash', [RUN], {
  env: { PATH: process.env.PATH, TW_CONFIG_DIR: h.config, TW_DATA_DIR: h.data, TW_BUNDLE: BUNDLE, TW_SUPERVISOR: s.url, TW_HA_URL: `${s.url}/ha`, TW_SERVER: `${s.url}/server`, SUPERVISOR_TOKEN: 't' },
}, (err, stdout) => ok({ code: err ? err.code : 0, uit: stdout })));
const opDisk = (h) => JSON.parse(readFileSync(join(h.config, 'custom_components/thuiswatts/manifest.json'), 'utf8')).version;

test('nieuw huis: een back-up, een herstart, daarna start-bij-opstarten uit; een tweede start doet niets', async () => {
  const h = huis(null), s = await stub({ kent: 'nee' });
  try {
    assert.equal((await start(h, s)).code, 0);
    assert.equal(opDisk(h), VERSIE);
    assert.deepEqual([s.tel.backup, s.tel.herstart], [1, 1]);
    assert.deepEqual(s.tel.opties.at(-1), { boot: 'manual' });
    const r = await start(h, s);
    assert.equal(r.code, 0);
    assert.deepEqual([s.tel.backup, s.tel.herstart], [1, 1], r.uit);
    assert.match(r.uit, /Ik doe niets/);
    assert.deepEqual(s.tel.klaar, [{ versie: VERSIE }, { versie: VERSIE }], 'na elke goede start één keer: HA is klaar');
  } finally { s.dicht(); }
});

test('Joosts geval: een oudere versie, vier keer gestart: een back-up en een herstart, geen lus', async () => {
  const h = huis('0.2.3'), s = await stub({ kent: 'ja' });
  try {
    for (let i = 0; i < 4; i += 1) assert.equal((await start(h, s)).code, 0);
    assert.equal(opDisk(h), VERSIE);
    assert.deepEqual([s.tel.backup, s.tel.herstart], [1, 1]);
    assert.equal(s.tel.opties.length, 4);
    assert.equal(s.tel.klaar.length, 4);
  } finally { s.dicht(); }
});

test('de versie staat er al en HA kent hem: geen back-up, geen herstart', async () => {
  const h = huis(VERSIE), s = await stub({ kent: 'ja' });
  try {
    assert.equal((await start(h, s)).code, 0);
    assert.deepEqual([s.tel.backup, s.tel.herstart], [0, 0]);
  } finally { s.dicht(); }
});

test('de versie staat er al, HA antwoordt niet over wat hij kent: niets (nooit herstarten op een gok)', async () => {
  const h = huis(VERSIE), s = await stub({ kent: 'fout' });
  try {
    assert.equal((await start(h, s)).code, 0);
    assert.deepEqual([s.tel.backup, s.tel.herstart], [0, 0]);
  } finally { s.dicht(); }
});

test('de versie staat er al maar HA laadde hem nooit: een herstart, geen back-up; daarna niets', async () => {
  const h = huis(VERSIE), s = await stub({ kent: 'nee' });
  try {
    assert.equal((await start(h, s)).code, 0);
    assert.equal((await start(h, s)).code, 0);
    assert.deepEqual([s.tel.backup, s.tel.herstart], [0, 1]);
  } finally { s.dicht(); }
});

test('herstart mislukt: Fout, en een volgende start herstart niet nog eens voor dezelfde versie', async () => {
  const h = huis('0.2.3'), s = await stub({ kent: 'nee', herstart: 500 });
  try {
    assert.equal((await start(h, s)).code, 1);
    assert.equal(readFileSync(join(h.data, 'herstart-versie'), 'utf8').trim(), VERSIE);
    const r = await start(h, s);
    assert.equal(r.code, 0);
    assert.deepEqual([s.tel.backup, s.tel.herstart], [1, 1], r.uit);
    assert.match(r.uit, /niet nog eens/);
    assert.equal(s.tel.klaar.length, 0, 'geen klaar-melding: HA kent de koppeling niet');
  } finally { s.dicht(); }
});

test('back-up mislukt: niets veranderd, geen herstart', async () => {
  const h = huis('0.2.3');
  const s = await stub();
  s.dicht();
  const dood = { url: 'http://127.0.0.1:9' };
  assert.equal((await start(h, dood)).code, 1);
  assert.equal(opDisk(h), '0.2.3');
  assert.equal(existsSync(join(h.data, 'herstart-versie')), false);
});
