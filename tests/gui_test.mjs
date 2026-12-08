// Browser test for the bscope dashboard, over the Chrome DevTools protocol (no
// npm packages). Needs Node 22+ and a Chromium binary in $CHROME_BIN.
//   node tests/gui_test.mjs http://127.0.0.1:PORT/ PROFILE_DIR [SHOT_DIR]
// Opens every visible tab, checks the JS Endpoints tab and jsluice findings,
// clicks a triage button, and fails on any console error or exception.
import { spawn } from 'node:child_process';
import { mkdirSync, writeFileSync } from 'node:fs';

const [URL_, PROFILE, SHOTS] = process.argv.slice(2);
const CHROME = process.env.CHROME_BIN;
if (!CHROME || !URL_ || !PROFILE) { console.error('usage: CHROME_BIN=... node gui_test.mjs URL PROFILE_DIR [SHOT_DIR]'); process.exit(2); }
const port = 9300 + Math.floor(Math.random() * 600);
const br = spawn(CHROME, ['--headless=new', '--no-sandbox', `--remote-debugging-port=${port}`, '--no-first-run',
  `--user-data-dir=${PROFILE}`, 'about:blank'], { stdio: 'ignore' });
const sleep = ms => new Promise(r => setTimeout(r, ms));
let targets;
for (let i = 0; i < 80 && !targets; i++) {
  try { targets = await (await fetch(`http://127.0.0.1:${port}/json`)).json(); } catch { await sleep(250); }
}
if (!targets) { console.error('browser did not start'); br.kill(); process.exit(1); }
const ws = new WebSocket(targets.find(t => t.type === 'page').webSocketDebuggerUrl);
await new Promise(r => ws.onopen = r);
let id = 0; const pending = new Map(); const errors = [];
ws.onmessage = ev => {
  const m = JSON.parse(ev.data);
  if (m.id && pending.has(m.id)) { pending.get(m.id)(m); pending.delete(m.id); return; }
  if (m.method === 'Runtime.exceptionThrown') errors.push('exception: ' + (m.params.exceptionDetails.exception?.description || m.params.exceptionDetails.text));
  if (m.method === 'Runtime.consoleAPICalled' && m.params.type === 'error') errors.push('console.error: ' + m.params.args.map(a => a.value ?? a.description).join(' '));
  if (m.method === 'Log.entryAdded' && m.params.entry.level === 'error') errors.push('log: ' + m.params.entry.text + ' ' + (m.params.entry.url || ''));
};
const send = (method, params = {}) => new Promise(r => { const i = ++id; pending.set(i, r); ws.send(JSON.stringify({ id: i, method, params })); });
const ev = async expr => {
  const r = await send('Runtime.evaluate', { expression: expr, returnByValue: true, awaitPromise: true });
  if (r.result?.exceptionDetails) throw new Error('page eval failed: ' + expr);
  return r.result?.result?.value;
};
const shot = async name => { if (!SHOTS) return; mkdirSync(SHOTS, { recursive: true });
  const r = await send('Page.captureScreenshot', { format: 'png' });
  writeFileSync(`${SHOTS}/${name}.png`, Buffer.from(r.result.data, 'base64')); };
const search = async v => { await ev(`document.getElementById('search').value=${JSON.stringify(v)};document.getElementById('search').dispatchEvent(new Event('input'))`); await sleep(450); };

let pass = 0, fail = 0;
const check = (desc, cond) => { if (cond) { pass++; console.log('    ok    ' + desc); } else { fail++; console.log('    FAIL  ' + desc); } };

await send('Runtime.enable'); await send('Log.enable'); await send('Page.enable');
await send('Emulation.setDeviceMetricsOverride', { width: 1500, height: 1000, deviceScaleFactor: 1, mobile: false });
await send('Page.navigate', { url: URL_ });
await sleep(2500);

const tabs = await ev(`[...document.querySelectorAll('.tab')].filter(b=>b.style.display!=='none').map(b=>b.dataset.tab)`);
check('core tabs visible', ['overview', 'findings', 'urls', 'jsep'].every(t => tabs.includes(t)));
for (const t of tabs) {
  await ev(`show('${t}')`); await sleep(350);
  check(`tab "${t}" renders`, (await ev(`document.getElementById('view-${t}').innerText.length`)) > 0);
  await shot('tab_' + t);
}
await ev(`show('jsep')`); await sleep(300);
check('JS Endpoints: 2 endpoints', (await ev(`document.querySelectorAll('#jstbody tr').length`)) === 2);
await ev(`setJsMethod('POST')`); await sleep(250);
check('JS Endpoints: method filter', (await ev(`document.querySelectorAll('#jstbody tr').length`)) === 1);
await ev(`setJsMethod('POST')`); await sleep(200);
await search('zzznomatch');
check('JS Endpoints: no-match message', await ev(`document.getElementById('view-jsep').innerText.includes('No endpoints matched')`));
await search('');
const dl = await ev(`Promise.all([...document.querySelectorAll('#view-jsep a.btn')].map(a=>fetch(a.href).then(r=>r.status)))`);
check('JS Endpoints: downloads work', dl.length === 2 && dl.every(s => s === 200));
const exp = await ev(`[...document.querySelectorAll('#exMenu a')].filter(a=>a.style.display!=='none').map(a=>a.textContent)`);
check('Export menu lists JS endpoints', exp.some(x => x.includes('JS endpoints')));

await ev(`show('findings')`); await sleep(400);
await search('jsluice');
const titles = await ev(`document.getElementById('view-findings').innerText`);
check('jsluice secrets shown as findings', titles.includes('Secret in JavaScript: AWSAccessKey'));
await shot('findings_jsluice');
await search('');
const clicked = await ev(`(async()=>{const b=document.querySelector('button.sbtn[data-sk="reviewed"]');if(!b)return '';
  const id=b.dataset.eid;b.click();await new Promise(r=>setTimeout(r,800));
  const d=await (await fetch('/api/findings')).json();return d.findings.find(f=>f.id===id).triage.status;})()`);
check('triage click is saved', clicked === 'reviewed');
check('no console errors', errors.length === 0);
for (const e of errors) console.log('      ' + e);

ws.close(); br.kill();
console.log(`\n  gui: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
