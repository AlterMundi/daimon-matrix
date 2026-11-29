import assert from 'node:assert/strict';
import {execFile} from 'node:child_process';
import {mkdtemp, rm} from 'node:fs/promises';
import {createServer} from 'node:http';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {once} from 'node:events';
import {pathToFileURL} from 'node:url';
import test from 'node:test';
import {createCardsDac} from '../dac.mjs';

const {DAIMON_CARDS_BIN: bin, DAIMON_CARDS_PROYECCION: projection, PROYECCION_CHROMIUM: chromium} = process.env;
if (!bin || !projection) throw new Error('Set DAIMON_CARDS_BIN and DAIMON_CARDS_PROYECCION');
const fromProjection = name => pathToFileURL(join(projection, name));
const {checkDacV0} = await import(fromProjection('test-support/dac-conformance.js'));
const project = '15151515-1515-1515-1515-151515151515';
const target = '25252525-2525-2525-2525-252525252525';
const human = {kind: 'human', subject: 'example-human'};
const daimon = {kind: 'daimon', subject: 'example-daimon'};
const reader = {kind: 'human', subject: 'example-reader'};
const actors = new Map([['human', human], ['daimon', daimon], ['reader', reader]]);
const catalog = 'https://a2ui.org/specification/v1_0/catalogs/basic/catalog.json';
const intent = 'card.edit_title';

test('Cards DAC conformance and live access removal', {timeout: 30000}, async () => {
  const dir = await mkdtemp(join(tmpdir(), 'cards-dac-'));
  const invoke = request => new Promise((resolve, reject) => {
    const child = execFile(bin, [join(dir, 'cards.sqlite')], (error, stdout) => {
      if (error) reject(error);
      else {
        try { resolve(JSON.parse(stdout)); } catch (error) { reject(error); }
      }
    });
    child.stdin.on('error', reject);
    child.stdin.end(JSON.stringify(request));
  });
  const headers = key => ({authorization: key});
  const grant = actor => ({project, actor, can_write: actor !== reader});
  function resolveAccess(request) {
    const actor = request.headers.authorization;
    const session = actor ?? request.headers.cookie?.match(/^actor=(human|reader|denied)$/)?.[1];
    if (!session) return 401;
    return actors.has(session) ? grant(actors.get(session)) : 403;
  }
  const mount = createCardsDac({resolveAccess, invoke, interval: 30});
  const server = createServer((request, response) => void mount(request, response, request.url));
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const base = 'http://127.0.0.1:' + server.address().port + '/';
  const initialize = await invoke({...grant(daimon), input: {type: 'apply', command: {
    operation: '35353535-3535-3535-3535-353535353535', card: target,
    expected_revision: 0, action: {type: 'create', title: 'Published by a synthetic daimon'},
  }}});
  assert.equal(initialize.result.status, 'applied');
  let browser;
  let vite;
  try {
    await checkDacV0({
      base, target, action: intent, surface: 'card',
      human: headers('human'), daimon: headers('daimon'), reader: headers('reader'), denied: headers('denied'),
      args: {title: 'Human edit'}, nextArgs: {title: 'Daimon edit'}, invalidArgs: {title: ''},
      assertApplied: (data, args) => assert.equal(data.title, args.title),
    });

    const eventPath = 'events?ref=' + target;
    const signal = AbortSignal.timeout(5000);
    const live = await fetch(base + eventPath, {headers: headers('reader'), signal});
    assert.equal(live.status, 200);
    actors.delete('reader');
    const events = live.body.getReader();
    assert.equal((await events.read()).done, true);
    const denied = await fetch(base + 'surfaces/card?' + new URLSearchParams({ref: target, catalog}),
      {headers: headers('reader'), signal});
    assert.equal(denied.status, 403);
    actors.set('reader', reader);

    if (!chromium) return;
    const {createServer: createVite} = await import(fromProjection('node_modules/vite/dist/node/index.js'));
    const {chromium: playwright} = await import(fromProjection('node_modules/playwright-core/index.mjs'));
    vite = await createVite({
      root: projection, configFile: false,
      server: {host: '127.0.0.1', port: 0, proxy: {'/dac': {
        target: base, rewrite: path => path.replace(/^\/dac/, ''),
      }}},
      plugins: [{name: 'cards-dac-test', configureServer(viteServer) {
        viteServer.middlewares.use('/card-dac-test', (_request, response) => {
          response.setHeader('Content-Type', 'text/html');
          response.end(`<main aria-label="Card" style="position:relative;height:85vh" id="card"></main>
            <script type="module">
            import {mountDacWeb} from '/src/dac-web.js';
            mountDacWeb({base: '/dac/', ref: '${target}', surface: 'card',
              viewport: document.querySelector('#card')});
            </script>`);
        });
      }}],
    });
    await vite.listen();
    const web = vite.resolvedUrls.local[0];
    browser = await playwright.launch({executablePath: chromium, args: ['--no-sandbox']});
    const page = await browser.newPage({viewport: {width: 440, height: 660}});
    await page.context().addCookies([{url: web, name: 'actor', value: 'human'}]);
    await page.goto(web + 'card-dac-test');
    await page.getByText('Daimon edit', {exact: true}).waitFor();
    await page.getByRole('textbox').fill('Edited through A2UI');
    const effect = page.waitForResponse(response => response.url().includes('/actions/') && response.status() === 200);
    await page.getByRole('button', {name: 'Save title'}).click();
    const receipt = await (await effect).json();
    const resource = async () => (await fetch(base + 'resources/' + target, {headers: headers('daimon')})).json();
    assert.equal((await resource()).revision, receipt.revision);
    const native = await fetch(base + 'actions/' + intent, {
      method: 'POST', headers: {...headers('daimon'), 'Content-Type': 'application/json'},
      body: JSON.stringify({target, expectedRevision: receipt.revision,
        idempotencyKey: 'native-browser-check', args: {title: 'Native revision in the browser'}}),
    });
    assert.equal(native.status, 200);
    await page.getByText('Native revision in the browser', {exact: true}).waitFor();
    actors.delete('human');
    await page.getByText('Native revision in the browser', {exact: true}).waitFor({state: 'detached'});
  } finally {
    await browser?.close();
    server.closeAllConnections();
    await vite?.close();
    await new Promise(resolve => server.close(resolve));
    await rm(dir, {recursive: true, force: true});
  }
});
