import {createHash} from 'node:crypto';
import {setTimeout as delay} from 'node:timers/promises';

const basic = 'https://a2ui.org/specification/v1_0/catalogs/basic/catalog.json';
const action = 'card.edit_title';
const title = {type: 'string', minLength: 1, maxLength: 240, pattern: '\\S'};
const args = {type: 'object', properties: {title}, required: ['title'], additionalProperties: false};
const data = {...args, properties: {...args.properties, status: {enum: ['open', 'in_progress', 'done']}},
  required: ['title', 'status']};
const manifest = {
  dac: '0', id: 'daimon-cards', version: '0.1.0',
  resources: [{type: 'card', schema: 'schemas/card'}],
  actions: [{name: action, input: 'schemas/title', requires: 'write'}],
  projections: {surface: [{id: 'card', catalogs: [basic]}], place: [], text: true},
};
const uuid = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
const cardData = ({title, status}) => ({title, status});

function surface(card, canWrite) {
  const surfaceId = 'dac-card-' + card.id;
  const components = [
    {id: 'root', component: 'Column', children: canWrite
      ? ['heading', 'status', 'title', 'save'] : ['heading', 'status']},
    {id: 'heading', component: 'Text', text: {'@path': '/title'}},
    {id: 'status', component: 'Text', text: {'@path': '/status'}},
  ];
  if (canWrite) components.push(
    {id: 'title', component: 'TextField', label: 'Card title', value: {'@path': '/draft'}},
    {id: 'save', component: 'Button', child: 'saveLabel',
      action: {event: {name: action, context: {args: {title: {'@path': '/draft'}}}}}},
    {id: 'saveLabel', component: 'Text', text: 'Save title'},
  );
  return [{version: '1.0', createSurface: {surfaceId, catalogId: basic, components,
    dataModel: {...cardData(card), ...(canWrite ? {draft: card.title} : {})}}}];
}

function operation(access, ref, key) {
  const hex = createHash('sha256').update(JSON.stringify([
    access.project, access.actor.kind, access.actor.subject, ref, action, key,
  ])).digest('hex');
  return [hex.slice(0, 8), hex.slice(8, 12), hex.slice(12, 16),
    hex.slice(16, 20), hex.slice(20, 32)].join('-');
}

async function body(request) {
  let size = 0;
  const chunks = [];
  for await (const chunk of request.iterator({destroyOnReturn: false})) {
    size += chunk.length;
    if (size > 4096) return;
    chunks.push(chunk);
  }
  try { return JSON.parse(Buffer.concat(chunks).toString()); } catch { return; }
}

function valid(command) {
  return command && Object.keys(command).length === 4
    && typeof command.target === 'string' && uuid.test(command.target)
    && typeof command.expectedRevision === 'string'
    && /^[1-9][0-9]*$/.test(command.expectedRevision)
    && Number.isSafeInteger(Number(command.expectedRevision))
    && typeof command.idempotencyKey === 'string' && command.idempotencyKey.length > 0
    && command.idempotencyKey.length <= 256
    && command.args && Object.keys(command.args).length === 1
    && typeof command.args.title === 'string' && command.args.title.trim()
    && Buffer.byteLength(command.args.title) <= 240;
}

/** Mount at the app base. path is the already stripped URL. resolveAccess must
 * return the current owner-resolved BoardAccess fields, or a status 401/403. */
export function createCardsDac({resolveAccess, invoke, interval = 1000}) {
  return async function handle(request, response, path) {
    const sameReader = (grant, initial) => grant !== 401 && grant !== 403
      && grant.project === initial.project && grant.actor.kind === initial.actor.kind
      && grant.actor.subject === initial.actor.subject;
    const send = (status, value) => response.writeHead(status, {
      'Content-Type': 'application/json', 'Cache-Control': 'no-store',
    }).end(JSON.stringify(value));
    const fail = (status, reason = 'invalid') => send(status, {ok: false, reason});
    try {
      const url = new URL(path, 'http://localhost');
      const route = url.pathname;
      const method = request.method;
      const actions = method === 'POST' && route === '/actions/' + action;
      const command = actions ? await body(request) : undefined;
      const ref = actions ? command?.target : route.startsWith('/resources/')
        ? route.slice(11) : url.searchParams.get('ref');
      const access = await resolveAccess(request, ref);
      if (access === 401 || access === 403) return fail(access, 'forbidden');
      if (actions && !access.can_write) return fail(403, 'forbidden');
      if (method === 'GET') {
        if (route === '/daimon-app.json') return send(200, manifest);
        if (route === '/schemas/card') return send(200, data);
        if (route === '/schemas/title') return send(200, args);
      }
      if (actions && !valid(command)) return fail(400);
      if (!uuid.test(ref)) return fail(404);
      const call = (grant, input) => invoke({...grant, input});
      const read = grant => call(grant, {type: 'read', card: ref});
      const record = await read(access);
      if (!record.ok) return record.code === 'access' ? fail(403, 'forbidden') : fail(500, 'unavailable');
      if (!record.result) return fail(404);
      const card = record.result;
      const revision = String(card.revision);
      if (actions) {
        const result = await call(access, {type: 'apply', command: {
          operation: operation(access, ref, command.idempotencyKey), card: ref,
          expected_revision: Number(command.expectedRevision),
          action: {type: 'edit_title', title: command.args.title},
        }});
        if (!result.ok) {
          if (result.code === 'invalid') return fail(400);
          if (result.code === 'access') return fail(403, 'forbidden');
          if (result.code === 'missing') return fail(404);
          return fail(500, 'unavailable');
        }
        const effect = result.result;
        if (effect.status === 'conflict') {
          return fail(409, effect.reason === 'stale_revision' ? 'stale' : 'invalid');
        }
        const saved = effect.event.card;
        return send(200, {ok: true, revision: String(saved.revision), result: cardData(saved)});
      }
      if (method !== 'GET') return fail(404);
      if (route === '/resources/' + ref) return send(200, {ref, type: 'card', revision, data: cardData(card)});
      if (route === '/surfaces/card') {
        if (url.searchParams.get('catalog') !== basic) return fail(406);
        return send(200, {ref, revision, messages: surface(card, access.can_write)});
      }
      if (route !== '/events') return fail(404);

      const closed = new AbortController();
      response.once('close', () => closed.abort());
      response.writeHead(200, {'Content-Type': 'text/event-stream', 'Cache-Control': 'no-store'});
      response.flushHeaders();
      let cursor = card.revision;
      while (!closed.signal.aborted) {
        const grant = await resolveAccess(request, ref);
        if (!sameReader(grant, access)) break;
        const page = await call(grant, {type: 'history', card: ref, after: cursor});
        if (!page.ok || (page.result.length && !sameReader(await resolveAccess(request, ref), access))) break;
        for (const event of page.result) {
          if (closed.signal.aborted) break;
          cursor = event.card.revision;
          if (!response.write('event: revision\ndata: ' + JSON.stringify({ref, revision: String(cursor)}) + '\n\n')) {
            response.end();
            return;
          }
        }
        if (page.result.length < 32) await delay(interval, undefined, {signal: closed.signal});
      }
      response.end();
    } catch {
      if (!response.headersSent) fail(500, 'unavailable');
      else response.end();
    }
  };
}
