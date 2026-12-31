// Steward signing page (specs/tribe-membership.md §3.1). Static, no backend.
// It registers a passkey and signs a prepared batch; everything it outputs is
// public data the steward sends back through their own conversation.
"use strict";

const KEY_SCHEMA = "dm.tribe.steward-key/v1";
const BATCH_SCHEMA = "dm.tribe.steward-batch/v1";
const REQUEST_SCHEMA = "dm.tribe.steward-signing-request/v1";
const REGISTRATION_SCHEMA = "dm.tribe.steward-registration/v1";
const ASSERTION_SCHEMA = "dm.tribe.steward-assertion/v1";
const POLICY = "dm.tribe.admission-policy/v1";
const ADMISSION = "dm.tribe.admission/v1";
const REMOVAL = "dm.tribe.removal/v1";
const CREDENTIAL = "dm.tribe.steward-credential/v1";

const $ = (id) => document.getElementById(id);
const encoder = new TextEncoder();

// -- canonical JSON, identical to daimon_core.canonical.canonical_bytes ------
function canonical(value) {
  if (value === null) return "null";
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value)) throw new Error("non-integer number");
    return String(value);
  }
  if (typeof value === "string") {
    if (value.normalize("NFC") !== value) throw new Error("string not NFC");
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return "[" + value.map(canonical).join(",") + "]";
  if (typeof value === "object") {
    // Default sort compares UTF-16 code units, as the Python encoder does.
    const keys = Object.keys(value).sort();
    return "{" + keys.map((k) => canonical(k) + ":" + canonical(value[k])).join(",") + "}";
  }
  throw new Error("unsupported value");
}

function domainBytes(domain, body) {
  const head = encoder.encode(domain);
  const tail = encoder.encode(canonical(body));
  const out = new Uint8Array(head.length + 1 + tail.length);
  out.set(head, 0);
  out[head.length] = 0;
  out.set(tail, head.length + 1);
  return out;
}

async function sha256(bytes) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
}
const hex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
function b64url(buffer) {
  const bytes = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer);
  let text = "";
  for (const b of bytes) text += String.fromCharCode(b);
  return btoa(text).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
function unb64url(text) {
  const raw = atob(text.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((text.length + 3) % 4));
  return Uint8Array.from(raw, (c) => c.charCodeAt(0));
}
function fromHex(text) {
  return Uint8Array.from(text.match(/../g), (pair) => parseInt(pair, 16));
}

// -- user-facing messages --------------------------------------------------------
class PageProblem extends Error {
  constructor(message, detail) {
    super(message);
    this.detail = detail || "";
  }
}

function friendly(error) {
  if (error instanceof PageProblem) return error;
  const name = error && error.name;
  if (name === "NotAllowedError") {
    return new PageProblem("Se canceló o pasó el tiempo. Podés intentarlo de nuevo.", name);
  }
  if (name === "InvalidStateError") {
    return new PageProblem("Este teléfono ya tiene esa llave registrada.", name);
  }
  if (name === "SecurityError") {
    return new PageProblem("El navegador no permite usar llaves en esta dirección.", name);
  }
  if (name === "NotSupportedError") {
    return new PageProblem("Este navegador o teléfono no puede crear este tipo de llave.", name);
  }
  return new PageProblem("Algo falló. Probá de nuevo en un momento o avisale a CompAII.", String(error && (error.message || error)));
}

function showProblem(error) {
  const problem = friendly(error);
  $("problem-text").textContent = problem.message;
  $("problem-detail").textContent = problem.detail;
  $("problem").hidden = false;
  $("problem").scrollIntoView({ behavior: "smooth", block: "start" });
}

function showResult(title, text, value) {
  $("problem").hidden = true;
  $("result-title").textContent = title;
  $("result-text").textContent = text;
  $("result-json").value = JSON.stringify(value);
  $("copy-status").textContent = "";
  $("share-button").hidden = !navigator.share;
  $("result").hidden = false;
  $("result").scrollIntoView({ behavior: "smooth", block: "start" });
}

async function copyResult() {
  const text = $("result-json").value;
  try {
    await navigator.clipboard.writeText(text);
  } catch (_) {
    $("result-json").select();
    document.execCommand("copy");
  }
  $("copy-status").textContent = "Copiado. Pegalo en nuestra conversación con CompAII.";
}

async function shareResult() {
  try {
    await navigator.share({ text: $("result-json").value });
  } catch (_) {
    /* the person closed the share sheet */
  }
}

function requireWebAuthn() {
  if (!window.PublicKeyCredential || !navigator.credentials) {
    throw new PageProblem("Este navegador no permite firmar con huella. Abrí la página en Chrome o Safari del teléfono.", "no PublicKeyCredential");
  }
}

// -- register ---------------------------------------------------------------------
async function register() {
  requireWebAuthn();
  const button = $("register-button");
  button.disabled = true;
  try {
    const credential = await navigator.credentials.create({
      publicKey: {
        rp: { id: location.hostname, name: "Firma de la tribu" },
        user: {
          id: crypto.getRandomValues(new Uint8Array(16)),
          name: "firma-tribu",
          displayName: "Firma de la tribu",
        },
        challenge: crypto.getRandomValues(new Uint8Array(32)),
        pubKeyCredParams: [
          { type: "public-key", alg: -7 },
          { type: "public-key", alg: -8 },
        ],
        authenticatorSelection: { residentKey: "preferred", userVerification: "required" },
        attestation: "none",
        timeout: 180000,
      },
    });
    const response = credential.response;
    const registration = {
      schema: REGISTRATION_SCHEMA,
      rp_id: location.hostname,
      origin: location.origin,
      credential_id: b64url(credential.rawId),
      client_data_json: b64url(response.clientDataJSON),
      attestation_object: b64url(response.attestationObject),
      transports: typeof response.getTransports === "function" ? response.getTransports() : [],
    };
    showResult(
      "Llave registrada",
      "Copiá este texto y enviáselo a CompAII. Es público: no contiene nada secreto.",
      registration,
    );
  } finally {
    button.disabled = false;
  }
}

// -- the request to sign ------------------------------------------------------------
let prepared = null;

function requestUrl() {
  const asked = new URLSearchParams(location.search).get("pedido") || "pedido.json";
  requestUrl.asked = new URLSearchParams(location.search).has("pedido");
  const url = new URL(asked, location.href);
  if (url.origin !== location.origin) {
    throw new PageProblem("El pedido de firma tiene que estar en esta misma dirección.", url.href);
  }
  return url;
}

async function verifyRequest(request) {
  const check = (ok, detail) => {
    if (!ok) throw new PageProblem("El pedido de firma no es válido. Avisale a CompAII.", detail);
  };
  check(request && request.schema === REQUEST_SCHEMA, "schema");
  const key = request.steward_key;
  check(key && key.schema === KEY_SCHEMA && key.kind === "webauthn", "steward_key");
  if (key.rp_id !== location.hostname || !key.origins.includes(location.origin)) {
    throw new PageProblem("Este pedido es para otra dirección. Abrí el enlace que te mandó CompAII.", key.rp_id);
  }
  const kid = "steward:" + hex(await sha256(domainBytes(KEY_SCHEMA, key))).slice(0, 32);
  const batch = request.batch;
  check(batch && batch.schema === BATCH_SCHEMA && batch.steward_kid === kid, "steward_kid");
  check(Array.isArray(request.documents) && request.documents.length === batch.items.length, "documents");
  for (let i = 0; i < request.documents.length; i++) {
    const doc = request.documents[i];
    const digest = hex(await sha256(domainBytes(doc.schema, doc.body)));
    check(doc.body.schema === doc.schema, "document schema " + i);
    check(batch.items[i].schema === doc.schema && batch.items[i].sha256 === digest, "document digest " + i);
    if (doc.schema === POLICY) check(doc.body.steward_kid === kid, "policy steward");
  }
  const challenge = await sha256(domainBytes(BATCH_SCHEMA, batch));
  check(hex(challenge) === request.batch_sha256, "batch digest");
  return { key, kid, batch, challenge };
}

function element(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function renderRequest(request, verified) {
  const docs = request.documents;
  const homes = new Map();
  for (const doc of docs) {
    if (doc.schema === ADMISSION) {
      homes.set(doc.body.being_ref, doc.body.home);
      homes.set(doc.body.admission_id, doc.body.home);
    }
  }
  const label = (ref) => homes.get(ref) || "un miembro (" + ref.slice(-6) + ")";
  const day = (ms) => new Date(ms).toLocaleDateString("es-AR", { day: "numeric", month: "long", year: "numeric" });
  // A document made before this request says its own date.
  const earlier = (doc) => doc.body.issued_at_ms === verified.batch.issued_at_ms
    ? "" : "Es un documento de antes, del " + day(doc.body.issued_at_ms) + ".";
  const container = $("documents");
  container.replaceChildren();
  const admissions = docs.filter((d) => d.schema === ADMISSION);
  for (const doc of docs.filter((d) => d.schema === POLICY)) {
    const card = element("div", "doc");
    card.append(element("h3", "", "La regla para entrar a la tribu"));
    const co = doc.body.co_signer_being_ref;
    card.append(element("p", "", co
      ? "Para que alguien entre a la tribu hacen falta dos firmas: la tuya y la de " + label(co) + "."
      : "Para que alguien entre a la tribu alcanza con tu firma."));
    card.append(element("p", "quiet", "Sacar a alguien de la tribu lo firmás solo vos."));
    container.append(card);
  }
  if (admissions.length) {
    const card = element("div", "doc");
    card.append(element("h3", "", admissions.length === 1
      ? "Entra 1 miembro a la tribu"
      : "Entran estos " + admissions.length + " miembros a la tribu"));
    card.append(element("p", "quiet", "Cada uno con la dirección donde recibe los mensajes de la tribu:"));
    const list = element("ol", "members");
    for (const doc of admissions) {
      const item = element("li", "address", doc.body.home);
      if (earlier(doc)) item.append(element("p", "quiet", earlier(doc)));
      list.append(item);
    }
    card.append(list);
    container.append(card);
  }
  for (const doc of docs.filter((d) => d.schema === REMOVAL)) {
    const card = element("div", "doc");
    card.append(element("h3", "", "Sale de la tribu"));
    card.append(element("p", "address", homes.get(doc.body.admission_id) || "un miembro (" + doc.body.being_ref.slice(-6) + ")"));
    if (earlier(doc)) card.append(element("p", "quiet", earlier(doc)));
    container.append(card);
  }
  for (const doc of docs.filter((d) => d.schema === CREDENTIAL)) {
    const card = element("div", "doc");
    const retires = doc.body.action === "retire";
    card.append(element("h3", "", retires ? "Se retira una llave tuya" : "Se suma una llave tuya"));
    card.append(element("p", "", retires
      ? "Cuando las máquinas de la tribu lo reciban, esa llave no va a servir más para firmar."
      : "Cuando las máquinas de la tribu lo reciban, también vas a poder firmar con esa llave."));
    const key = doc.body.credential;
    card.append(element("p", "quiet", "Termina en " + (typeof key === "string" ? key : key.credential_id).slice(-6) + "."));
    if (earlier(doc)) card.append(element("p", "quiet", earlier(doc)));
    container.append(card);
  }
  const total = docs.length;
  $("request-intro").textContent = total === 1
    ? "Vas a firmar 1 documento con un solo toque:"
    : "Vas a firmar " + total + " documentos con un solo toque:";
  $("request-date").textContent = "Preparado el " + day(verified.batch.issued_at_ms) + ".";
  const details = $("request-details");
  details.replaceChildren();
  const add = (name, value) => { details.append(element("dt", "", name), element("dd", "", value)); };
  add("Tribu", [...new Set(docs.map((d) => d.body.tribe_ref))].join(", "));
  add("Llave", verified.kid);
  add("Lote (desafío)", request.batch_sha256);
  docs.forEach((doc, i) => {
    add((i + 1) + ". " + doc.schema, verified.batch.items[i].sha256 + (doc.body.being_ref ? " · " + doc.body.being_ref : "") +
      (doc.body.authority_manifest_hash ? " · manifiesto " + doc.body.authority_manifest_hash : "") + " · tribu " + doc.body.tribe_ref);
  });
  $("request-status").hidden = true;
  $("request").hidden = false;
}

async function loadRequest() {
  const status = $("request-status");
  let url;
  try {
    url = requestUrl();
  } catch (error) {
    status.replaceChildren(element("p", "", friendly(error).message));
    return;
  }
  let response;
  try {
    response = await fetch(url, { credentials: "same-origin", cache: "no-store", redirect: "follow" });
  } catch (_) {
    status.replaceChildren(element("p", "", "No se pudo cargar el pedido de firma. Revisá la conexión y recargá la página."));
    return;
  }
  if (response.status === 404 && !requestUrl.asked) {
    status.replaceChildren(element("p", "", "Por ahora no hay nada para firmar."));
    return;
  }
  if ([401, 403, 404].includes(response.status) || response.redirected) {
    const back = "/access/sso/start?return=" + encodeURIComponent(location.pathname + location.search);
    const p = element("p", "", "Para ver lo que hay que firmar, primero ");
    const a = element("a", "", "iniciá sesión");
    a.href = back;
    p.append(a, document.createTextNode("."));
    const after = element("p", "quiet", "Si ya iniciaste sesión, este pedido ya no está disponible: pedile a CompAII un enlace nuevo.");
    status.replaceChildren(p, after);
    return;
  }
  try {
    if (!response.ok) throw new PageProblem("No se pudo cargar el pedido de firma.", "HTTP " + response.status);
    const request = await response.json();
    const verified = await verifyRequest(request);
    prepared = { request, verified };
    renderRequest(request, verified);
  } catch (error) {
    const problem = friendly(error);
    status.replaceChildren(element("p", "", problem.message));
    const more = element("details", "");
    more.append(element("summary", "", "Detalles técnicos"), element("p", "", problem.detail));
    status.append(more);
  }
}

async function sign() {
  requireWebAuthn();
  if (!prepared) throw new PageProblem("No hay un pedido de firma cargado.");
  const { request, verified } = prepared;
  const button = $("sign-button");
  button.disabled = true;
  try {
    const credential = await navigator.credentials.get({
      publicKey: {
        rpId: verified.key.rp_id,
        challenge: verified.challenge,
        allowCredentials: [{ type: "public-key", id: unb64url(verified.key.credential_id) }],
        userVerification: "required",
        timeout: 180000,
      },
    });
    const response = credential.response;
    const assertion = {
      schema: ASSERTION_SCHEMA,
      batch_sha256: request.batch_sha256,
      credential_id: b64url(credential.rawId),
      authenticator_data: b64url(response.authenticatorData),
      client_data_json: b64url(response.clientDataJSON),
      signature: b64url(response.signature),
    };
    if (response.userHandle) assertion.user_handle = b64url(response.userHandle);
    showResult(
      "Firmado",
      "Copiá este texto y enviáselo a CompAII. Es tu firma: es pública y solo sirve para lo que acabás de ver.",
      assertion,
    );
  } finally {
    button.disabled = false;
  }
}

function guard(action) {
  return () => action().catch(showProblem);
}

document.addEventListener("DOMContentLoaded", () => {
  $("register-button").addEventListener("click", guard(register));
  $("sign-button").addEventListener("click", guard(sign));
  $("copy-button").addEventListener("click", guard(copyResult));
  $("share-button").addEventListener("click", guard(shareResult));
  loadRequest();
});

// Exposed for the end-to-end test; changes nothing on the page.
window.stewardPage = { canonical, domainBytes, fromHex };
