// Steward recovery page (specs/tribe-membership.md §3.2). The server mails a
// single-use link; this page registers the new device, has it sign its own
// addition, and serves the cancel and approve links of the hold.
"use strict";

const CREDENTIAL = "dm.tribe.steward-credential/v1";
const BATCH_SCHEMA = "dm.tribe.steward-batch/v1";
const KEY_SCHEMA = "dm.tribe.steward-key/v1";
const REGISTRATION_SCHEMA = "dm.tribe.steward-registration/v1";
const ASSERTION_SCHEMA = "dm.tribe.steward-assertion/v1";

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

class PageProblem extends Error {
  constructor(message, detail) {
    super(message);
    this.detail = detail || "";
  }
}
const MESSAGES = {
  recovery_rate_limited: "Ya se pidieron varios enlaces hace poco. Esperá un rato y probá de nuevo.",
  recovery_link_invalid: "Este enlace ya se usó o venció. Pedí uno nuevo.",
  recovery_mail_failed: "No se pudo enviar el correo. Probá de nuevo en un rato o avisale a CompAII.",
  recovery_not_on_hold: "Este dispositivo ya no está en espera (ya se activó o se canceló).",
  recovery_key_already_active: "Este dispositivo ya está registrado para firmar.",
  recovery_unknown: "No encontramos ese registro. Revisá el enlace.",
};
function friendly(error) {
  if (error instanceof PageProblem) return error;
  const name = error && error.name;
  if (name === "NotAllowedError") return new PageProblem("Se canceló o pasó el tiempo. Podés intentarlo de nuevo.", name);
  if (name === "InvalidStateError") return new PageProblem("Este dispositivo ya tiene una llave registrada para firmar.", name);
  if (name === "SecurityError") return new PageProblem("El navegador no permite usar llaves en esta dirección.", name);
  if (name === "NotSupportedError") return new PageProblem("Este navegador o dispositivo no puede crear este tipo de llave.", name);
  return new PageProblem("Algo falló. Probá de nuevo en un momento o avisale a CompAII.", String(error && (error.message || error)));
}
function showProblem(error) {
  const problem = friendly(error);
  $("problem-text").textContent = problem.message;
  $("problem-detail").textContent = problem.detail;
  $("problem").hidden = false;
}
function done(title, text) {
  $("problem").hidden = true;
  for (const id of ["ask", "enroll", "approve", "cancel"]) $(id).hidden = true;
  $("done-title").textContent = title;
  $("done-text").textContent = text;
  $("done").hidden = false;
}
function when(ms) {
  return new Date(ms).toLocaleString("es-AR", { day: "numeric", month: "long", hour: "2-digit", minute: "2-digit" });
}
function requireWebAuthn() {
  if (!window.PublicKeyCredential || !navigator.credentials) {
    throw new PageProblem("Este navegador no permite firmar con huella. Abrí la página en Chrome o Safari.", "no PublicKeyCredential");
  }
}

async function api(path, body) {
  let response;
  try {
    response = await fetch("api/" + path, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body || {}),
      cache: "no-store",
      credentials: "omit",
    });
  } catch (_) {
    throw new PageProblem("No hay conexión con el servidor. Revisá la conexión y probá de nuevo.");
  }
  let value = {};
  try {
    value = await response.json();
  } catch (_) {
    /* empty or not JSON */
  }
  if (!response.ok) {
    const code = value.error || "HTTP " + response.status;
    throw new PageProblem(MESSAGES[code] || "No se pudo completar. Avisale a CompAII.", code);
  }
  return value;
}

// A request the page signs: its single document is the credential addition
// and the challenge is recomputed here, never taken from the server.
async function checkedChallenge(pedido, expectedCredential) {
  const fail = (detail) => { throw new PageProblem("El pedido de firma no es válido. Avisale a CompAII.", detail); };
  if (!pedido || !Array.isArray(pedido.documents) || pedido.documents.length !== 1) fail("documents");
  const doc = pedido.documents[0];
  if (doc.schema !== CREDENTIAL || doc.body.schema !== CREDENTIAL || doc.body.action !== "add") fail("schema");
  if (expectedCredential && canonical(doc.body.credential) !== canonical(expectedCredential)) fail("credential");
  const key = pedido.steward_key;
  if (!key || key.schema !== KEY_SCHEMA || key.rp_id !== location.hostname || !key.origins.includes(location.origin)) fail("steward_key");
  const kid = "steward:" + hex(await sha256(domainBytes(KEY_SCHEMA, key))).slice(0, 32);
  const batch = pedido.batch;
  if (!batch || batch.schema !== BATCH_SCHEMA || batch.steward_kid !== kid || batch.items.length !== 1) fail("batch");
  const digest = hex(await sha256(domainBytes(CREDENTIAL, doc.body)));
  if (batch.items[0].schema !== CREDENTIAL || batch.items[0].sha256 !== digest) fail("digest");
  const challenge = await sha256(domainBytes(BATCH_SCHEMA, batch));
  if (hex(challenge) !== pedido.batch_sha256) fail("challenge");
  return { key, challenge, kid };
}

async function signWith(pedido, checked) {
  const credential = await navigator.credentials.get({
    publicKey: {
      rpId: checked.key.rp_id,
      challenge: checked.challenge,
      allowCredentials: [{ type: "public-key", id: unb64url(checked.key.credential_id) }],
      userVerification: "required",
      timeout: 180000,
    },
  });
  const response = credential.response;
  const assertion = {
    schema: ASSERTION_SCHEMA,
    batch_sha256: pedido.batch_sha256,
    credential_id: b64url(credential.rawId),
    authenticator_data: b64url(response.authenticatorData),
    client_data_json: b64url(response.clientDataJSON),
    signature: b64url(response.signature),
  };
  if (response.userHandle) assertion.user_handle = b64url(response.userHandle);
  return assertion;
}

// -- 1. ask for the link --------------------------------------------------------
async function ask() {
  $("ask-button").disabled = true;
  try {
    const result = await api("recuperar");
    done("Te mandamos el enlace", "Revisá tu correo y abrí el enlace en el dispositivo nuevo dentro de " + result.minutes + " minutos.");
  } finally {
    $("ask-button").disabled = false;
  }
}

// -- 2. enroll this device --------------------------------------------------------
let token = null;
async function enroll() {
  requireWebAuthn();
  $("enroll-button").disabled = true;
  try {
    const { options } = await api("alta/opciones", { token });
    const created = await navigator.credentials.create({
      publicKey: {
        ...options,
        challenge: unb64url(options.challenge),
        user: { ...options.user, id: unb64url(options.user.id) },
        excludeCredentials: options.excludeCredentials.map((c) => ({ type: c.type, id: unb64url(c.id) })),
      },
    });
    const response = created.response;
    const registration = {
      schema: REGISTRATION_SCHEMA,
      rp_id: location.hostname,
      origin: location.origin,
      credential_id: b64url(created.rawId),
      client_data_json: b64url(response.clientDataJSON),
      attestation_object: b64url(response.attestationObject),
    };
    const registered = await api("alta/registro", { token, registration });
    const pedido = registered.pedido;
    const checked = await checkedChallenge(pedido, null);
    if (pedido.steward_key.credential_id !== registration.credential_id) {
      throw new PageProblem("El pedido de firma no es válido. Avisale a CompAII.", "credential_id");
    }
    const assertion = await signWith(pedido, checked);
    const confirmed = await api("alta/firma", { pending_id: registered.pending_id, assertion });
    done(
      "Dispositivo registrado",
      "Queda en espera hasta el " + when(confirmed.hold_until_ms) + ". Te avisamos por correo y en tu conversación general con CompAII. " +
        "Si tenés otro dispositivo con la firma registrada, podés aprobarlo ya con el enlace del aviso.",
    );
  } finally {
    $("enroll-button").disabled = false;
  }
}

// -- 3. approve with a registered device -------------------------------------------
async function loadApproval(pendingId) {
  const approval = await api("aprobar/pedido", { pending_id: pendingId });
  $("approve-text").textContent =
    "Un dispositivo nuevo (llave " + approval.kid + ") se registró el " + when(approval.created_ms) +
    " y se activa solo el " + when(approval.hold_until_ms) + ". Si fuiste vos, podés aprobarlo ahora.";
  const buttons = $("approve-buttons");
  buttons.replaceChildren();
  approval.pedidos.forEach((pedido, index) => {
    const button = document.createElement("button");
    button.type = "button";
    button.className = index === 0 ? "primary" : "";
    button.textContent = approval.pedidos.length === 1
      ? "Aprobar con mi huella"
      : "Aprobar con el dispositivo " + (index + 1);
    button.addEventListener("click", guard(async () => {
      requireWebAuthn();
      button.disabled = true;
      try {
        const checked = await checkedChallenge(pedido, null);
        const assertion = await signWith(pedido, checked);
        await api("aprobar", { pending_id: pendingId, pedido, assertion });
        done("Aprobado", "El dispositivo nuevo ya puede firmar.");
      } finally {
        button.disabled = false;
      }
    }));
    buttons.append(button);
  });
  $("approve").hidden = false;
}

// -- 4. cancel ------------------------------------------------------------------------
async function cancel() {
  $("cancel-button").disabled = true;
  try {
    await api("cancelar", { token });
    done("Cancelado", "El dispositivo nuevo no va a poder firmar.");
  } finally {
    $("cancel-button").disabled = false;
  }
}

function guard(action) {
  return () => action().catch(showProblem);
}

document.addEventListener("DOMContentLoaded", () => {
  const fragment = new URLSearchParams(location.hash.slice(1));
  // The link's secret stays out of history and of any later navigation.
  if (location.hash) history.replaceState(null, "", location.pathname + location.search);
  $("ask-button").addEventListener("click", guard(ask));
  $("enroll-button").addEventListener("click", guard(enroll));
  $("cancel-button").addEventListener("click", guard(cancel));
  if (fragment.has("alta")) {
    token = fragment.get("alta");
    $("enroll").hidden = false;
  } else if (fragment.has("cancelar")) {
    token = fragment.get("cancelar");
    $("cancel").hidden = false;
  } else if (fragment.has("aprobar")) {
    loadApproval(fragment.get("aprobar")).catch(showProblem);
  } else {
    $("ask").hidden = false;
  }
});

window.recoveryPage = { canonical, domainBytes };
