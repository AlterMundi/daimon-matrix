// End-to-end check of the steward signing page with a WebAuthn virtual
// authenticator: register -> pin key -> prepare request -> sign -> verify with
// the Matrix verifier. Manual qualification tool; not part of CI.
//
//   node tools/steward_passkey_page/e2e_check.mjs \
//     --base https://HOST/firma-tribu/ --playwright-core /path/to/playwright-core \
//     --chromium /usr/bin/chromium --python .venv/bin/python \
//     --place 'cp {file} /srv/steward-signing/www/prueba/pedido.json && echo prueba/pedido.json' \
//     --out /tmp/steward-e2e
//
// --place receives the request file and prints the value of ?pedido= that
// serves it (a path relative to the page or a same-origin absolute path).
import { createRequire } from "node:module";
import { execFileSync, execSync } from "node:child_process";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";

const args = Object.fromEntries(
  process.argv.slice(2).reduce((pairs, value, i, all) => (i % 2 ? pairs : [...pairs, [value.replace(/^--/, ""), all[i + 1]]]), []),
);
const require = createRequire(import.meta.url);
const { chromium } = require(resolve(args["playwright-core"]));
const out = resolve(args.out);
mkdirSync(out, { recursive: true });
const repo = resolve(new URL("../..", import.meta.url).pathname);
const python = (argv, input) =>
  execFileSync(args.python, argv, { cwd: repo, env: { ...process.env, PYTHONPATH: "src" }, input, encoding: "utf8" });

const base = new URL(args.base);
const browser = await chromium.launch({ executablePath: args.chromium, headless: true });
const page = await (await browser.newContext({ locale: "es-AR" })).newPage();
const cdp = await page.context().newCDPSession(page);
await cdp.send("WebAuthn.enable");
const { authenticatorId } = await cdp.send("WebAuthn.addVirtualAuthenticator", {
  options: {
    protocol: "ctap2",
    transport: "internal",
    hasResidentKey: true,
    hasUserVerification: true,
    isUserVerified: true,
    automaticPresenceSimulation: true,
  },
});

// 1. Register.
await page.goto(base.href);
await page.getByRole("button", { name: "Registrar mi llave" }).click();
await page.locator("#result:not([hidden])").waitFor();
const registration = JSON.parse(await page.locator("#result-json").inputValue());
writeFileSync(join(out, "registration.json"), JSON.stringify(registration, null, 2));
const pinned = JSON.parse(
  python(["-m", "daimon_matrix.steward_passkey", "key", "--registration", join(out, "registration.json"), "--rp-id", base.hostname, "--origin", base.origin]),
);
writeFileSync(join(out, "steward-key.json"), JSON.stringify(pinned.steward, null, 2));

// 2. Prepare a synthetic request: policy + eight members.
const members = Array.from({ length: 8 }, (_, i) => ({
  being_ref: "dm:being:v1:" + String.fromCharCode(65 + i).repeat(43),
  authority_manifest_hash: String(i).repeat(64),
  home: ["prueba-uno", "prueba-dos", "prueba-tres", "prueba-cuatro", "prueba-cinco", "prueba-seis", "prueba-siete", "prueba-ocho"][i] + "@host-prueba",
  endpoint: null,
}));
writeFileSync(join(out, "members.json"), JSON.stringify(members));
const request = python([
  "-m", "daimon_matrix.steward_passkey", "request", "--key", join(out, "steward-key.json"),
  "--tribe-ref", "dm:tribe:v1:prueba", "--co-signer-being-ref", members[0].being_ref,
  "--members", join(out, "members.json"), "--issued-at-ms", String(Date.now()),
]);
writeFileSync(join(out, "pedido.json"), request);
const where = execSync(args.place.replaceAll("{file}", join(out, "pedido.json")), { encoding: "utf8" }).trim();

// 3. Open the request, check what the steward sees, sign.
const signUrl = new URL(base.href);
signUrl.searchParams.set("pedido", where);
await page.goto(signUrl.href);
await page.locator("#request:not([hidden])").waitFor({ timeout: 15000 });
const shown = await page.locator("#sign").innerText();
for (const member of members) if (!shown.includes(member.home)) throw new Error("missing " + member.home);
if (!shown.includes("hacen falta dos firmas: la tuya y la de prueba-uno@host-prueba")) throw new Error("policy text");
await page.screenshot({ path: join(out, "sign-page.png"), fullPage: true });
await page.getByRole("button", { name: "Firmar con mi huella" }).click();
await page.locator("#result:not([hidden])").waitFor();
const assertion = JSON.parse(await page.locator("#result-json").inputValue());
writeFileSync(join(out, "assertion.json"), JSON.stringify(assertion, null, 2));
await page.screenshot({ path: join(out, "signed.png"), fullPage: true });
const { credentials } = await cdp.send("WebAuthn.getCredentials", { authenticatorId });
await browser.close();

// 4. Verify with the Matrix verifier: attach, then adopt into a registry.
const records = python(["-m", "daimon_matrix.steward_passkey", "attach", "--request", join(out, "pedido.json"), "--assertion", join(out, "assertion.json")]);
writeFileSync(join(out, "records.json"), records);
const verdict = python(["-c", [
  "import json,sys",
  "from cryptography.hazmat.primitives import serialization as s",
  "from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey",
  "from daimon_matrix.tribe_membership import MembershipRegistry, co_sign",
  "records=json.load(open(sys.argv[1])); key=json.load(open(sys.argv[2]))",
  // A throwaway co-signer body stands in for the founder's co-signature.
  "co=Ed25519PrivateKey.generate(); pub=co.public_key().public_bytes(s.Encoding.Raw, s.PublicFormat.Raw)",
  "signed=[co_sign(r, 'embodiment:prueba', co.sign) for r in records]",
  "reg=MembershipRegistry(None, steward=key, author_keys=lambda being: {'embodiment:prueba': pub})",
  "reg.pin([signed[0]]); receipts, refusals = reg.adopt_all(signed[1:], source='e2e')",
  "assert refusals == [], refusals",
  "print(json.dumps({'steward_kid': reg.kid, 'records': len(records), 'members_adopted': len(reg.members(records[0]['record']['tribe_ref']))}))",
].join("\n"), join(out, "records.json"), join(out, "steward-key.json")]);
const vector = {
  schema: "dm.tribe.steward-passkey-browser-vector/v1",
  note: "Produced by Chromium's WebAuthn virtual authenticator (CTAP2, internal, user verification) on the served signing page.",
  rp_id: base.hostname,
  origin: base.origin,
  registration,
  steward_key: pinned.steward,
  request: JSON.parse(request),
  assertion,
};
writeFileSync(join(out, "browser-virtual-authenticator.json"), JSON.stringify(vector, null, 2) + "\n");
console.log(JSON.stringify({ verdict: JSON.parse(verdict), sign_count: credentials.map((c) => c.signCount), out }));
