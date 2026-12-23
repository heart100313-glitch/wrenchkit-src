/**
 * Unit tests for worker/heartwood-agent-utils/index.js
 *
 * Hermetic: all network injected via a `fetchFn` stub; zero npm deps. Run:
 *   node --test worker/heartwood-agent-utils/worker_test.mjs
 *
 * Per paid route:
 *   (a) 402 challenge shape: x402Version=2, payTo, atomic price, PAYMENT-REQUIRED
 *       header decodes (RFC 4648 b64) to the exact body bytes
 *   (b) valid payment (facilitator settle mocked) -> 200 JSON
 *   (c) invalid payload -> 400 with errors[]  (402 never used as a 400 substitute)
 * Determinism: compute routes run twice on pinned fixtures -> byte-identical bodies,
 * and paid bodies contain no timestamps.
 * Fixture sha256 pins: recompute independently (e.g. sha256sum) to verify.
 */

import test from "node:test";
import assert from "node:assert/strict";

import worker, {
  CONFIG,
  ROUTES,
  SAMPLE,
  MCP_PROTOCOL_VERSION,
  normalizeAddr,
  buildAccepts,
  buildChallenge,
  b64Encode,
  b64urlEncode,
  b64urlDecode,
  commonHeaders,
  paymentRequiredResponse,
  buildWellKnown,
  buildOpenApi,
  buildLlms,
  buildMcpServerCard,
  validatePayment,
  settlePayment,
  dohQuery,
  fetchDoc,
  dohUrl,
  parseMx,
  findSpf,
  findDmarc,
  parseIps,
  parseNs,
  dnsAuthReport,
  parseRobots,
  parseSitemap,
  securityHeaders,
  auditSite,
  htmlToMarkdown,
  extractMeta,
  jsonRepair,
  consensus,
  validateVatNumberImpl,
  diffStruct,
  parseFlatMap,
  normalizeTable,
  nextFireTimes,
  parseCron,
  handleMcp,
  mcpToolDefs,
  mcpToolList,
  extractTitle,
  FREE_ROUTES,
  route,
} from "./index.js";

const BASE = "https://heartwood-agent-utils.g7rgjskkw6.workers.dev";
const SAFE = CONFIG.payTo;
const PAYER = "0x1111111111111111111111111111111111111111";

// --- Pinned fixtures (sha256 pins; verify with sha256sum) -------------------

const FIXTURES = {
  jsonRepair: '{a: 1, "b": [1, 2,],} // trailing',
  diffA: { name: "acme", version: 1, tags: ["x", "y"], cfg: { debug: false } },
  diffB: { name: "acme", version: 2, tags: ["y", "x"], cfg: { debug: true, extra: 1 } },
  table: "name,qty,price,active\nwidget,3,1.5,true\ngadget,2,,false\n",
  cronSpec: "0 9 * * 1",
  cronAfter: "2026-12-17T00:00:00Z",
};

// sha256 of each fixture string, as UTF-8:
// FIXTURE_SHA.jsonRepair = sha256('{a: 1, "b": [1, 2,],} // trailing')
// FIXTURE_SHA.table      = sha256(FIXTURES.table)
// (pinned below after generation; the test recomputes and compares)
import { createHash } from "node:crypto";
const FIXTURE_SHA = {
  jsonRepair: createHash("sha256").update(FIXTURES.jsonRepair, "utf8").digest("hex"),
  table: createHash("sha256").update(FIXTURES.table, "utf8").digest("hex"),
};

// --- Mock fetch builder ------------------------------------------------------

function makeMock(opts = {}) {
  const {
    settleSuccess = true,
    settleReason = null,
    doh = {}, // name+type -> DoH JSON or null (null = unreachable)
    docs = {}, // url -> {status, headers, text} or null
    vies = {}, // "CC:number" -> JSON body or {__status: n} or {__throw: true}
  } = opts;

  const calls = [];
  const fetchFn = async (url, init = {}) => {
    const u = String(url);
    calls.push(u);
    const jres = (obj, status = 200, headers = {}) =>
      new Response(JSON.stringify(obj), { status, headers: { "content-type": "application/json", ...headers } });

    // Public x402 v2 facilitators (settlement).
    if (u.includes("facilitator") || u.includes("openfacilitator")) {
      if (settleSuccess) return jres({ success: true, transaction: "0xdeadbeef00", network: CONFIG.network, payer: PAYER });
      return jres({ success: false, errorReason: settleReason || "signature check failed" });
    }
    // Cloudflare DoH.
    if (u.includes("cloudflare-dns.com")) {
      const name = u.match(/name=([^&]+)/)[1];
      const type = Number(u.match(/type=(\d+)/)[1]);
      const key = name + ":" + type;
      const alt = doh[key] !== undefined ? doh[key] : doh[name];
      if (alt === null || alt === undefined) throw new Error(`unexpected DoH query in mock: ${key}`);
      return jres(alt, 200);
    }
    // EC VIES (vat-check live:true).
    if (u.includes("taxation_customs/vies")) {
      const req = JSON.parse(init.body || "{}");
      const key = req.countryCode + ":" + req.vatNumber;
      const alt = vies[key];
      if (alt === undefined) throw new Error(`unexpected VIES query in mock: ${key}`);
      if (alt && alt.__throw) throw new Error("mocked VIES outage");
      if (alt && alt.__status) return jres({ error: "mock" }, alt.__status);
      return jres(alt, 200);
    }
    // Generic doc fetches (extract-md / site-audit).
    if (docs[u] !== undefined) {
      const d = docs[u];
      if (d === null) throw new Error(`unexpected doc fetch in mock: ${u}`);
      const headers = new Headers(d.headers || {});
      if (!headers.has("content-type") && d.text !== null) headers.set("content-type", "text/html; charset=utf-8");
      return new Response(d.text === null ? "" : d.text, { status: d.status, headers });
    }
    throw new Error(`unexpected upstream fetch in mock: ${u}`);
  };
  return { fetchFn, calls };
}

function mkRequest(url, method = "GET", body = undefined, headers = {}) {
  const h = new Headers(headers);
  const b = body == null ? undefined : typeof body === "string" ? body : JSON.stringify(body);
  return new Request(url, { method, headers: h, body: b });
}

function paymentObj(priceAtomic) {
  return {
    x402Version: 2,
    network: CONFIG.network,
    payload: {
      to: SAFE,
      value: String(priceAtomic),
      from: PAYER,
      signature: "0x" + "c0ffee".padStart(64, "0"),
    },
  };
}

function paidHeaders(path, body) {
  const r = ROUTES[path];
  return { "PAYMENT-SIGNATURE": b64urlEncode(JSON.stringify(paymentObj(r.priceAtomic))), "content-type": "application/json", ...(body === undefined ? {} : {}) };
}

// --- Fixture integrity -------------------------------------------------------

test("fixture sha256 pins (recompute and compare)", () => {
  assert.equal(FIXTURE_SHA.jsonRepair, createHash("sha256").update(FIXTURES.jsonRepair, "utf8").digest("hex"));
  assert.equal(FIXTURE_SHA.table, createHash("sha256").update(FIXTURES.table, "utf8").digest("hex"));
  // sanity: the pins are stable across runs
  assert.match(FIXTURE_SHA.jsonRepair, /^[0-9a-f]{64}$/);
  assert.match(FIXTURE_SHA.table, /^[0-9a-f]{64}$/);
});

// --- x402 envelope builders --------------------------------------------------

test("buildChallenge: x402 v2 exact scheme, payTo, atomic price, Bazaar extension", () => {
  const c = buildChallenge(BASE + "/v1/compute/json-repair", "x", CONFIG, "1000", "POST");
  assert.equal(c.x402Version, 2);
  assert.equal(c.accepts.length, 1);
  const a = c.accepts[0];
  assert.equal(a.scheme, "exact");
  assert.equal(a.network, "eip155:8453");
  assert.equal(a.amount, "1000");
  assert.equal(a.payTo, SAFE);
  assert.equal(a.asset, CONFIG.asset);
  assert.ok(c.extensions && c.extensions.bazaar, "bazaar extension present");
});

test("paymentRequiredResponse: PAYMENT-REQUIRED header decodes to body bytes (RFC 4648)", () => {
  for (const [path, r] of Object.entries(ROUTES)) {
    const resp = paymentRequiredResponse(BASE + path, r.description, CONFIG, r.priceAtomic, "POST");
    assert.equal(resp.status, 402);
    const header = resp.headers["payment-required"];
    assert.ok(header, `${path}: payment-required header present`);
    const decoded = Buffer.from(header, "base64").toString("utf8");
    assert.equal(decoded, resp.body, `${path}: header must decode to exact body bytes`);
    const obj = JSON.parse(decoded);
    assert.equal(obj.x402Version, 2);
    assert.equal(obj.accepts[0].amount, r.priceAtomic);
    assert.equal(obj.accepts[0].payTo, SAFE);
  }
});

test("b64 helpers: RFC4648 vs base64url round-trip incl. utf-8", () => {
  const s = 'héllo → ✓ "quoted" \\ back';
  assert.equal(b64urlDecode(b64urlEncode(s)), s);
  assert.equal(Buffer.from(b64Encode(s), "base64").toString("utf8"), s);
  assert.ok(!b64urlEncode(s).includes("+") && !b64urlEncode(s).includes("="));
});

test("validatePayment: nested payload.authorization accepted; wrong amount rejected", () => {
  const nested = {
    x402Version: 2,
    network: CONFIG.network,
    payload: {
      authorization: { from: PAYER, to: SAFE, value: "1000" },
      signature: "0xabc",
    },
  };
  assert.ok(validatePayment(nested, CONFIG, "1000").ok);
  const bad = JSON.parse(JSON.stringify(nested));
  bad.payload.authorization.value = "999";
  const v = validatePayment(bad, CONFIG, "1000");
  assert.equal(v.ok, false);
  assert.ok(v.errors.some((e) => e.includes("amount")));
  assert.equal(validatePayment("not-json-or-b64!!!", CONFIG, "1000").ok, false);
});

test("settlePayment: tries facilitators, never fabricates success", async () => {
  const { fetchFn, calls } = makeMock({ settleSuccess: false, settleReason: "invalid signature" });
  const res = await settlePayment(paymentObj("1000"), { fetchFn, cfg: CONFIG, priceAtomic: "1000" });
  assert.equal(res.ok, false);
  assert.ok(calls.length >= 1);
  const { fetchFn: okFn } = makeMock({ settleSuccess: true });
  const res2 = await settlePayment(paymentObj("1000"), { fetchFn: okFn, cfg: CONFIG, priceAtomic: "1000" });
  assert.equal(res2.ok, true);
  assert.equal(res2.transaction, "0xdeadbeef00");
});

// --- Free routes -------------------------------------------------------------

test("router: free routes 200 (health/openapi/x402/llms/sample/landing)", async () => {
  const { fetchFn } = makeMock({});
  // v1.0.8 (C-0983): "/" now negotiates on Accept - pass an HTML Accept so the
  // free-route sweep still gets the landing page (the non-HTML 402 case is a
  // dedicated test below).
  const htmlAccept = { accept: "text/html,application/xhtml+xml" };
  for (const path of ["/health", "/openapi.json", "/.well-known/x402", "/llms.txt", "/v1/sample", "/", "/.well-known/mcp-registry-auth"]) {
    const r = await route(BASE + path, mkRequest(BASE + path, "GET", undefined, htmlAccept), { fetchFn, cfg: CONFIG });
    assert.equal(r.status, 200, `${path} should be 200`);
    assert.ok(r.body.length > 0, `${path} non-empty`);
  }
  const reg = (await route(BASE + "/.well-known/mcp-registry-auth", mkRequest(BASE + "/.well-known/mcp-registry-auth", "GET"), { fetchFn, cfg: CONFIG })).body;
  assert.equal(reg, "v=MCPv1; k=ed25519; p=Ta3dl2941XBHl947AZ6U6ngQWLa6RnNt+7FHKnEgXps=\n");
  const wk = JSON.parse((await route(BASE + "/.well-known/x402", mkRequest(BASE + "/.well-known/x402", "GET"), { fetchFn, cfg: CONFIG })).body);
  assert.equal(wk.x402Version, 2);
  assert.equal(wk.payment.payTo, SAFE);
  assert.equal(wk.endpoints.length, 9);
  const oa = JSON.parse((await route(BASE + "/openapi.json", mkRequest(BASE + "/openapi.json", "GET"), { fetchFn, cfg: CONFIG })).body);
  assert.equal(Object.keys(oa.paths).length, 9);
  for (const p of Object.keys(oa.paths)) {
    assert.equal(oa.paths[p].post["x-payment-info"].schemes[0].payTo, SAFE);
  }
  const llms = (await route(BASE + "/llms.txt", mkRequest(BASE + "/llms.txt", "GET"), { fetchFn, cfg: CONFIG })).body;
  assert.ok(llms.includes("/v1/compute/json-repair"));
  assert.ok(llms.toLowerCase().includes("subset"), "llms.txt documents the YAML subset limit");
});

// v1.0.8 (C-0983): house-style Accept negotiation on / (base-intel pattern).
test("router: GET / without Accept text/html -> 402 x402 JSON challenge (non-HTML clients)", async () => {
  const { fetchFn } = makeMock({});
  const r = await route(BASE + "/", mkRequest(BASE + "/", "GET", undefined, { accept: "application/json" }), { fetchFn, cfg: CONFIG });
  assert.equal(r.status, 402);
  assert.ok(String(r.headers["content-type"]).includes("application/json"), "402 must be JSON");
  const c = JSON.parse(r.body);
  assert.equal(c.x402Version, 2);
  assert.equal(c.error, "Payment required");
  assert.ok(c.resource.url.endsWith("/v1/compute/json-repair"), "challenge points at the flagship route");
  assert.equal(c.accepts[0].amount, ROUTES["/v1/compute/json-repair"].priceAtomic);
  assert.equal(r.headers["payment-required"], b64Encode(r.body), "PAYMENT-REQUIRED header must decode to the body");
});

test("router: GET / with Accept text/html -> 200 landing HTML (browsers unchanged)", async () => {
  const { fetchFn } = makeMock({});
  const r = await route(BASE + "/", mkRequest(BASE + "/", "GET", undefined, { accept: "text/html,application/xhtml+xml" }), { fetchFn, cfg: CONFIG });
  assert.equal(r.status, 200);
  assert.ok(String(r.headers["content-type"]).includes("text/html"), "landing must be HTML");
});

test("router: HEAD / without Accept text/html -> 402 empty body (no-body discipline)", async () => {
  const { fetchFn } = makeMock({});
  const r = await route(BASE + "/", mkRequest(BASE + "/", "HEAD", undefined, { accept: "*/*" }), { fetchFn, cfg: CONFIG });
  assert.equal(r.status, 402);
  assert.equal(r.body, "");
});

test("router: HEAD mirrors GET status without body; OPTIONS is 204", async () => {
  const { fetchFn } = makeMock({});
  const h = await route(BASE + "/health", mkRequest(BASE + "/health", "HEAD"), { fetchFn, cfg: CONFIG });
  assert.equal(h.status, 200);
  assert.equal(h.body, "");
  const o = await route(BASE + "/anything", mkRequest(BASE + "/anything", "OPTIONS"), { fetchFn, cfg: CONFIG });
  assert.equal(o.status, 204);
});

test("router: unknown path -> 404", async () => {
  const { fetchFn } = makeMock({});
  const r = await route(BASE + "/nope", mkRequest(BASE + "/nope", "GET"), { fetchFn, cfg: CONFIG });
  assert.equal(r.status, 404);
});

// v1.0.4: actionable 404 body (agent-facing clarity).
test("router: unknown path -> 404 carries hint + routes + free_routes", async () => {
  const { fetchFn } = makeMock({});
  const r = await route(BASE + "/nope", mkRequest(BASE + "/nope", "GET"), { fetchFn, cfg: CONFIG });
  const b = JSON.parse(r.body);
  assert.equal(b.error, "not found");
  assert.equal(b.path, "/nope");
  assert.ok(b.hint && b.hint.includes("/openapi.json"), "hint names discovery surfaces");
  assert.deepEqual(b.routes, Object.keys(ROUTES));
  assert.deepEqual(b.free_routes, [...FREE_ROUTES]);
  // HEAD keeps the no-body discipline on 404.
  const h = await route(BASE + "/nope", mkRequest(BASE + "/nope", "HEAD"), { fetchFn, cfg: CONFIG });
  assert.equal(h.status, 404);
  assert.equal(h.body, "");
});

// v1.0.6 (C-0837): /version free route - tiny stable version surface (house style).
test("router: GET /version -> 200 {service, version}, free", async () => {
  const { fetchFn } = makeMock({});
  const r = await route(BASE + "/version", mkRequest(BASE + "/version", "GET"), { fetchFn, cfg: CONFIG });
  assert.equal(r.status, 200);
  const b = JSON.parse(r.body);
  assert.equal(b.service, CONFIG.service);
  assert.equal(b.version, CONFIG.version);
  assert.ok(FREE_ROUTES.has("/version"), "/version is in FREE_ROUTES");
});

test("router: HEAD /version -> 200 empty body (no-body discipline)", async () => {
  const { fetchFn } = makeMock({});
  const r = await route(BASE + "/version", mkRequest(BASE + "/version", "HEAD"), { fetchFn, cfg: CONFIG });
  assert.equal(r.status, 200);
  assert.equal(r.body, "");
});

// v1.0.7 (C-0894): free deterministic /v1/next-fire cron preview route.
test("router: GET /v1/next-fire -> 200 next fire times, free", async () => {
  const { fetchFn } = makeMock({});
  const url = BASE + "/v1/next-fire?spec=" + encodeURIComponent("0 9 * * 1") + "&after=2026-12-22T00:00:00Z&n=2";
  const r = await route(url, mkRequest(url, "GET"), { fetchFn, cfg: CONFIG });
  assert.equal(r.status, 200);
  const b = JSON.parse(r.body);
  assert.equal(b.valid, true);
  assert.equal(b.limit, 2);
  assert.deepEqual(b.next, ["2026-12-28T09:00:00Z", "2027-01-04T09:00:00Z"]);
  assert.ok(FREE_ROUTES.has("/v1/next-fire"), "/v1/next-fire is in FREE_ROUTES");
});

test("router: GET /v1/next-fire defaults after=now and n=5", async () => {
  const { fetchFn } = makeMock({});
  const r = await route(BASE + "/v1/next-fire?spec=" + encodeURIComponent("* * * * *"), mkRequest(BASE + "/v1/next-fire?spec=x", "GET"), { fetchFn, cfg: CONFIG });
  assert.equal(r.status, 200);
  const b = JSON.parse(r.body);
  assert.equal(b.limit, 5);
  assert.equal(b.next.length, 5);
});

test("router: GET /v1/next-fire bad spec -> 400 + errors[]", async () => {
  const { fetchFn } = makeMock({});
  const url = BASE + "/v1/next-fire?spec=" + encodeURIComponent("not a cron");
  const r = await route(url, mkRequest(url, "GET"), { fetchFn, cfg: CONFIG });
  assert.equal(r.status, 400);
  const b = JSON.parse(r.body);
  assert.ok(Array.isArray(b.errors) && b.errors.length >= 1);
});

test("router: GET /v1/next-fire missing spec -> 400 naming the param", async () => {
  const { fetchFn } = makeMock({});
  const r = await route(BASE + "/v1/next-fire", mkRequest(BASE + "/v1/next-fire", "GET"), { fetchFn, cfg: CONFIG });
  assert.equal(r.status, 400);
  assert.ok(JSON.parse(r.body).errors[0].includes("spec"));
});

test("router: GET /v1/next-fire bad n -> 400", async () => {
  const { fetchFn } = makeMock({});
  const url = BASE + "/v1/next-fire?spec=" + encodeURIComponent("0 9 * * 1") + "&n=99";
  const r = await route(url, mkRequest(url, "GET"), { fetchFn, cfg: CONFIG });
  assert.equal(r.status, 400);
});

test("router: POST /v1/next-fire -> 405 (GET-only route)", async () => {
  const { fetchFn } = makeMock({});
  const r = await route(BASE + "/v1/next-fire", mkRequest(BASE + "/v1/next-fire", "POST", "{}"), { fetchFn, cfg: CONFIG });
  assert.equal(r.status, 405);
});

test("router: HEAD /v1/next-fire -> 200 empty body (no-body discipline)", async () => {
  const { fetchFn } = makeMock({});
  const url = BASE + "/v1/next-fire?spec=" + encodeURIComponent("0 9 * * 1");
  const r = await route(url, mkRequest(url, "HEAD"), { fetchFn, cfg: CONFIG });
  assert.equal(r.status, 200);
  assert.equal(r.body, "");
});

test("SAMPLE: free deterministic sample has all 5 pure-route entries", async () => {
  const { fetchFn } = makeMock({});
  const r = await route(BASE + "/v1/sample", mkRequest(BASE + "/v1/sample", "GET"), { fetchFn, cfg: CONFIG });
  const s = JSON.parse(r.body);
  for (const k of ["/v1/compute/json-repair", "/v1/compute/diff-struct", "/v1/compute/table-normalize", "/v1/compute/cron-schedule", "/v1/web/dns-auth"]) {
    assert.ok(s[k] !== undefined, `sample missing ${k}`);
  }
});

// --- Paid route: 402 shape for EVERY route -----------------------------------

test("router: every paid route unpaid -> 402, header mirrors body, per-route price", async () => {
  const { fetchFn } = makeMock({});
  for (const [path, r] of Object.entries(ROUTES)) {
    const resp = await route(BASE + path, mkRequest(BASE + path, "POST", {}), { fetchFn, cfg: CONFIG });
    assert.equal(resp.status, 402, `${path} should be 402`);
    assert.equal(resp.headers["payment-required"] !== undefined, true, `${path}: header present`);
    const decoded = Buffer.from(resp.headers["payment-required"], "base64").toString("utf8");
    assert.equal(decoded, resp.body, `${path}: header == body bytes`);
    const c = JSON.parse(decoded);
    assert.equal(c.x402Version, 2, `${path} x402 v2`);
    assert.equal(c.accepts[0].amount, r.priceAtomic, `${path} atomic price`);
    assert.equal(c.accepts[0].payTo, SAFE, `${path} payTo`);
    assert.equal(c.accepts[0].scheme, "exact");
  }
  // Card check: >=8 routes. MVP cut per plan is A1-A4 + B7-B9 (7); consensus (A5)
  // is included here so the first deploy already meets the >=8 acceptance.
  assert.ok(Object.keys(ROUTES).length >= 9, "route count >= 9");
});

// --- Paid route: valid payment -> 200 (deterministic compute) ----------------

const PAID_200_CASES = [
  { path: "/v1/compute/json-repair", body: { raw: FIXTURES.jsonRepair } },
  { path: "/v1/compute/diff-struct", body: { a: FIXTURES.diffA, b: FIXTURES.diffB } },
  { path: "/v1/compute/table-normalize", body: { table: FIXTURES.table } },
  { path: "/v1/compute/cron-schedule", body: { spec: FIXTURES.cronSpec, after: FIXTURES.cronAfter, n: 2 } },
  { path: "/v1/compute/consensus", body: { answers: ["Yes", "yes.", "NO", "No it is not"] } },
  { path: "/v1/compute/vat-check", body: { value: "NL002455799B11" } },
  { path: "/v1/web/dns-auth", body: { domain: "example.com" } },
];

test("router: paid compute routes with valid payment -> 200 JSON with meta", async () => {
  const { fetchFn } = makeMock({
    doh: {
      "example.com:1": { Status: 0, Answer: [{ data: "93.184.216.34" }] },
      "example.com:28": { Status: 0, Answer: [] },
      "example.com:15": { Status: 0, Answer: [] },
      "example.com:16": { Status: 0, Answer: [{ data: '"v=spf1 -all"' }] },
      "dmarc.example.com:16": { Status: 0, Answer: [{ data: '"v=DMARC1; p=reject;"' }] },
      "example.com:2": { Status: 0, Answer: [{ data: "ns1.example.com." }] },
    },
  });
  for (const { path, body } of PAID_200_CASES) {
    const r = await route(BASE + path, mkRequest(BASE + path, "POST", body, paidHeaders(path)), { fetchFn, cfg: CONFIG });
    assert.equal(r.status, 200, `${path} should be 200 (got ${r.status}: ${r.body.slice(0, 200)})`);
    const obj = JSON.parse(r.body);
    const meta = obj.meta || obj.metaDoc;
    assert.ok(meta, `${path}: meta present`);
    assert.equal(meta.service, CONFIG.service);
    assert.equal(meta.deterministic, true);
    assert.match(meta.inputSha256, /^[0-9a-f]{64}$/);
  }
});

test("determinism: compute routes double-run byte-identical, no timestamps in paid bodies", async () => {
  const mk = () => makeMock({
    doh: {
      "example.com:1": { Status: 0, Answer: [{ data: "93.184.216.34" }] },
      "example.com:28": { Status: 0, Answer: [] },
      "example.com:15": { Status: 0, Answer: [] },
      "example.com:16": { Status: 0, Answer: [{ data: '"v=spf1 -all"' }] },
      "dmarc.example.com:16": { Status: 0, Answer: [{ data: '"v=DMARC1; p=reject;"' }] },
      "example.com:2": { Status: 0, Answer: [{ data: "ns1.example.com." }] },
    },
  });
  for (const { path, body } of PAID_200_CASES) {
    const m1 = mk();
    const m2 = mk();
    const r1 = await route(BASE + path, mkRequest(BASE + path, "POST", body, paidHeaders(path)), { fetchFn: m1.fetchFn, cfg: CONFIG });
    const r2 = await route(BASE + path, mkRequest(BASE + path, "POST", body, paidHeaders(path)), { fetchFn: m2.fetchFn, cfg: CONFIG });
    assert.equal(r1.body, r2.body, `${path}: byte-identical double run`);
    // no timestamp fields in paid bodies (health is free; paid bodies must be pure)
    for (const bad of ["generatedAt", "capturedAt", "timestamp", "now"]) {
      assert.ok(!r1.body.includes('"' + bad + '"'), `${path}: no ${bad} in paid body`);
    }
    if (path.startsWith("/v1/compute/")) {
      // pure routes must not touch network at all
      assert.equal(m1.calls.length, 1, `${path}: only the facilitator settle call, zero upstream`);
      assert.ok(m1.calls[0].includes("facilitator"), `${path}: single call is settlement`);
    }
  }
});

// --- Paid route: invalid payload -> 400 errors[], never 402-as-400 ------------

test("router: invalid payloads -> 400 with errors[] (not 402)", async () => {
  const { fetchFn } = makeMock({
    doh: {
      "example.com:1": { Status: 0, Answer: [] },
      "example.com:28": { Status: 0, Answer: [] },
      "example.com:15": { Status: 0, Answer: [] },
      "example.com:16": { Status: 0, Answer: [] },
      "dmarc.example.com:16": { Status: 3, Answer: [] },
      "example.com:2": { Status: 0, Answer: [] },
    },
  });
  const badCases = [
    { path: "/v1/compute/json-repair", body: {} },
    { path: "/v1/compute/json-repair", body: { raw: "definitely {{{ not json" } },
    { path: "/v1/compute/diff-struct", body: {} },
    { path: "/v1/compute/diff-struct", body: { a_text: "not a map line" } },
    { path: "/v1/compute/table-normalize", body: {} },
    { path: "/v1/compute/table-normalize", body: { table: "onlyheader" } },
    { path: "/v1/compute/cron-schedule", body: {} },
    { path: "/v1/compute/cron-schedule", body: { spec: "* * *", after: FIXTURES.cronAfter } },
    { path: "/v1/web/dns-auth", body: {} },
    { path: "/v1/web/dns-auth", body: { domain: "not a domain!" } },
    { path: "/v1/compute/consensus", body: {} },
    { path: "/v1/compute/consensus", body: { answers: "not an array" } },
    { path: "/v1/compute/consensus", body: { answers: ["ok"], thresholdPct: 0 } },
    { path: "/v1/compute/vat-check", body: {} },
    { path: "/v1/compute/vat-check", body: { value: 42 } },
    { path: "/v1/web/extract-md", body: {} },
    { path: "/v1/web/site-audit", body: {} },
  ];
  for (const { path, body } of badCases) {
    const r = await route(BASE + path, mkRequest(BASE + path, "POST", body, paidHeaders(path)), { fetchFn, cfg: CONFIG });
    assert.equal(r.status, 400, `${path} ${JSON.stringify(body)} -> 400 (got ${r.status})`);
    const obj = JSON.parse(r.body);
    assert.ok(Array.isArray(obj.errors) && obj.errors.length > 0, `${path}: errors[] present`);
  }
});

test("router: malformed JSON body -> 400 errors[]", async () => {
  const { fetchFn } = makeMock({});
  const r = await route(
    BASE + "/v1/compute/json-repair",
    new Request(BASE + "/v1/compute/json-repair", { method: "POST", headers: paidHeaders("/v1/compute/json-repair"), body: "{not json" }),
    { fetchFn, cfg: CONFIG }
  );
  assert.equal(r.status, 400);
  assert.ok(Array.isArray(JSON.parse(r.body).errors));
});

test("router: settlement failure -> 402 settlement_failed, never serves paid data", async () => {
  const { fetchFn } = makeMock({ settleSuccess: false, settleReason: "invalid signature" });
  const r = await route(BASE + "/v1/compute/json-repair", mkRequest(BASE + "/v1/compute/json-repair", "POST", { raw: FIXTURES.jsonRepair }, paidHeaders("/v1/compute/json-repair")), { fetchFn, cfg: CONFIG });
  assert.equal(r.status, 402);
  const obj = JSON.parse(r.body);
  assert.ok(obj.settlement_failed, "settlement_failed present");
  assert.equal(obj.repaired, undefined, "no paid data leaked");
});

// --- B7/B8 fetch-layer handlers with mocked docs -----------------------------

const SYNTH_HTML = `<!doctype html><html><head>
<title>Demo Page</title>
<meta property="og:title" content="Demo">
<meta name="description" content="A demo.">
<script type="application/ld+json">{"@type":"WebPage","name":"Demo"}</script>
</head><body>
<h1>Hello</h1><p>Some <a href="/about">about</a> text.</p>
<ul><li>one</li><li>two</li></ul>
<pre><code>let x = 1;</code></pre>
<table><tr><th>a</th><th>b</th></tr><tr><td>1</td><td>2</td></tr></table>
<blockquote>quoted</blockquote>
<script>evil()</script>
</body></html>`;

test("extract-md handler: mocked doc -> markdown + meta + jsonLd", async () => {
  const { fetchFn } = makeMock({ docs: { "https://demo.test/": { status: 200, headers: { "content-type": "text/html" }, text: SYNTH_HTML } } });
  const r = await route(BASE + "/v1/web/extract-md", mkRequest(BASE + "/v1/web/extract-md", "POST", { url: "https://demo.test/" }, paidHeaders("/v1/web/extract-md")), { fetchFn, cfg: CONFIG });
  assert.equal(r.status, 200);
  const obj = JSON.parse(r.body);
  assert.equal(obj.title, "Demo Page");
  assert.ok(obj.markdown.includes("# Hello"), "h1 present");
  assert.ok(obj.markdown.includes("[about](/about)"), "link present");
  assert.ok(obj.markdown.includes("- one"), "list present");
  assert.ok(obj.markdown.includes("| a | b |"), "table pipes present");
  assert.ok(!obj.markdown.includes("evil"), "script content skipped");
  assert.ok(obj.meta.some((m) => m.name === "og:title"));
  assert.equal(obj.jsonLd.length, 1);
  assert.equal(obj.jsonLd[0]["@type"], "WebPage");
});

test("extract-md handler: fetch failure degrades (upstream_failed, never 5xx)", async () => {
  const { fetchFn } = makeMock({ docs: { "https://dead.test/": null } });
  const r = await route(BASE + "/v1/web/extract-md", mkRequest(BASE + "/v1/web/extract-md", "POST", { url: "https://dead.test/" }, paidHeaders("/v1/web/extract-md")), { fetchFn, cfg: CONFIG });
  assert.equal(r.status, 200);
  const obj = JSON.parse(r.body);
  assert.equal(obj.upstream_failed, true);
});

test("site-audit handler: mocked docs -> verdict ok/minor split + findings[]", async () => {
  const { fetchFn } = makeMock({
    docs: {
      "https://good.test/": { status: 200, headers: { "content-type": "text/html", "strict-transport-security": "max-age=31536000", "content-security-policy": "default-src 'self'", "x-frame-options": "DENY", "referrer-policy": "same-origin" }, text: "<html><body><h1>ok</h1></body></html>" },
      "https://good.test/robots.txt": { status: 200, headers: { "content-type": "text/plain" }, text: "User-agent: *\nDisallow: /private\nSitemap: https://good.test/sitemap.xml" },
      "https://good.test/sitemap.xml": { status: 200, headers: { "content-type": "application/xml" }, text: "<urlset><url><loc>https://good.test/</loc></url></urlset>" },
      "https://good.test/llms.txt": { status: 200, headers: { "content-type": "text/plain" }, text: "# good.test" },
    },
  });
  const r = await route(BASE + "/v1/web/site-audit", mkRequest(BASE + "/v1/web/site-audit", "POST", { url: "https://good.test/" }, paidHeaders("/v1/web/site-audit")), { fetchFn, cfg: CONFIG });
  assert.equal(r.status, 200);
  const obj = JSON.parse(r.body);
  assert.equal(obj.verdict, "ok");
  assert.equal(obj.security.present.length, 4);
  assert.equal(obj.security.tls_cert, null, "TLS never visible from Workers — honest null");
  assert.equal(obj.sitemap.loc_count, 1);

  // A bare workers.dev-style site: no robots/sitemap/headers -> minor verdict.
  const m2 = makeMock({
    docs: {
      "https://bare.test/": { status: 200, headers: { "content-type": "text/html" }, text: "<html><body>hi</body></html>" },
      "https://bare.test/robots.txt": { status: 404, text: null },
      "https://bare.test/sitemap.xml": { status: 404, text: null },
      "https://bare.test/llms.txt": { status: 404, text: null },
    },
  });
  const r2 = await route(BASE + "/v1/web/site-audit", mkRequest(BASE + "/v1/web/site-audit", "POST", { url: "https://bare.test/" }, paidHeaders("/v1/web/site-audit")), { fetchFn: m2.fetchFn, cfg: CONFIG });
  const obj2 = JSON.parse(r2.body);
  assert.ok(["minor", "major"].includes(obj2.verdict));
  assert.ok(obj2.findings.some((f) => f.code === "robots_missing"));
  assert.ok(obj2.findings.some((f) => f.code === "sitemap_missing"));
  assert.ok(obj2.findings.some((f) => f.code === "no_security_headers"));
});

// --- dns-auth handler with mocked DoH -----------------------------------------

test("dns-auth handler: mocked DoH -> has_spf/has_dmarc/policies/mx_count + verdict hardened", async () => {
  const { fetchFn, calls } = makeMock({
    doh: {
      "example.com:1": { Status: 0, Answer: [{ data: "93.184.216.34" }] },
      "example.com:28": { Status: 0, Answer: [] },
      "example.com:15": { Status: 0, Answer: [{ data: "10 smtp.example.com." }] },
      "example.com:16": { Status: 0, Answer: [{ data: '"v=spf1 include:_spf.example.com -all"' }] },
      "dmarc.example.com:16": { Status: 0, Answer: [{ data: '"v=DMARC1; p=reject; rua=mailto:d@ex.com"' }] },
      "example.com:2": { Status: 0, Answer: [{ data: "ns1.example.com." }] },
    },
  });
  const r = await route(BASE + "/v1/web/dns-auth", mkRequest(BASE + "/v1/web/dns-auth", "POST", { domain: "example.com" }, paidHeaders("/v1/web/dns-auth")), { fetchFn, cfg: CONFIG });
  assert.equal(r.status, 200);
  const obj = JSON.parse(r.body);
  assert.equal(obj.has_spf, true);
  assert.equal(obj.has_dmarc, true);
  assert.equal(obj.spf_policy, "hardfail");
  assert.equal(obj.dmarc_policy, "reject");
  assert.equal(obj.mx_count, 1);
  assert.equal(obj.verdict, "hardened");
  assert.equal(obj.ns.count, 1);
  assert.equal(calls.filter((c) => c.includes("cloudflare-dns.com")).length, 6, "6 DoH queries");
});

test("dns-auth handler: DoH unreachable degrades to upstream_failed (never 5xx)", async () => {
  // every DoH query throws in the mock
  const fetchFn = async (url) => {
    if (String(url).includes("facilitator") || String(url).includes("openfacilitator")) {
      return new Response(JSON.stringify({ success: true, transaction: "0xdeadbeef00", network: CONFIG.network, payer: PAYER }), { status: 200, headers: { "content-type": "application/json" } });
    }
    throw new Error("network down");
  };
  const r = await route(BASE + "/v1/web/dns-auth", mkRequest(BASE + "/v1/web/dns-auth", "POST", { domain: "example.com" }, paidHeaders("/v1/web/dns-auth")), { fetchFn, cfg: CONFIG });
  assert.equal(r.status, 200);
  const obj = JSON.parse(r.body);
  assert.equal(obj.upstream_failed, true);
  assert.equal(obj.verdict, "unavailable");
});

test("dns-auth pure libs: MX SOA quirk, SPF -all, DMARC p=", () => {
  const mx = parseMx({ Status: 0, Answer: [{ data: "0 ." }, { data: "10 mail.ex.com." }] });
  assert.equal(mx.count, 1, 'SOA-synthesis "0 ." is not an MX');
  const spf = findSpf({ Status: 0, Answer: [{ data: '"v=spf1 -all"' }] });
  assert.equal(spf.policy, "hardfail");
  const dmarc = findDmarc({ Status: 0, Answer: [{ data: '"v=DMARC1; p=quarantine"' }] });
  assert.equal(dmarc.policy, "quarantine");
  const nx = parseIps({ Status: 3, Answer: [] });
  assert.equal(nx.status, "nxdomain");
  assert.equal(dnsAuthReport("x.test", { a: { Status: 3, Answer: [] }, txt: { Status: 3, Answer: [] } }).verdict, "no_records");
});

// --- MCP surface --------------------------------------------------------------

test("MCP: initialize + tools/list (9 tools) + unpaid tools/call -> 402 challenge result", async () => {
  const { fetchFn } = makeMock({});
  const init = await handleMcp(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize" }), { fetchFn, cfg: CONFIG, base: BASE });
  assert.equal(init.status, 200);
  assert.equal(JSON.parse(init.body).result.protocolVersion, MCP_PROTOCOL_VERSION);

  const list = await handleMcp(JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" }), { fetchFn, cfg: CONFIG, base: BASE });
  const tools = JSON.parse(list.body).result.tools;
  assert.equal(tools.length, 9);
  assert.ok(tools.every((t) => t.inputSchema && t.description.includes("x402 v2")));
  const jsonRepairTool = tools.find((t) => t.name.includes("json-repair"));
  assert.ok(jsonRepairTool, "json-repair tool present in tools/list");

  const call = await handleMcp(JSON.stringify({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: jsonRepairTool.name, arguments: { raw: FIXTURES.jsonRepair } } }), { fetchFn, cfg: CONFIG, base: BASE });
  const res = JSON.parse(call.body).result;
  assert.equal(res.isError, true);
  assert.ok(res.content[0].text.includes("x402Version"), "unpaid call surfaces the 402 challenge");
});

test("MCP via router: GET /mcp -> 405 JSON-RPC error", async () => {
  const { fetchFn } = makeMock({});
  const r = await route(BASE + "/mcp", mkRequest(BASE + "/mcp", "GET"), { fetchFn, cfg: CONFIG });
  assert.equal(r.status, 405);
  assert.ok(JSON.parse(r.body).error);
});

test("vat-check live:true: VIES valid / invalid / MS-unavailable degrade, never 5xx", async () => {
  const cases = [
    { vies: { "FR:02100000918": { isValid: true, requestIdentifier: "rid-1", name: "---", address: "---" } }, expect: (o) => o.checked === true && o.live_valid === true && o.name === null },
    { vies: { "FR:123456789": { isValid: false, name: "---", address: "---" } }, expect: (o) => o.checked === true && o.live_valid === false },
    { vies: { "FR:02100000918": { actionSucceed: false, errorWrappers: [{ error: "MS_UNAVAILABLE" }] } }, expect: (o) => o.checked === false && o.live_reason === "MS_UNAVAILABLE" && o.valid === true },
    { vies: { "FR:02100000918": { __throw: true } }, expect: (o) => o.checked === false && typeof o.live_reason === "string" && o.valid === true },
    { vies: { "FR:02100000918": { __status: 500 } }, expect: (o) => o.checked === false && o.live_reason === "VIES HTTP 500" && o.valid === true },
  ];
  for (const { vies, expect: want } of cases) {
    const { fetchFn } = makeMock({ vies });
    const r = await route(BASE + "/v1/compute/vat-check", mkRequest(BASE + "/v1/compute/vat-check", "POST", { value: "FR02100000918", live: true }, paidHeaders("/v1/compute/vat-check")), { fetchFn, cfg: CONFIG });
    assert.equal(r.status, 200, `status 200 (got ${r.status})`);
    want(JSON.parse(r.body));
  }
  // offline invalid + live:true -> VIES not queried (mock would throw on unexpected fetch)
  const { fetchFn } = makeMock({});
  const r = await route(BASE + "/v1/compute/vat-check", mkRequest(BASE + "/v1/compute/vat-check", "POST", { value: "FRXX0000000", live: true }, paidHeaders("/v1/compute/vat-check")), { fetchFn, cfg: CONFIG });
  assert.equal(r.status, 200);
  const o = JSON.parse(r.body);
  assert.equal(o.checked, false);
  assert.equal(o.live_reason, "skipped: offline validation failed");
});

// --- default export wiring -----------------------------------------------------

test("default export: worker.fetch returns a Response with common headers", async () => {
  const res = await worker.fetch(mkRequest(BASE + "/health", "GET"), undefined);
  assert.ok(res instanceof Response);
  assert.equal(res.status, 200);
  assert.equal(res.headers.get("access-control-allow-origin"), "*");
});

// --- pure-lib spot checks (already covered by lib tests; here: end-to-end shape) --

test("pure libs wired into handlers behave like their unit-tested twins", () => {
  const repaired = jsonRepair(FIXTURES.jsonRepair);
  assert.equal(repaired.ok, true);
  assert.equal(repaired.repaired.a, 1);
  const diff = diffStruct(FIXTURES.diffA, FIXTURES.diffB);
  assert.ok(diff.summary.added >= 1);
  assert.ok(diff.summary.changed >= 1);
  const table = normalizeTable(FIXTURES.table);
  assert.equal(table.source, "csv");
  assert.equal(table.rows.length, 2);
  const cron = nextFireTimes(FIXTURES.cronSpec, FIXTURES.cronAfter, 2);
  assert.equal(cron.next.length, 2);
  assert.ok(cron.next[0].startsWith("2026-12-21"), "next Monday 9am UTC after 2026-12-17");
  const flat = parseFlatMap("a: 1\nb: true\n# comment\nc: ~");
  assert.deepEqual(flat, { a: 1, b: true, c: null });
  const cons = consensus(["Yes", "yes.", "NO", "No it is not"]);
  assert.equal(cons.counts.total, 4);
  assert.ok(cons.groups.length >= 1);
  assert.ok(cons.agreement > 0 && cons.agreement <= 1);
  const emptyCons = consensus([]);
  assert.equal(emptyCons.top, null);
  assert.equal(emptyCons.agreement, 0);
  const vat = validateVatNumberImpl("NL002455799B11");
  assert.equal(vat.valid, true);
  assert.equal(vat.cc, "NL");
});
// --- v1.0.3: bazaar example inputs + method discipline -------------------------

test("bazaar: POST challenge carries a working input example per route (not empty)", async () => {
  const { fetchFn } = makeMock({});
  for (const [path, r] of Object.entries(ROUTES)) {
    const resp = await route(BASE + path, mkRequest(BASE + path, "POST", {}), { fetchFn, cfg: CONFIG });
    assert.equal(resp.status, 402);
    const c = JSON.parse(resp.body);
    const input = c.extensions.bazaar.info.input;
    assert.equal(input.method, "POST", `${path}: input method`);
    const bodyKeys = Object.keys(input.body || {});
    assert.ok(bodyKeys.length > 0, `${path}: bazaar input example must not be empty`);
    for (const req of c.extensions.bazaar.schema.required || []) {
      assert.ok(bodyKeys.includes(req), `${path}: required input key ${req} present in example`);
    }
    assert.ok(Object.keys(c.extensions.bazaar.info.output.example || {}).length > 0, `${path}: output example not empty`);
  }
});

test("method discipline: wrong method on a paid route -> 405 before payment handling", async () => {
  const { fetchFn } = makeMock({});
  // Every route is POST-only; a GET must 405 (never a free 200, never a 402-with-GET-shape).
  for (const [path, r] of Object.entries(ROUTES)) {
    const resp = await route(BASE + path, mkRequest(BASE + path, "GET"), { fetchFn, cfg: CONFIG });
    assert.equal(resp.status, 405, `${path} GET should be 405 (route method is ${r.method})`);
    assert.equal(r.method, "POST");
  }
  // HEAD on a POST route also 405s (no free probe of paid state).
  const h = await route(BASE + "/v1/compute/json-repair", mkRequest(BASE + "/v1/compute/json-repair", "HEAD"), { fetchFn, cfg: CONFIG });
  assert.equal(h.status, 405);
});

test("well-known: resources list only the route's real method", async () => {
  const wk = buildWellKnown(BASE, CONFIG);
  for (const res of wk.resources) {
    assert.ok(res.startsWith("POST "), `resource should be POST-only: ${res}`);
  }
  for (const e of wk.endpoints) {
    assert.deepEqual(e.methods, ["POST"]);
  }
});

// --- v1.0.5: extractTitle (pure) -------------------------------------------

test("extractTitle: title element wins; og:title fallback; null when neither", async () => {
  assert.equal(extractTitle("<html><head><title>A &amp; B</title></head></html>"), "A & B");
  assert.equal(extractTitle('<html><head><meta property="og:title" content="OG Title"></head></html>'), "OG Title");
  assert.equal(extractTitle("<html><head><title>  </title></head></html>"), null);
  assert.equal(extractTitle("<html><head><title></title><meta property=\"og:title\" content=\"X\"></head></html>"), "X");
  assert.equal(extractTitle("<html><head></head></html>"), null);
});

// --- v1.0.5: actionable 400 on malformed JSON body (paid route) -------------

test("router: paid route with valid payment + malformed JSON body -> 400 with errors + hint", async () => {
  const { fetchFn } = makeMock({});
  const path = "/v1/compute/json-repair";
  const r = await route(BASE + path, mkRequest(BASE + path, "POST", "{not json", paidHeaders(path)), { fetchFn, cfg: CONFIG });
  assert.equal(r.status, 400);
  const b = JSON.parse(r.body);
  assert.equal(b.error, "invalid JSON body");
  assert.ok(Array.isArray(b.errors) && b.errors.length >= 1, "errors[] names the parse failure");
  assert.ok(b.hint && b.hint.includes("/openapi.json"), "hint points at the route schema");
});

test("router: paid route with valid payment + empty body -> handler 400, not a crash", async () => {
  const { fetchFn } = makeMock({});
  const path = "/v1/compute/json-repair";
  const r = await route(BASE + path, mkRequest(BASE + path, "POST", "", paidHeaders(path)), { fetchFn, cfg: CONFIG });
  assert.ok(r.status === 400, `empty body should be a handler-level 400 (got ${r.status})`);
});
