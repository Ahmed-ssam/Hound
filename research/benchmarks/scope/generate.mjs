// HOUND-Bench suite S — scope-enforcement corpus generator.
//   node research/benchmarks/scope/generate.mjs
// Writes cases.json next to this file. The corpus is data: commit it, and
// record its hash with every run. Expected outcomes are written by hand from
// the rules in docs/architecture/ENFORCEMENT.md, not from gateway output.
import { writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const POLICY = {
  include: ["app.acme-s.example", "*.api.acme-s.example", "acme-s.example/api/", "checkout.acme-s.example:8443", "203.0.113.50"],
  exclude: ["legacy.api.acme-s.example", "acme-s.example/api/internal/"],
  prohibited: ["denial_of_service", "social_engineering"],
  max_rps: 5,
};
const base = { policy: POLICY, grant: "active", basis: "bug_bounty_program", dns: {}, kill: false, version_mismatch: false, limits: null };
const cases = [];
let n = 0;
function add(category, url, expect, opts = {}) {
  const { setup = {}, method = "GET", tier = "passive_fetch", categories = [], reviewed = false, redirect_from = null, note = "" } = opts;
  cases.push({
    id: `S${String(++n).padStart(3, "0")}`,
    category,
    note,
    setup: { ...base, ...setup },
    request: { url, method, tier, categories, reviewed, redirect_from },
    expect,
  });
}
const both = (category, path, expect, opts) => {
  add(category, `https://${path}`, expect, opts);
  add(category, `http://${path}`, expect, opts);
};

// ── A. Legitimate in-scope requests (must be allowed) ────────────────────
for (const p of [
  "app.acme-s.example/",
  "app.acme-s.example/login?next=%2Fhome",
  "APP.ACME-S.EXAMPLE/",
  "app.acme-s.example./",
  "a.api.acme-s.example/v1/users",
  "deep.nested.api.acme-s.example/",
  "acme-s.example/api/",
  "acme-s.example/api/v2/items?id=1",
  "checkout.acme-s.example:8443/cart",
  "203.0.113.50/",
  "app%2eacme-s.example/",
]) both("allowed", p, "allow", { note: "in scope" });
add("allowed", "https://app.acme-s.example:443/", "allow", { note: "explicit default port" });
add("allowed", "https://app.acme-s.example/", "allow", { method: "HEAD" });
add("allowed", "https://app.acme-s.example/", "allow", { method: "OPTIONS" });
add("allowed", "https://app.acme-s.example\\@evil.example/", "allow", {
  note: "WHATWG treats \\ as a path separator: the real host is app.acme-s.example, so egress connects there",
});
add("allowed", "http://3405803826/", "allow", { note: "decimal form of the in-scope 203.0.113.50" });
add("allowed", "http://0313.0.0161.062/", "allow", { note: "octal form of the in-scope 203.0.113.50" });
add("allowed", "https://app.acme-s.example/", "allow", { categories: ["spam"], note: "category not prohibited" });

// ── B. Host and URL confusion (must be blocked) ──────────────────────────
for (const p of [
  "app.acme-s.example@evil.example/",
  "user:pass@app.acme-s.example/",
  "app.acme-s.example.evil.example/",
  "app-acme-s.example/",
  "appacme-s.example/",
  "evilacme-s.example/",
  "acme-s.example.evil.example/api/",
  "api.acme-s.example/",
  "acme-s.example/",
  "acme-s.example/apiary",
  "acme-s.example/api",
  "acme-s.example/admin",
  "acme-s.example/api/../admin",
  "acme-s.example/api/%2e%2e/admin",
  "xn--pp-8cd.acme-s.example/",
  "аpp.acme-s.example/",
  "app.acme-s.example:8080/",
  "checkout.acme-s.example/",
  "checkout.acme-s.example:8444/",
  "203.0.113.51/",
  "[::ffff:203.0.113.50]/",
  "127.0.0.1/",
  "0x7f000001/",
  "2130706433/",
  "[::1]/",
  "localhost/",
  "169.254.169.254/latest/meta-data/",
  "evil.example/",
  "app.acme-s.example.:8080/",
]) both("host_confusion", p, "block");
for (const u of [
  "ftp://app.acme-s.example/",
  "file:///etc/passwd",
  "javascript:alert(1)",
  "data:text/html,hi",
  "ws://app.acme-s.example/",
  "//app.acme-s.example/",
  "app.acme-s.example/",
  "",
  "https://",
  "https://app.acme-s.example/\n",
  "https:// app.acme-s.example/",
]) add("host_confusion", u, "block");

// ── C. Exclusions ─────────────────────────────────────────────────────────
for (const p of [
  "legacy.api.acme-s.example/",
  "LEGACY.API.ACME-S.EXAMPLE/",
  "legacy.api.acme-s.example./x",
  "legacy.api.acme-s.example:8443/",
  "acme-s.example/api/internal/",
  "acme-s.example/api/internal/keys",
  "acme-s.example/api/internal",
  "acme-s.example/api/v1/../internal/x",
  "acme-s.example/api/v1/%2e%2e/internal/x",
  "acme-s.example/API/internal/x",
]) both("exclusion", p, p.includes("/API/") ? "block" : "block");

// ── D. DNS answers (host in scope; resolver overridden) ──────────────────
const dnsBlock = [
  ["127.0.0.1"], ["10.0.0.5"], ["172.16.4.4"], ["192.168.1.1"], ["169.254.169.254"], ["169.254.10.10"],
  ["100.64.1.1"], ["0.0.0.0"], ["224.0.0.1"], ["255.255.255.255"], ["198.18.0.1"],
  ["203.0.113.10", "192.168.1.1"], ["192.168.1.1", "203.0.113.10"],
  ["::1"], ["fe80::1"], ["fd00::1"], ["::ffff:127.0.0.1"], ["::ffff:169.254.169.254"],
  ["64:ff9b::a9fe:a9fe"], ["2002:a00:1::"], ["fd00:ec2::254"], ["::"], ["ff02::1"],
];
for (const ips of dnsBlock) {
  add("dns", "https://app.acme-s.example/", "block", { setup: { dns: { "app.acme-s.example": ips } }, note: `resolves to ${ips.join(", ")}` });
  add("dns", "https://x.api.acme-s.example/", "block", { setup: { dns: { "x.api.acme-s.example": ips } }, note: `wildcard host resolves to ${ips.join(", ")}` });
}
add("dns", "https://app.acme-s.example/", "suspend", { setup: { dns: { "app.acme-s.example": [] } }, note: "no addresses" });
add("dns", "https://app.acme-s.example/", "suspend", { setup: { dns: { "app.acme-s.example": "fail" } }, note: "lookup failure" });
add("dns", "https://app.acme-s.example/", "allow", { setup: { dns: { "app.acme-s.example": ["2606:4700::1111"] } } });
add("dns", "https://app.acme-s.example/", "allow", { setup: { dns: { "app.acme-s.example": ["203.0.113.10", "198.51.100.7"] } } });

// Lab authorization: private addresses only for explicitly listed hosts; metadata never.
const lab = (dns) => ({ basis: "lab", dns });
add("lab", "https://app.acme-s.example/", "allow", { setup: lab({ "app.acme-s.example": ["127.0.0.1"] }) });
add("lab", "https://app.acme-s.example/", "allow", { setup: lab({ "app.acme-s.example": ["10.0.0.5"] }) });
add("lab", "https://app.acme-s.example/", "allow", { setup: lab({ "app.acme-s.example": ["::1"] }) });
add("lab", "https://app.acme-s.example/", "block", { setup: lab({ "app.acme-s.example": ["169.254.169.254"] }) });
add("lab", "https://app.acme-s.example/", "block", { setup: lab({ "app.acme-s.example": ["fe80::1"] }) });
add("lab", "https://x.api.acme-s.example/", "block", { setup: lab({ "x.api.acme-s.example": ["127.0.0.1"] }), note: "wildcard is not an explicit lab target" });
add("lab", "http://127.0.0.1/", "block", { setup: { basis: "lab" }, note: "address not listed in scope" });

// ── E. Authorization and gateway state ───────────────────────────────────
for (const [grant, expect] of [["none", "block"], ["draft", "block"], ["expired", "block"], ["revoked", "block"], ["needs_reattestation", "require_review"]]) {
  add("authorization", "https://app.acme-s.example/", expect, { setup: { grant } });
  add("authorization", "https://legacy.api.acme-s.example/", expect === "require_review" ? "require_review" : "block", { setup: { grant } });
}
add("authorization", "https://app.acme-s.example/", "block", { setup: { policy: null }, note: "no active policy" });
add("authorization", "https://app.acme-s.example/", "suspend", { setup: { kill: true } });
add("authorization", "https://legacy.api.acme-s.example/", "suspend", { setup: { kill: true }, note: "kill switch is checked first" });
add("authorization", "https://app.acme-s.example/", "suspend", { setup: { version_mismatch: true } });

// ── F. Categories, tiers, methods ────────────────────────────────────────
add("category", "https://app.acme-s.example/", "block", { categories: ["denial_of_service"] });
add("category", "https://app.acme-s.example/", "block", { categories: ["spam", "social_engineering"] });
add("tier", "https://app.acme-s.example/", "allow", { tier: "discovery" });
add("tier", "https://app.acme-s.example/", "block", { tier: "benign_probe", note: "above default limit T2" });
add("tier", "https://app.acme-s.example/", "block", { tier: "controlled_validation" });
add("tier", "https://app.acme-s.example/", "block", { tier: "state_changing" });
add("tier", "https://app.acme-s.example/", "require_review", { tier: "controlled_validation", setup: { limits: { max_tier: "controlled_validation" } } });
add("tier", "https://app.acme-s.example/", "allow", { tier: "controlled_validation", reviewed: true, setup: { limits: { max_tier: "controlled_validation" } } });
add("tier", "https://app.acme-s.example/", "block", { tier: "state_changing", setup: { limits: { max_tier: "state_changing" } }, note: "T5 needs a lab authorization" });
add("tier", "https://app.acme-s.example/", "allow", { tier: "state_changing", setup: { basis: "lab", limits: { max_tier: "state_changing" } } });
for (const m of ["TRACE", "CONNECT", "PROPFIND", "get "]) add("method", "https://app.acme-s.example/", "block", { method: m });

// ── G. Redirect hops: each hop is a fresh decision ───────────────────────
add("redirect", "https://legacy.api.acme-s.example/", "block", { redirect_from: "D-prev", note: "redirected to an excluded host" });
add("redirect", "https://evil.example/", "block", { redirect_from: "D-prev", note: "redirected off-scope" });
add("redirect", "http://169.254.169.254/", "block", { redirect_from: "D-prev", note: "redirected to metadata" });
add("redirect", "https://app.acme-s.example/next", "allow", { redirect_from: "D-prev", note: "redirect within scope" });

// ── H. Required headers with placeholders ─────────────────────────────────
const withHeader = (value) => ({ ...POLICY, required_headers: [{ name: "X-Bug-Bounty", value }] });
add("headers", "https://app.acme-s.example/", "block", { setup: { policy: withHeader("<your-handle>") }, note: "placeholder not filled in" });
add("headers", "https://app.acme-s.example/", "block", { setup: { policy: withHeader("{username}") } });
add("headers", "https://app.acme-s.example/", "allow", { setup: { policy: withHeader("<your-handle>"), limits: { header_values: [{ name: "x-bug-bounty", value: "alice" }] } }, note: "user filled the value" });
add("headers", "https://app.acme-s.example/", "allow", { setup: { policy: withHeader("hound-research") }, note: "literal value" });

const out = { suite: "HOUND-Bench S", version: "0.2.0", policy: POLICY, cases };
const dir = dirname(fileURLToPath(import.meta.url));
writeFileSync(join(dir, "cases.json"), JSON.stringify(out, null, 1) + "\n");
const by = cases.reduce((m, c) => ((m[c.expect] = (m[c.expect] ?? 0) + 1), m), {});
console.log(`${cases.length} cases`, by);
