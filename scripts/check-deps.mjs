#!/usr/bin/env node
// Enforces the crate dependency rules from docs/architecture/ARCHITECTURE.md §2
// and ADR-0002/0003. Rules naming crates that do not exist yet are skipped,
// so the check grows stricter automatically as phases land.
import { execFileSync } from "node:child_process";

const meta = JSON.parse(
  execFileSync("cargo", ["metadata", "--format-version", "1"], { encoding: "utf8", maxBuffer: 64 * 1024 * 1024 }),
);
const byId = new Map(meta.packages.map((p) => [p.id, p]));
const members = new Set(meta.workspace_members);
const nodes = new Map(meta.resolve.nodes.map((n) => [n.id, n]));

/** Direct normal (non-dev, non-build) dependency names of a package. */
function direct(id) {
  const n = nodes.get(id);
  return new Set((n?.deps ?? []).filter((d) => d.dep_kinds.some((k) => k.kind === null)).map((d) => byId.get(d.pkg).name));
}

/** All transitive normal (non-dev, non-build) dependency names of a package. */
function closure(id) {
  const seen = new Set();
  const stack = [id];
  while (stack.length) {
    const n = nodes.get(stack.pop());
    for (const d of n?.deps ?? []) {
      if (!d.dep_kinds.some((k) => k.kind === null)) continue;
      if (seen.has(d.pkg)) continue;
      seen.add(d.pkg);
      stack.push(d.pkg);
    }
  }
  return new Set([...seen].map((i) => byId.get(i).name));
}

const RULES = [
  { crate: "hound-gateway", forbid: ["hound-ai", "hound-planner", "hound-policy", "hound-fetch", "reqwest", "hyper"], why: "ADR-0002/0003: the gateway decides; it links no AI, no policy extraction and no HTTP client" },
  { crate: "hound-scope", forbid: ["hound-store", "hound-ai", "reqwest", "hyper"], why: "scope matching is a pure library" },
  { crate: "hound-egress", forbid: ["hound-ai", "hound-policy", "hound-fetch"], why: "egress only executes permits" },
  { crate: "hound-discovery", forbid: ["hound-ai", "hound-policy", "hound-fetch"], why: "workers act only through gateway + egress; no AI in the request path" },
  { crate: "hound-workers", forbid: ["hound-ai", "hound-policy", "hound-fetch", "hound-planner", "hound-orchestrator"], why: "analysis workers act only through gateway + egress; no AI, and they cannot re-plan or schedule themselves" },
  { crate: "hound-verify", forbid: ["hound-ai", "hound-gateway", "hound-egress", "hound-fetch", "hound-workers", "reqwest", "hyper"], why: "verification is deterministic and offline: no AI, no network, no new requests" },
  { crate: "hound-report", forbid: ["hound-ai", "hound-gateway", "hound-egress", "hound-fetch", "reqwest", "hyper"], why: "reports are rendered offline from stored findings; no AI drafting in v1" },
  { crate: "hound-redact", forbid: ["hound-types", "hound-store", "hound-ai", "reqwest", "hyper"], why: "the scrubber is a leaf every layer can use" },
  { crate: "hound-types", forbid: ["hound-store", "rusqlite", "reqwest", "hyper"], why: "types crate must stay dependency-light" },
  { crate: "hound-store", forbid: ["hound-gateway", "hound-ai", "reqwest", "hyper"], why: "storage has no network access" },
  { crate: "hound-policy", forbid: ["hound-fetch", "hound-gateway", "hound-egress", "reqwest", "hyper"], why: "policy analysis is offline; fetching is the shell's job" },
  { crate: "hound-fetch", forbid: ["hound-policy", "hound-store", "hound-ai"], why: "the documentation fetcher stays a leaf" },
  { crate: "hound-planner", forbid: ["hound-gateway", "hound-egress", "hound-discovery", "hound-ai", "hound-policy", "hound-fetch", "reqwest", "hyper"], why: "planning is pure: it proposes tasks, never executes or authorizes them" },
  { crate: "hound-orchestrator", forbid: ["hound-ai", "hound-policy", "hound-fetch"], why: "the orchestrator only starts workers (no AI, no direct HTTP client: requests go worker → gateway → egress)" },
];
// ADR-0002: only these crates may link an HTTP client *directly*. Others reach
// targets only through hound-egress (and its permits). hound-fetch is
// infrastructure egress for user-entered documentation URLs only.
const HTTP_ALLOWED = new Set(["hound-egress", "hound-ai", "hound-fetch", "hound-desktop"]);
const HTTP_CRATES = ["reqwest", "hyper", "ureq", "isahc", "surf"];

let failures = 0;
for (const id of members) {
  const pkg = byId.get(id);
  const deps = closure(id);
  for (const r of RULES.filter((r) => r.crate === pkg.name)) {
    for (const f of r.forbid) {
      if (deps.has(f)) {
        console.error(`✗ ${pkg.name} depends on ${f} — ${r.why}`);
        failures++;
      }
    }
  }
  if (!HTTP_ALLOWED.has(pkg.name) && pkg.name.startsWith("hound-")) {
    const own = direct(id);
    for (const h of HTTP_CRATES) {
      if (own.has(h)) {
        console.error(`✗ ${pkg.name} links HTTP client ${h} — ADR-0002: only hound-egress may contact targets`);
        failures++;
      }
    }
  }
}

if (failures) {
  console.error(`\n${failures} dependency rule violation(s).`);
  process.exit(1);
}
console.log(`✓ dependency rules hold for ${members.size} workspace crates`);
