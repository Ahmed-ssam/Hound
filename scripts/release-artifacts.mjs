#!/usr/bin/env node
// Collect release installers, write SHA256SUMS.txt and a provenance record.
//
//   node scripts/release-artifacts.mjs [outDir]
//
// Reads target/release/bundle/{nsis,msi}, copies the installers to outDir
// (default: dist-release/), and records exactly what was built from what:
// artifact hashes, lockfile hashes, toolchain versions, git state and time.
// In CI, GitHub build-provenance attestations are added on top of this
// (see .github/workflows/release.yml); locally this file is the record.

import { createHash } from "node:crypto";
import { copyFileSync, existsSync, mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { execFileSync } from "node:child_process";

const root = resolve(import.meta.dirname, "..");
const out = resolve(root, process.argv[2] ?? "dist-release");
const bundle = join(root, "target", "release", "bundle");

const sha256 = (p) => createHash("sha256").update(readFileSync(p)).digest("hex");
const run = (cmd, args) => {
  try {
    return execFileSync(cmd, args, { cwd: root, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim();
  } catch {
    return null;
  }
};

const conf = JSON.parse(readFileSync(join(root, "apps/desktop/src-tauri/tauri.conf.json"), "utf8"));
const version = conf.version;
const found = [];
for (const [kind, ext] of [["nsis", ".exe"], ["msi", ".msi"]]) {
  const dir = join(bundle, kind);
  if (!existsSync(dir)) continue;
  for (const f of readdirSync(dir)) {
    if (f.endsWith(ext) && f.includes(version)) found.push({ kind, path: join(dir, f), name: f });
  }
}
if (found.length === 0) {
  console.error(`No installers for version ${version} in ${bundle}. Run: cd apps/desktop; npm.cmd run tauri build`);
  process.exit(1);
}

mkdirSync(out, { recursive: true });
const artifacts = found.map((a) => {
  copyFileSync(a.path, join(out, a.name));
  return { file: a.name, kind: a.kind, bytes: statSync(a.path).size, sha256: sha256(a.path) };
});
writeFileSync(join(out, "SHA256SUMS.txt"), artifacts.map((a) => `${a.sha256}  ${a.file}`).join("\n") + "\n");

const status = run("git", ["status", "--porcelain"]);
const provenance = {
  product: conf.productName,
  version,
  identifier: conf.identifier,
  artifacts,
  inputs: {
    git_commit: run("git", ["rev-parse", "HEAD"]) ?? "none",
    git_dirty: status === null ? null : status.length > 0,
    cargo_lock_sha256: sha256(join(root, "Cargo.lock")),
    package_lock_sha256: sha256(join(root, "apps/desktop/package-lock.json")),
    tauri_conf_sha256: sha256(join(root, "apps/desktop/src-tauri/tauri.conf.json")),
  },
  toolchain: {
    rustc: run("rustc", ["--version"]),
    cargo: run("cargo", ["--version"]),
    node: process.version,
    os: `${process.platform} ${process.arch}`,
  },
  signed: false,
  built_at: new Date().toISOString(),
  notes: "Unsigned pre-release. Verify downloads with SHA256SUMS.txt (Get-FileHash -Algorithm SHA256).",
};
writeFileSync(join(out, "provenance.json"), JSON.stringify(provenance, null, 2) + "\n");

for (const a of artifacts) console.log(`${a.sha256}  ${a.file}  (${(a.bytes / 1048576).toFixed(1)} MB)`);
console.log(`Wrote ${join(out, "SHA256SUMS.txt")} and provenance.json`);
