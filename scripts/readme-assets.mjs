#!/usr/bin/env node
// Generate the README's feature card and buttons (assets/features.svg,
// assets/btn-*.svg). They embed the app's Outfit font (SIL Open Font License)
// so they render the same on GitHub and everywhere else. The animated banner
// (assets/banner.svg) is hand-written and contains no text.
//
//   cd apps/desktop; npm.cmd install   # provides the font files
//   node scripts/readme-assets.mjs

import { readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";

const root = resolve(import.meta.dirname, "..");
const font = readFileSync(join(root, "apps/desktop/node_modules/@fontsource-variable/outfit/files/outfit-latin-wght-normal.woff2")).toString("base64");
const fontFace = `@font-face{font-family:"Outfit";src:url(data:font/woff2;base64,${font}) format("woff2");font-weight:100 900;}`;

const C = { bg: "#111318", s1: "#171A21", s2: "#1E222B", border: "#262A35", text: "#E6E8EE", muted: "#9097A6", violet: "#8B5CF6", cyan: "#00D9FF", amber: "#FF9F43", red: "#FF4D5E" };
const esc = (s) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");

// ── Feature card ────────────────────────────────────────────────────────────
// Simple line icons (24×24 grid), drawn in the accent colour.
const icons = {
  gate: `<path d="M5 3v18M19 3v18M5 8h14M5 16h14"/><circle cx="12" cy="12" r="2.2"/>`,
  policy: `<path d="M6 3h9l4 4v14H6z"/><path d="M14 3v5h5M9 12h7M9 16h5"/>`,
  plan: `<path d="M4 6h10M4 12h16M4 18h7"/><circle cx="18" cy="6" r="2"/><circle cx="14" cy="18" r="2"/>`,
  evidence: `<path d="M12 3l7 3v6c0 4.5-3 7.5-7 9-4-1.5-7-4.5-7-9V6z"/><path d="M8.5 12l2.5 2.5 4.5-5"/>`,
  ai: `<rect x="5" y="7" width="14" height="11" rx="3"/><path d="M12 3v4M9 12h.01M15 12h.01M9 18v2M15 18v2"/>`,
  research: `<path d="M4 20V10M10 20V4M16 20v-7M22 20H2"/>`,
};
const features = [
  ["gate", C.cyan, "Fail-closed gateway", ["Every request needs a permit. No policy,", "no authorization, no traffic."]],
  ["policy", C.violet, "Policy to rules", ["Scope, exclusions and limits come with", "their source sentence. You review them."]],
  ["plan", C.cyan, "Explained planning", ["Every task shows why it was chosen and", "why it can or cannot run."]],
  ["evidence", C.violet, "Evidence, not claims", ["Verified only by deterministic rules or", "by you. AI never verifies a finding."]],
  ["ai", C.amber, "Local-first AI, optional", ["Redacted and budgeted. AI suggests", "where to look; it never authorizes."]],
  ["research", C.cyan, "Reproducible research", ["Benchmarks run from manifests and", "replay. Metrics come from raw outputs."]],
];
const W = 1280, pad = 24, cols = 3, cardW = (W - pad * (cols + 1)) / cols, cardH = 150, H = pad * 3 + cardH * 2;
let cards = "";
features.forEach(([icon, color, title, lines], i) => {
  const x = pad + (i % cols) * (cardW + pad), y = pad + Math.floor(i / cols) * (cardH + pad);
  cards += `
  <g class="card" style="animation-delay:${(i * 0.12).toFixed(2)}s">
    <rect x="${x}" y="${y}" width="${cardW}" height="${cardH}" rx="16" fill="${C.s1}" stroke="${C.border}"/>
    <rect x="${x + 24}" y="${y + 24}" width="44" height="44" rx="12" fill="${color}" fill-opacity=".12"/>
    <g transform="translate(${x + 34} ${y + 34})" fill="none" stroke="${color}" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" transform-origin="12 12">
      <g transform="scale(1)">${icons[icon]}</g>
    </g>
    <text x="${x + 84}" y="${y + 53}" class="t">${esc(title)}</text>
    <text x="${x + 24}" y="${y + 100}" class="d">${esc(lines[0])}</text>
    <text x="${x + 24}" y="${y + 124}" class="d">${esc(lines[1])}</text>
  </g>`;
});
const featuresSvg = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${W} ${H}" width="${W}" height="${H}" role="img" aria-label="Fail-closed gateway, policy to rules, explained planning, evidence not claims, local-first AI, reproducible research">
  <style>${fontFace}
    .t{font:600 21px Outfit,"Segoe UI",system-ui,sans-serif;fill:${C.text}}
    .d{font:400 16px Outfit,"Segoe UI",system-ui,sans-serif;fill:${C.muted}}
    .card{animation:rise .7s ease-out both}
    @keyframes rise{from{opacity:0;transform:translateY(10px)}to{opacity:1;transform:none}}
    @media (prefers-reduced-motion:reduce){.card{animation:none}}
  </style>
  <rect width="${W}" height="${H}" rx="20" fill="${C.bg}"/>${cards}
</svg>
`;
writeFileSync(join(root, "assets/features.svg"), featuresSvg);

// ── Buttons ─────────────────────────────────────────────────────────────────
const btnIcons = {
  download: `<path d="M12 4v11M7 10l5 5 5-5M5 20h14"/>`,
  book: `<path d="M4 5.5A2.5 2.5 0 0 1 6.5 3H20v15H6.5A2.5 2.5 0 0 0 4 20.5z"/><path d="M4 20.5A2.5 2.5 0 0 0 6.5 23H20"/>`,
  chart: `<path d="M4 20V10M10 20V4M16 20v-7M22 20H2"/>`,
};
function button(file, label, icon, primary) {
  const charW = 10.4; // Outfit 600 at 20px, average Latin width
  const w = Math.round(68 + label.length * charW + 28), h = 56;
  const fill = primary ? C.violet : C.s1;
  const stroke = primary ? C.violet : C.border;
  const fg = primary ? "#FFFFFF" : C.text;
  const accent = primary ? "#FFFFFF" : C.cyan;
  const svg = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${w} ${h}" width="${w}" height="${h}" role="img" aria-label="${esc(label)}">
  <style>${fontFace}
    .l{font:600 20px Outfit,"Segoe UI",system-ui,sans-serif;fill:${fg}}
    .glow{animation:glow 3.2s ease-in-out infinite}
    @keyframes glow{0%,100%{stroke-opacity:.35}50%{stroke-opacity:.9}}
    @media (prefers-reduced-motion:reduce){.glow{animation:none}}
  </style>
  <rect x="1" y="1" width="${w - 2}" height="${h - 2}" rx="${(h - 2) / 2}" fill="${fill}" stroke="${stroke}" stroke-width="2"/>
  <rect class="glow" x="1" y="1" width="${w - 2}" height="${h - 2}" rx="${(h - 2) / 2}" fill="none" stroke="${primary ? C.cyan : C.violet}" stroke-width="2"/>
  <g transform="translate(26 16)" fill="none" stroke="${accent}" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">${btnIcons[icon]}</g>
  <text x="62" y="35" class="l">${esc(label)}</text>
</svg>
`;
  writeFileSync(join(root, "assets", file), svg);
  return `${file} ${w}x${h}`;
}
console.log(button("btn-windows.svg", "Download for Windows", "download", true));
console.log(button("btn-guide.svg", "User guide", "book", false));
console.log(button("btn-research.svg", "Research results", "chart", false));
console.log(`features.svg ${W}x${H} (${(featuresSvg.length / 1024).toFixed(0)} KB)`);
