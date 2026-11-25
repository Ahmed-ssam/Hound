import type { RuleBody } from "../bindings/RuleBody";
import type { ScopeTarget } from "../bindings/ScopeTarget";
import type { TestCategory } from "../bindings/TestCategory";

export const CATEGORY_LABELS: Record<TestCategory, string> = {
  denial_of_service: "Denial of service / load testing",
  social_engineering: "Social engineering / phishing",
  physical: "Physical attacks",
  spam: "Spam",
  brute_force: "Brute force / credential stuffing",
  automated_scanning: "Automated scanning",
  third_party_services: "Third-party services",
  data_exfiltration: "Accessing other users' data",
};

export function targetText(t: ScopeTarget): string {
  return `${t.wildcard ? "*." : ""}${t.host}${t.port != null ? `:${t.port}` : ""}${t.path_prefix ?? ""}`;
}

/**
 * Build a target from free text. The core re-parses and canonicalizes it
 * (WHATWG URL rules), so the UI deliberately does no parsing of its own.
 */
export function rawTarget(text: string): ScopeTarget {
  return { host: text.trim(), wildcard: false, port: null, path_prefix: null };
}

export const KIND_LABELS: Record<RuleBody["kind"], string> = {
  scope_include: "In scope",
  scope_exclude: "Out of scope",
  prohibit_category: "Prohibited",
  rate_limit: "Rate limit",
  required_header: "Required header",
  note: "Note",
};

export function ruleText(b: RuleBody): string {
  switch (b.kind) {
    case "scope_include":
    case "scope_exclude":
      return targetText(b.target);
    case "prohibit_category":
      return CATEGORY_LABELS[b.category];
    case "rate_limit":
      return `${formatRps(b.requests_per_second)}`;
    case "required_header":
      return `${b.name}: ${b.value}`;
    case "note":
      return b.text;
  }
}

export function formatRps(rps: number): string {
  if (rps >= 1) return `${+rps.toFixed(2)} requests / second`;
  return `${+(rps * 60).toFixed(2)} requests / minute`;
}

/** Slice by Unicode code points — evidence spans are code-point offsets. */
export function sliceChars(text: string, start: number, end: number): [string, string, string] {
  const chars = Array.from(text);
  return [chars.slice(0, start).join(""), chars.slice(start, end).join(""), chars.slice(end).join("")];
}
