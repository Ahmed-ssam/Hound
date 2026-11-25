import { describe, expect, it } from "vitest";
import type { SurfaceGraph } from "../bindings/SurfaceGraph";
import { layout } from "./SurfaceGraphView";

function synthetic(n: number): SurfaceGraph {
  const node = (id: string, kind: "host" | "endpoint") => ({
    id, project_id: "p", kind, canonical_key: id, label: `https://a.example/${id}`, attrs: {}, authz: "in_scope" as const,
    first_seen: "", last_seen: "", provenance: {},
  });
  const nodes = [node("host", "host"), ...Array.from({ length: n - 1 }, (_, i) => node(`e${i}`, "endpoint"))];
  // A tree: host → e0..e9, each e_i → e_(10i+j)
  const edges = nodes.slice(1).map((_, i) => ({ id: `x${i}`, src: i < 10 ? "host" : `e${Math.floor(i / 10) - 1}`, dst: `e${i}`, kind: "links_to" as const, first_seen: "" }));
  return { nodes, edges, total_nodes: n, truncated: false };
}

describe("radial layout", () => {
  it("places every node, roots at the centre, children further out", () => {
    const g = synthetic(120);
    const p = layout(g);
    expect(p.size).toBe(120);
    const r = (id: string) => Math.hypot(p.get(id)!.x, p.get(id)!.y);
    expect(r("host")).toBe(0);
    expect(r("e0")).toBeGreaterThan(r("host"));
    expect(r("e15")).toBeGreaterThan(r("e0"));
  });

  it("handles cycles and isolated nodes", () => {
    const g = synthetic(3);
    g.edges.push({ id: "c", src: "e1", dst: "e0", kind: "links_to", first_seen: "" });
    g.nodes.push({ ...g.nodes[1]!, id: "lonely", canonical_key: "lonely" });
    expect(layout(g).size).toBe(4);
  });

  it("lays out 5,000 nodes quickly", () => {
    const t = performance.now();
    expect(layout(synthetic(5000)).size).toBe(5000);
    expect(performance.now() - t).toBeLessThan(500);
  });
});
