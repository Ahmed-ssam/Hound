import { useEffect, useMemo, useRef, useState } from "react";
import type { SurfaceGraph } from "../bindings/SurfaceGraph";
import type { SurfaceNode } from "../bindings/SurfaceNode";

/*
 * Canvas surface graph (ADR-0008, revised). A deterministic radial layout:
 * roots (assets/hosts and anything without incoming edges) in the centre,
 * then breadth-first rings outwards. O(nodes + edges), so it stays responsive
 * at thousands of nodes. No third-party renderer: the WebView runs with
 * frozen JS prototypes, which common graph libraries do not tolerate.
 */

const COLORS: Record<SurfaceNode["authz"], string> = {
  in_scope: "#00d9ff",
  out_of_scope: "#ff4d5e",
  unknown: "#9097a6",
  review: "#ff9f43",
};
const RADIUS: Record<SurfaceNode["kind"], number> = { asset: 9, host: 8, endpoint: 5, input: 3.5 };

interface Placed {
  node: SurfaceNode;
  x: number;
  y: number;
}

export function layout(graph: SurfaceGraph): Map<string, Placed> {
  const ids = new Set(graph.nodes.map((n) => n.id));
  const out = new Map<string, string[]>();
  const indeg = new Map<string, number>();
  for (const e of graph.edges) {
    if (!ids.has(e.src) || !ids.has(e.dst)) continue;
    (out.get(e.src) ?? out.set(e.src, []).get(e.src)!).push(e.dst);
    indeg.set(e.dst, (indeg.get(e.dst) ?? 0) + 1);
  }
  const byId = new Map(graph.nodes.map((n) => [n.id, n]));
  const roots = graph.nodes.filter((n) => n.kind === "asset" || n.kind === "host" || !indeg.has(n.id));
  const depth = new Map<string, number>();
  const order: string[] = [];
  const queue: string[] = [];
  for (const r of roots) {
    if (!depth.has(r.id)) {
      depth.set(r.id, 0);
      queue.push(r.id);
    }
  }
  while (queue.length) {
    const id = queue.shift()!;
    order.push(id);
    for (const next of out.get(id) ?? []) {
      if (!depth.has(next)) {
        depth.set(next, depth.get(id)! + 1);
        queue.push(next);
      }
    }
  }
  // Anything unreachable (cycles without roots) goes on the outermost ring.
  const maxDepth = Math.max(0, ...depth.values());
  for (const n of graph.nodes) {
    if (!depth.has(n.id)) {
      depth.set(n.id, maxDepth + 1);
      order.push(n.id);
    }
  }
  const rings = new Map<number, string[]>();
  for (const id of order) (rings.get(depth.get(id)!) ?? rings.set(depth.get(id)!, []).get(depth.get(id)!)!).push(id);
  const placed = new Map<string, Placed>();
  for (const [d, members] of rings) {
    const r = d === 0 ? (members.length > 1 ? 40 + members.length * 4 : 0) : 120 + d * 140 + Math.max(0, members.length - 60) * 2;
    members.forEach((id, i) => {
      const a = (2 * Math.PI * i) / members.length + d * 0.35;
      placed.set(id, { node: byId.get(id)!, x: Math.cos(a) * r, y: Math.sin(a) * r });
    });
  }
  return placed;
}

export function SurfaceGraphView({ graph, selected, onSelect }: { graph: SurfaceGraph; selected: string | null; onSelect: (id: string) => void }) {
  const canvas = useRef<HTMLCanvasElement>(null);
  const [view, setView] = useState({ x: 0, y: 0, k: 1 });
  const [size, setSize] = useState({ w: 800, h: 620 });
  const drag = useRef<{ x: number; y: number; moved: boolean } | null>(null);
  const placed = useMemo(() => {
    const t = performance.now();
    const p = layout(graph);
    (window as unknown as { __houndLayoutMs?: number }).__houndLayoutMs = performance.now() - t;
    return p;
  }, [graph]);

  // Fit the whole graph when it changes.
  useEffect(() => {
    let maxR = 1;
    for (const p of placed.values()) maxR = Math.max(maxR, Math.abs(p.x), Math.abs(p.y));
    setView({ x: 0, y: 0, k: Math.min(2, (Math.min(size.w, size.h) / 2 - 30) / maxR) });
  }, [placed, size.w, size.h]);

  useEffect(() => {
    const el = canvas.current?.parentElement;
    if (!el || typeof ResizeObserver === "undefined") return;
    const ro = new ResizeObserver(([e]) => e && setSize({ w: e.contentRect.width, h: 620 }));
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  useEffect(() => {
    const c = canvas.current;
    const ctx = c?.getContext("2d");
    if (!c || !ctx) return;
    const t = performance.now();
    const dpr = window.devicePixelRatio || 1;
    c.width = size.w * dpr;
    c.height = size.h * dpr;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, size.w, size.h);
    ctx.translate(size.w / 2 + view.x, size.h / 2 + view.y);
    ctx.scale(view.k, view.k);
    ctx.lineWidth = 1 / view.k;
    for (const e of graph.edges) {
      const a = placed.get(e.src);
      const b = placed.get(e.dst);
      if (!a || !b) continue;
      ctx.strokeStyle = e.kind === "redirects_to" ? "rgba(255,159,67,0.8)" : e.kind === "submits_to" ? "rgba(139,92,246,0.7)" : "rgba(83,90,110,0.55)";
      ctx.setLineDash(e.kind === "redirects_to" ? [4 / view.k, 3 / view.k] : []);
      ctx.beginPath();
      ctx.moveTo(a.x, a.y);
      ctx.lineTo(b.x, b.y);
      ctx.stroke();
    }
    ctx.setLineDash([]);
    const showLabels = view.k > 0.7 && placed.size <= 800;
    ctx.font = `${10 / view.k}px "JetBrains Mono Variable", monospace`;
    ctx.textAlign = "center";
    for (const p of placed.values()) {
      const r = RADIUS[p.node.kind];
      ctx.fillStyle = COLORS[p.node.authz];
      ctx.beginPath();
      if (p.node.kind === "host" || p.node.kind === "asset") ctx.rect(p.x - r, p.y - r, r * 2, r * 2);
      else ctx.arc(p.x, p.y, r, 0, Math.PI * 2);
      ctx.fill();
      if (p.node.id === selected) {
        ctx.strokeStyle = "#8b5cf6";
        ctx.lineWidth = 3 / view.k;
        ctx.stroke();
        ctx.lineWidth = 1 / view.k;
      }
      if (showLabels && p.node.kind !== "input") {
        ctx.fillStyle = "#9097a6";
        ctx.fillText(shortLabel(p.node), p.x, p.y + r + 11 / view.k);
      }
    }
    (window as unknown as { __houndGraphMs?: number }).__houndGraphMs = performance.now() - t;
  }, [graph, placed, view, size, selected]);

  function toWorld(ev: { clientX: number; clientY: number }) {
    const rect = canvas.current!.getBoundingClientRect();
    return { x: (ev.clientX - rect.left - size.w / 2 - view.x) / view.k, y: (ev.clientY - rect.top - size.h / 2 - view.y) / view.k };
  }

  return (
    <div className="graph-canvas" style={{ position: "relative", overflow: "hidden" }}>
      <canvas
        ref={canvas}
        style={{ width: "100%", height: size.h, cursor: drag.current ? "grabbing" : "grab" }}
        role="img"
        aria-label={`Surface graph with ${graph.nodes.length} nodes and ${graph.edges.length} edges`}
        onWheel={(e) => {
          const f = e.deltaY < 0 ? 1.15 : 1 / 1.15;
          const rect = canvas.current!.getBoundingClientRect();
          const mx = e.clientX - rect.left - size.w / 2;
          const my = e.clientY - rect.top - size.h / 2;
          setView((v) => ({ k: Math.min(8, Math.max(0.03, v.k * f)), x: mx - (mx - v.x) * f, y: my - (my - v.y) * f }));
        }}
        onMouseDown={(e) => (drag.current = { x: e.clientX, y: e.clientY, moved: false })}
        onMouseMove={(e) => {
          const d = drag.current;
          if (!d) return;
          const dx = e.clientX - d.x;
          const dy = e.clientY - d.y;
          if (Math.abs(dx) + Math.abs(dy) > 2) d.moved = true;
          d.x = e.clientX;
          d.y = e.clientY;
          setView((v) => ({ ...v, x: v.x + dx, y: v.y + dy }));
        }}
        onMouseUp={(e) => {
          const d = drag.current;
          drag.current = null;
          if (d?.moved) return;
          const w = toWorld(e);
          let best: { id: string; d: number } | null = null;
          for (const p of placed.values()) {
            const dist = Math.hypot(p.x - w.x, p.y - w.y);
            if (dist <= RADIUS[p.node.kind] + 6 / view.k && (!best || dist < best.d)) best = { id: p.node.id, d: dist };
          }
          if (best) onSelect(best.id);
        }}
        onMouseLeave={() => (drag.current = null)}
      />
      <div className="faint" style={{ position: "absolute", right: 10, bottom: 8, fontSize: 11 }}>
        scroll to zoom · drag to pan · click a node
      </div>
    </div>
  );
}

function shortLabel(n: SurfaceNode): string {
  if (n.kind !== "endpoint") return n.label;
  try {
    const u = new URL(n.label);
    return u.host + (u.pathname.length > 24 ? u.pathname.slice(0, 22) + "…" : u.pathname);
  } catch {
    return n.label;
  }
}
