import type { RouteDef } from "../nav";
import { BUILD_PHASE } from "../nav";
import { Icon } from "../components/Icon";

/** Honest placeholder for screens whose phase has not been built yet. No fake data, no dead controls. */
export function PhaseScreen({ route }: { route: RouteDef }) {
  return (
    <div className="page">
      <header className="page-header">
        <div>
          <h1>{route.label}</h1>
          <p className="muted">{route.summary}</p>
        </div>
        <span className="phase-tag">Phase {route.phase}</span>
      </header>
      <section className="card" style={{ maxWidth: 720 }}>
        <div className="row" style={{ marginBottom: 12 }}>
          <Icon name={route.icon} size={20} />
          <h2>Not implemented yet</h2>
        </div>
        <p className="muted" style={{ marginBottom: 16 }}>
          This build implements Phase {BUILD_PHASE}. {route.label} becomes available in Phase {route.phase}. What is planned:
        </p>
        <ul className="muted" style={{ margin: 0, paddingLeft: 20, lineHeight: 1.9 }}>
          {route.planned.map((p) => (
            <li key={p}>{p}</li>
          ))}
        </ul>
      </section>
    </div>
  );
}
