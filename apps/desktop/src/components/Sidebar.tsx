import { BUILD_PHASE, GROUP_LABELS, ROUTES, type RouteDef, type RouteId } from "../nav";
import { Icon } from "./Icon";
import { useTheme } from "../lib/settings";
import logoLight from "../../../../assets/brand/hound-logo.svg";
import logoDark from "../../../../assets/brand/hound-logo-dark.svg";

export function Sidebar({ current, onNavigate, version }: { current: RouteId; onNavigate: (r: RouteId) => void; version?: string }) {
  const theme = useTheme();
  const groups = Object.keys(GROUP_LABELS) as RouteDef["group"][];
  return (
    <nav className="sidebar" aria-label="Main">
      <button className="sidebar-brand" onClick={() => onNavigate("dashboard")} aria-label="HOUND — go to dashboard">
        <img src={theme === "light" ? logoDark : logoLight} alt="" />
      </button>
      {groups.map((g) => (
        <div key={g}>
          <div className="nav-group">{GROUP_LABELS[g]}</div>
          {ROUTES.filter((r) => r.group === g).map((r) => (
            <button
              key={r.id}
              className="nav-item"
              aria-current={current === r.id ? "page" : undefined}
              onClick={() => onNavigate(r.id)}
            >
              <Icon name={r.icon} />
              <span>{r.label}</span>
              {r.phase > BUILD_PHASE && (
                <span className="phase-tag" title={`Available in Phase ${r.phase}`}>
                  P{r.phase}
                </span>
              )}
            </button>
          ))}
        </div>
      ))}
      <div className="sidebar-footer mono" title={`Development phase ${BUILD_PHASE}`}>{version ? `v${version} · pre-alpha` : "pre-alpha"}</div>
    </nav>
  );
}
