import { lazy, Suspense, useState } from "react";
import { ErrorBoundary } from "./components/ErrorBoundary";
import { Sidebar } from "./components/Sidebar";
import { Loading } from "./components/States";
import { ipc } from "./lib/ipc";
import { useAsync } from "./lib/useAsync";
import { BUILD_PHASE, routeById, type RouteId } from "./nav";
import { Dashboard } from "./screens/Dashboard";
import { PhaseScreen } from "./screens/PhaseScreen";
import { Projects } from "./screens/Projects";
import { Settings } from "./screens/Settings";
import { Welcome } from "./screens/Welcome";
const SurfaceExplorer = lazy(() => import("./screens/SurfaceExplorer").then((m) => ({ default: m.SurfaceExplorer })));
const PolicyCenter = lazy(() => import("./screens/PolicyCenter").then((m) => ({ default: m.PolicyCenter })));
const Enforcement = lazy(() => import("./screens/Enforcement").then((m) => ({ default: m.Enforcement })));
const HuntControl = lazy(() => import("./screens/Hunt").then((m) => ({ default: m.HuntControl })));
const LiveInvestigation = lazy(() => import("./screens/Hunt").then((m) => ({ default: m.LiveInvestigation })));
const Findings = lazy(() => import("./screens/Findings").then((m) => ({ default: m.Findings })));
const Reports = lazy(() => import("./screens/Reports").then((m) => ({ default: m.Reports })));
const AiSettings = lazy(() => import("./screens/AiSettings").then((m) => ({ default: m.AiSettings })));
const Auto = lazy(() => import("./screens/Auto").then((m) => ({ default: m.Auto })));

export function App() {
  const [showWelcome, setShowWelcome] = useState(true);
  const [route, setRoute] = useState<RouteId>("dashboard");
  const [selectedProject, setSelectedProject] = useState<string | null>(null);
  const [createOpen, setCreateOpen] = useState(false);
  const info = useAsync(() => ipc.appInfo());
  const projectCount = useAsync(() => ipc.projectList(false).then((p) => p.length), [showWelcome]);

  const go = (r: RouteId) => {
    setShowWelcome(false);
    setRoute(r);
  };
  const newProject = () => {
    go("projects");
    setCreateOpen(true);
  };
  const openProject = (id: string) => {
    setSelectedProject(id);
    go("projects");
  };

  if (showWelcome) {
    return (
      <Welcome
        onNewProject={newProject}
        onOpenProject={() => go("projects")}
        onSettings={() => go("settings")}
        onContinue={() => go("dashboard")}
        projectCount={projectCount.status === "ready" ? projectCount.data : null}
      />
    );
  }

  const def = routeById(route);
  let screen;
  if (def.phase > BUILD_PHASE) screen = <PhaseScreen route={def} />;
  else if (route === "dashboard") screen = <Dashboard onOpenProject={openProject} onNewProject={newProject} />;
  else if (route === "auto") screen = <Auto onGoFindings={() => go("findings")} onGoReports={() => go("reports")} />;
  else if (route === "projects")
    screen = (
      <Projects selectedId={selectedProject} onSelect={setSelectedProject} createOpen={createOpen} setCreateOpen={setCreateOpen} />
    );
  else if (route === "policy") screen = <PolicyCenter projectId={selectedProject} onSelectProject={setSelectedProject} />;
  else if (route === "enforcement") screen = <Enforcement projectId={selectedProject} onSelectProject={setSelectedProject} />;
  else if (route === "surface") screen = <SurfaceExplorer projectId={selectedProject} onSelectProject={setSelectedProject} />;
  else if (route === "hunt") screen = <HuntControl projectId={selectedProject} onSelectProject={setSelectedProject} onOpenLive={() => go("live")} />;
  else if (route === "live") screen = <LiveInvestigation projectId={selectedProject} onSelectProject={setSelectedProject} />;
  else if (route === "findings") screen = <Findings projectId={selectedProject} onSelectProject={setSelectedProject} />;
  else if (route === "reports") screen = <Reports projectId={selectedProject} onSelectProject={setSelectedProject} />;
  else if (route === "ai") screen = <AiSettings />;
  else screen = <Settings />;

  return (
    <div className="shell">
      <Sidebar current={route} onNavigate={go} version={info.data?.version} />
      <main className="main">
        <ErrorBoundary resetKey={route}>
          <Suspense fallback={<Loading />}>{screen}</Suspense>
        </ErrorBoundary>
      </main>
    </div>
  );
}
