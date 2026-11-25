import { Icon } from "../components/Icon";
import hero from "../../../../assets/brand/hound-hero.jpg";

/**
 * Welcome screen. The owner-supplied key visual already carries the logo on
 * the hound, so it is shown uncropped and the logo is not repeated.
 */
export function Welcome({
  onNewProject,
  onOpenProject,
  onSettings,
  onContinue,
  projectCount,
}: {
  onNewProject: () => void;
  onOpenProject: () => void;
  onSettings: () => void;
  onContinue: () => void;
  projectCount: number | null;
}) {
  return (
    <div className="welcome">
      <img className="welcome-hero" src={hero} alt="Hound" />
      <div className="welcome-scrim" />
      <div className="welcome-panel">
        <button className="btn btn-primary btn-lg" onClick={onNewProject}>
          <Icon name="plus" /> New Project
        </button>
        <button className="btn btn-lg" onClick={onOpenProject} disabled={projectCount === 0}>
          <Icon name="folder" /> Open Project
          {projectCount !== null && <span className="spacer" />}
          {projectCount !== null && <span className="faint">{projectCount}</span>}
        </button>
        <button className="btn btn-lg" onClick={onSettings}>
          <Icon name="settings" /> Settings
        </button>
        <button className="btn btn-lg btn-ghost" onClick={onContinue}>
          <Icon name="dashboard" /> Go to dashboard
        </button>
        <p className="welcome-meta">For systems you are explicitly authorized to test.</p>
      </div>
    </div>
  );
}
