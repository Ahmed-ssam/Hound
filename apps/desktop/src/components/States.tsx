import type { ReactNode } from "react";
import type { IpcError } from "../lib/ipc";
import { Icon } from "./Icon";

export function Loading({ label = "Loading…" }: { label?: string }) {
  return (
    <div className="state" role="status" aria-live="polite">
      <div className="spinner" />
      <span>{label}</span>
    </div>
  );
}

export function Empty({ title, children, action }: { title: string; children?: ReactNode; action?: ReactNode }) {
  return (
    <div className="state">
      <h3>{title}</h3>
      {children && <p>{children}</p>}
      {action}
    </div>
  );
}

export function ErrorState({ error, onRetry }: { error: IpcError; onRetry?: () => void }) {
  const title = error.kind === "unavailable" ? "HOUND core unavailable" : "Something went wrong";
  return (
    <div className="state" role="alert">
      <h3 className="state-error">{title}</h3>
      <p className="selectable">{error.message}</p>
      {onRetry && (
        <button className="btn" onClick={onRetry}>
          <Icon name="refresh" size={15} /> Retry
        </button>
      )}
    </div>
  );
}
