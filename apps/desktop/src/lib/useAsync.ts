import { useCallback, useEffect, useRef, useState } from "react";
import { IpcError, toIpcError } from "./ipc";

export type AsyncState<T> =
  | { status: "loading"; data?: T }
  | { status: "ready"; data: T }
  | { status: "error"; error: IpcError; data?: T };

/**
 * Runs `fn` on mount and whenever `deps` change. `reload()` re-runs it while
 * keeping the previous data visible. Optional `intervalMs` polls.
 */
export function useAsync<T>(fn: () => Promise<T>, deps: unknown[] = [], intervalMs?: number) {
  const [state, setState] = useState<AsyncState<T>>({ status: "loading" });
  const fnRef = useRef(fn);
  fnRef.current = fn;
  const seq = useRef(0);

  const run = useCallback(async () => {
    const id = ++seq.current;
    setState((s) => ({ status: "loading", data: s.data }));
    try {
      const data = await fnRef.current();
      if (id === seq.current) setState({ status: "ready", data });
    } catch (e) {
      if (id === seq.current) setState((s) => ({ status: "error", error: toIpcError(e), data: s.data }));
    }
  }, []);

  useEffect(() => {
    void run();
    if (!intervalMs) return;
    const t = window.setInterval(() => void run(), intervalMs);
    return () => window.clearInterval(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [run, intervalMs, ...deps]);

  return { ...state, reload: run };
}
