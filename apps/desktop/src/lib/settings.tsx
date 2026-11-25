import { createContext, useCallback, useContext, useEffect, useState, type ReactNode } from "react";
import type { AppSettings } from "../bindings/AppSettings";
import type { SettingsPatch } from "../bindings/SettingsPatch";
import type { Theme } from "../bindings/Theme";
import { ipc, toIpcError, type IpcError } from "./ipc";

interface SettingsCtx {
  settings: AppSettings | null;
  error: IpcError | null;
  update: (patch: SettingsPatch) => Promise<AppSettings>;
}

const Ctx = createContext<SettingsCtx | null>(null);

function apply(s: Pick<AppSettings, "theme" | "reduce_motion">) {
  const root = document.documentElement;
  root.dataset.theme = s.theme;
  root.dataset.reduceMotion = String(s.reduce_motion);
}

export function SettingsProvider({ children }: { children: ReactNode }) {
  const [settings, setSettings] = useState<AppSettings | null>(null);
  const [error, setError] = useState<IpcError | null>(null);

  useEffect(() => {
    ipc
      .settingsGet()
      .then((s) => {
        setSettings(s);
        apply(s);
      })
      .catch((e) => setError(toIpcError(e)));
  }, []);

  const update = useCallback(async (patch: SettingsPatch) => {
    const next = await ipc.settingsUpdate(patch);
    setSettings(next);
    apply(next);
    return next;
  }, []);

  return <Ctx.Provider value={{ settings, error, update }}>{children}</Ctx.Provider>;
}

export function useSettings(): SettingsCtx {
  const c = useContext(Ctx);
  if (!c) throw new Error("useSettings outside SettingsProvider");
  return c;
}

export function useTheme(): Theme {
  return useContext(Ctx)?.settings?.theme ?? "dark";
}
