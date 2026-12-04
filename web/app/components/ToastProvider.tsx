"use client";

import {
  createContext,
  ReactNode,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
} from "react";

type ToastKind = "error" | "success" | "info";
type ToastItem = { id: number; kind: ToastKind; message: string };
type ToastApi = { error: (message: string) => void; success: (message: string) => void; info: (message: string) => void };

const ToastContext = createContext<ToastApi | null>(null);

export function ToastProvider({ children }: { children: ReactNode }) {
  const [toasts, setToasts] = useState<ToastItem[]>([]);
  const nextId = useRef(0);

  const dismiss = useCallback((id: number) => {
    setToasts((current) => current.filter((toast) => toast.id !== id));
  }, []);

  const push = useCallback((kind: ToastKind, message: string) => {
    const id = ++nextId.current;
    setToasts((current) => [...current, { id, kind, message }].slice(-5));
  }, []);

  useEffect(() => {
    if (!toasts.length) return;
    const timers = toasts.map((toast) =>
      window.setTimeout(() => dismiss(toast.id), toast.kind === "error" ? 8000 : 5000),
    );
    return () => timers.forEach(window.clearTimeout);
  }, [dismiss, toasts]);

  const api = useMemo<ToastApi>(() => ({
    error: (message) => push("error", message),
    success: (message) => push("success", message),
    info: (message) => push("info", message),
  }), [push]);

  return (
    <ToastContext.Provider value={api}>
      {children}
      <div className="fixed right-4 top-4 z-[100] flex w-[min(26rem,calc(100vw-2rem))] flex-col gap-3" aria-live="polite">
        {toasts.map((toast) => (
          <div
            key={toast.id}
            role={toast.kind === "error" ? "alert" : "status"}
            className={`flex items-start gap-3 rounded-xl border p-4 shadow-2xl backdrop-blur-xl ${
              toast.kind === "error"
                ? "border-rose-400/25 bg-[#25191d]/95 text-rose-100"
                : toast.kind === "success"
                  ? "border-lime-300/25 bg-[#1d2419]/95 text-lime-100"
                  : "border-slate-400/20 bg-[#171d22]/95 text-slate-100"
            }`}
          >
            <span className="mt-0.5 text-sm font-bold" aria-hidden="true">
              {toast.kind === "error" ? "!" : toast.kind === "success" ? "✓" : "i"}
            </span>
            <p className="min-w-0 flex-1 whitespace-pre-wrap break-words text-sm leading-5">{toast.message}</p>
            <button type="button" className="rounded px-1 text-lg leading-5 opacity-60 hover:opacity-100" aria-label="Dismiss notification" onClick={() => dismiss(toast.id)}>×</button>
          </div>
        ))}
      </div>
    </ToastContext.Provider>
  );
}

export function useToast() {
  const context = useContext(ToastContext);
  if (!context) throw new Error("useToast must be used inside ToastProvider.");
  return context;
}
