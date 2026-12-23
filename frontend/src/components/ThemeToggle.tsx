import { useEffect, useState } from "react";
import { Moon, Sun } from "lucide-react";

type Scheme = "light" | "dark";

function systemScheme(): Scheme {
  return window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
}

function getEffectiveScheme(): Scheme {
  try {
    const stored = localStorage.getItem("color-scheme");
    if (stored === "light" || stored === "dark") return stored;
  } catch {
    // ignore storage errors
  }
  return systemScheme();
}

function applyScheme(stored: Scheme | null) {
  const effective = stored ?? systemScheme();
  const meta = document.querySelector('meta[name="color-scheme"]');
  if (meta) meta.setAttribute("content", stored ?? "light dark");
  document.documentElement.classList.toggle("dark", effective === "dark");
}

export function ThemeToggle() {
  const [scheme, setScheme] = useState<Scheme>(() => getEffectiveScheme());

  useEffect(() => {
    const mq = window.matchMedia("(prefers-color-scheme: dark)");
    const onSystemChange = () => {
      try {
        const stored = localStorage.getItem("color-scheme");
        if (stored !== "light" && stored !== "dark") {
          const next = systemScheme();
          applyScheme(null);
          setScheme(next);
        }
      } catch {
        setScheme(systemScheme());
      }
    };
    const onStorage = (e: StorageEvent) => {
      if (e.key === "color-scheme") {
        const val = e.newValue === "light" || e.newValue === "dark" ? e.newValue : null;
        applyScheme(val);
        setScheme(val ?? systemScheme());
      }
    };
    mq.addEventListener("change", onSystemChange);
    window.addEventListener("storage", onStorage);
    return () => {
      mq.removeEventListener("change", onSystemChange);
      window.removeEventListener("storage", onStorage);
    };
  }, []);

  const toggle = () => {
    const target: Scheme = scheme === "dark" ? "light" : "dark";
    const sys = systemScheme();
    const toStore = target === sys ? null : target;
    try {
      if (toStore) localStorage.setItem("color-scheme", toStore);
      else localStorage.removeItem("color-scheme");
    } catch {
      // ignore storage errors
    }
    applyScheme(toStore);
    setScheme(target);
  };

  return (
    <button
      type="button"
      onClick={toggle}
      aria-label={scheme === "dark" ? "Switch to light theme" : "Switch to dark theme"}
      title={scheme === "dark" ? "Light mode" : "Dark mode"}
      className="inline-flex h-9 w-9 items-center justify-center rounded-xl border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800/80 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-700 transition-colors"
    >
      {scheme === "dark" ? <Sun className="h-4 w-4 text-amber-400" /> : <Moon className="h-4 w-4 text-slate-700" />}
    </button>
  );
}
