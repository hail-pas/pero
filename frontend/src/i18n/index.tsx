import {
  createContext,
  useContext,
  useEffect,
  useState,
  type ReactNode,
} from "react";

type Locale = "zh-CN" | "en";
export type Message = string | (() => string);
let dictionary: Record<string, string> | undefined;
function preferredLocale(value?: string | null): Locale | undefined {
  if (/^zh(?:-|$)/i.test(value ?? "")) return "zh-CN";
  if (/^en(?:-|$)/i.test(value ?? "")) return "en";
}
function browserLocale(): Locale {
  for (const language of navigator.languages) {
    const locale = preferredLocale(language);
    if (locale) return locale;
  }
  return preferredLocale(navigator.language) ?? "en";
}
function initialLocale(): Locale {
  try {
    const saved = preferredLocale(localStorage.getItem("pero.lang"));
    if (saved) return saved;
  } catch {}
  return browserLocale();
}
let current: Locale = initialLocale();
/** Source-language message keys keep all product text in one searchable catalogue. */
export function t(
  value: Message | undefined,
  params?: Record<string, unknown>,
): string {
  if (!value) return "";
  if (typeof value === "function") return value();
  const text =
    current === "en" && dictionary && Object.hasOwn(dictionary, value)
      ? dictionary[value]
      : value;
  return params
    ? text.replace(/\{\{(\w+)\}\}/g, (_, key) => String(params[key] ?? ""))
    : text;
}

export function labelValue(label: string, value: string | number) {
  return t("{{label}}：{{value}}", { label: t(label), value });
}
const LocaleContext = createContext<{
  locale: Locale;
  setLocale: (locale: Locale) => void;
}>({ locale: current, setLocale: () => {} });
export function LocaleProvider({ children }: { children: ReactNode }) {
  const [requested, select] = useState(current);
  const [locale, update] = useState<Locale | undefined>(
    current === "en" && !dictionary ? undefined : current,
  );
  const [failed, setFailed] = useState(false);

  // The router can start the initial request in parallel with the catalogue.
  // Later switches keep mounted forms in their previous language until ready.
  useEffect(() => {
    let cancelled = false;
    async function apply() {
      if (requested === "en" && !dictionary) {
        try {
          dictionary = (await import("./en.json")).default;
        } catch {
          if (cancelled) return;
          setFailed(true);
          select("zh-CN");
          return;
        }
      }
      if (!cancelled) {
        current = requested;
        update(requested);
      }
    }
    void apply();
    return () => {
      cancelled = true;
    };
  }, [requested]);
  function setLocale(next: Locale) {
    setFailed(false);
    select(next);
    try {
      localStorage.setItem("pero.lang", next);
    } catch {}
  }
  useEffect(() => {
    if (!locale) return;
    document.documentElement.lang = locale;
    // Document redirects (such as social sign-in callbacks) use browser headers.
    // Keep the selected language available for notifications initiated there.
    try {
      const secure = window.location.protocol === "https:" ? "; Secure" : "";
      document.cookie = `pero_lang=${locale}; Path=/; Max-Age=31536000; SameSite=Lax${secure}`;
    } catch {}
  }, [locale]);
  useEffect(() => {
    const onStorage = (event: StorageEvent) => {
      if (event.key === "pero.lang") {
        setFailed(false);
        select(preferredLocale(event.newValue) ?? browserLocale());
      }
    };
    window.addEventListener("storage", onStorage);
    return () => window.removeEventListener("storage", onStorage);
  }, []);
  if (!locale) return <progress aria-label="Loading" />;
  return (
    <LocaleContext.Provider value={{ locale, setLocale }}>
      {failed && (
        <div role="alert" lang="en">
          English could not be loaded. Please reload the page to try again.
        </div>
      )}
      {children}
    </LocaleContext.Provider>
  );
}
export const getLocale = () => current;
export const useLocale = () => useContext(LocaleContext);
