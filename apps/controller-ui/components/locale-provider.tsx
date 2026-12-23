import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from "react";
import { IntlProvider } from "use-intl";
import {
  defaultLocale,
  isValidLocale,
  LOCALE_COOKIE,
  type AppLocale,
} from "@/i18n/config";
import enMessages from "@/i18n/messages/en.json";
import zhCnMessages from "@/i18n/messages/zh-CN.json";
import ruMessages from "@/i18n/messages/ru.json";
import frMessages from "@/i18n/messages/fr.json";
import deMessages from "@/i18n/messages/de.json";
import jaMessages from "@/i18n/messages/ja.json";
import koMessages from "@/i18n/messages/ko.json";

const MESSAGES_BY_LOCALE = {
  en: enMessages,
  "zh-CN": zhCnMessages,
  ru: ruMessages,
  fr: frMessages,
  de: deMessages,
  ja: jaMessages,
  ko: koMessages,
} as const;

interface LocaleContextValue {
  locale: AppLocale;
  setLocale: (locale: AppLocale) => void;
}

const LocaleContext = createContext<LocaleContextValue | undefined>(undefined);

function readLocaleCookie(): string | undefined {
  if (typeof document === "undefined") return undefined;
  const prefix = `${LOCALE_COOKIE}=`;
  for (const part of document.cookie.split(";")) {
    const trimmed = part.trim();
    if (trimmed.startsWith(prefix)) {
      try {
        return decodeURIComponent(trimmed.slice(prefix.length));
      } catch {
        return trimmed.slice(prefix.length);
      }
    }
  }
  return undefined;
}

function resolveInitialLocale(): AppLocale {
  const cookieLocale = readLocaleCookie();
  if (isValidLocale(cookieLocale)) {
    return cookieLocale;
  }

  if (typeof navigator !== "undefined") {
    const candidates = [
      ...(navigator.languages ?? []),
      navigator.language,
    ].filter(Boolean);
    for (const candidate of candidates) {
      const normalized = candidate.toLowerCase();
      if (
        normalized.startsWith("zh") ||
        normalized.includes("zh-cn") ||
        normalized.includes("zh-hans")
      ) {
        return "zh-CN";
      }
      if (normalized.startsWith("ru")) {
        return "ru";
      }
      if (normalized.startsWith("fr")) {
        return "fr";
      }
      if (normalized.startsWith("de")) {
        return "de";
      }
      if (normalized.startsWith("ja")) {
        return "ja";
      }
      if (normalized.startsWith("ko")) {
        return "ko";
      }
      if (normalized.startsWith("en")) {
        return "en";
      }
    }
  }

  return defaultLocale;
}

export function LocaleProvider({ children }: { children: ReactNode }) {
  const [locale, setLocaleState] = useState<AppLocale>(resolveInitialLocale);

  useEffect(() => {
    const metadata = MESSAGES_BY_LOCALE[locale].common.metadata;
    document.documentElement.lang = locale;
    document.title = metadata.title;
    const descriptionMeta = document.querySelector<HTMLMetaElement>(
      'meta[name="description"]',
    );
    if (descriptionMeta) {
      descriptionMeta.content = metadata.description;
    }
  }, [locale]);

  const setLocale = useCallback((nextLocale: AppLocale) => {
    if (!isValidLocale(nextLocale)) return;
    if (typeof document !== "undefined") {
      document.cookie = `${LOCALE_COOKIE}=${nextLocale};path=/;max-age=31536000;SameSite=Lax`;
      document.documentElement.lang = nextLocale;
    }
    setLocaleState(nextLocale);
  }, []);

  const value = useMemo(() => ({ locale, setLocale }), [locale, setLocale]);

  return (
    <LocaleContext.Provider value={value}>
      <IntlProvider locale={locale} messages={MESSAGES_BY_LOCALE[locale]}>
        {children}
      </IntlProvider>
    </LocaleContext.Provider>
  );
}

export function useLocalePreference() {
  const ctx = useContext(LocaleContext);
  if (!ctx) {
    throw new Error("useLocalePreference must be used within LocaleProvider");
  }
  return ctx;
}
