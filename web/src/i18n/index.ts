// Minimal zero-dependency i18n helper (JS memory only; zero browser storage).

import { en, type MessageKey } from "./en";
import { hu } from "./hu";

export type { MessageKey };
export type Lang = "en" | "hu";

const dicts: Record<Lang, Record<MessageKey, string>> = { en, hu };
let current: Lang = "en";

export function t(
  key: MessageKey,
  params?: Record<string, string | number>
): string {
  let s = dicts[current][key] ?? dicts.en[key] ?? key;
  if (params) {
    for (const [k, v] of Object.entries(params)) {
      s = s.replaceAll(`{${k}}`, String(v));
    }
  }
  return s;
}

export function setLang(lang: Lang): void {
  current = lang;
  if (typeof document !== "undefined" && document.documentElement) {
    document.documentElement.lang = lang;
  }
}

export function getLang(): Lang {
  return current;
}

export function detectLang(
  navLang: string | undefined = typeof navigator !== "undefined"
    ? navigator.language
    : undefined
): Lang {
  const n = (navLang || "en").toLowerCase();
  return n.startsWith("hu") ? "hu" : "en";
}

export function hydrate(root: ParentNode = document): void {
  if (!root || typeof root.querySelectorAll !== "function") {
    return;
  }
  root.querySelectorAll<HTMLElement>("[data-i18n]").forEach((el) => {
    const key = el.dataset.i18n as MessageKey | undefined;
    if (key) {
      el.textContent = t(key);
    }
  });
  root
    .querySelectorAll<HTMLElement>("[data-i18n-placeholder]")
    .forEach((el) => {
      const key = el.dataset.i18nPlaceholder as MessageKey | undefined;
      if (key) {
        (el as HTMLInputElement).placeholder = t(key);
      }
    });
  root
    .querySelectorAll<HTMLElement>("[data-i18n-aria-label]")
    .forEach((el) => {
      const key = el.dataset.i18nAriaLabel as MessageKey | undefined;
      if (key) {
        el.setAttribute("aria-label", t(key));
      }
    });
  root.querySelectorAll<HTMLElement>("[data-i18n-title]").forEach((el) => {
    const key = el.dataset.i18nTitle as MessageKey | undefined;
    if (key) {
      el.setAttribute("title", t(key));
    }
  });
}
