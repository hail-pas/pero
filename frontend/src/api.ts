import { getLocale, t } from "./i18n";
import messages from "./messages.json";
import type { Envelope, Values } from "./contracts";
export type { Envelope, Values, ViewEnvelope } from "./contracts";
const dictionary: Record<string, string> = messages;
export function errorText(code: string, showDetails = false) {
  if (typeof code !== "string") return t(dictionary.invalid_response);
  const minimum = code.match(/^password must be at least (\d+) characters$/);
  const maximum = code.match(/^password must be at most (\d+) characters$/);
  if (minimum) return t("密码长度至少 {{0}} 个字符", { "0": minimum[1] });
  if (maximum) return t("密码长度不能超过 {{0}} 个字符", { "0": maximum[1] });
  if (Object.hasOwn(dictionary, code)) return t(dictionary[code]);
  return showDetails
    ? t("操作未完成（{{0}}）", { "0": code })
    : t("操作未完成，请重试。");
}

export const isEnrollmentPath = (path: string) =>
  /^\/sso\/register(?:\/login)?(?:\?|$)/.test(path);

export class RequestError extends Error {
  constructor(
    readonly code: string,
    readonly status?: number,
  ) {
    super(errorText(code));
  }
}

export function requestErrorText(error: unknown) {
  return error instanceof RequestError
    ? errorText(error.code)
    : t("操作未完成，请重试。");
}

export async function fetchApi(path: string, options: RequestInit = {}) {
  const headers = new Headers(options.headers);
  headers.set("Accept", "application/json");
  headers.set("Accept-Language", getLocale());
  return fetch(path, {
    credentials: "same-origin",
    cache: "no-store",
    ...options,
    // A redirect must never forward a form body to a different origin.
    mode: "same-origin",
    headers,
  }).catch((error: unknown) => {
    if (options.signal?.aborted) throw error;
    throw new RequestError("network_error");
  });
}

function verifyJsonResponse(response: Response) {
  const type = response.headers.get("content-type")?.split(";", 1)[0];
  if (type?.trim().toLowerCase() !== "application/json")
    throw new RequestError(
      response.ok ? "invalid_response" : String(response.status),
      response.status,
    );
}

// The server validates registered callbacks. Only navigate to site paths,
// HTTP(S) URLs or RFC 8252 reverse-domain native app callbacks.
function validRedirect(target: unknown) {
  if (typeof target !== "string" || /[\\\p{Cc}]/u.test(target)) return false;
  try {
    const url = new URL(target, window.location.origin);
    if (url.username || url.password) return false;
    if (target.startsWith("/"))
      return !target.startsWith("//") && !url.pathname.startsWith("//");
    return (
      /^https?:\/\/[^/]/i.test(target) ||
      /^[a-z][a-z0-9-]*(?:\.[a-z0-9-]+)+:\/(?!\/)/i.test(target)
    );
  } catch {
    return false;
  }
}

export async function readJson(response: Response): Promise<unknown> {
  verifyJsonResponse(response);
  return response.json().catch(() => {
    throw new RequestError("invalid_response", response.status);
  });
}

export async function request(
  path: string,
  values?: Values,
  options: {
    signal?: AbortSignal;
    returnTo?: string;
    portalRefresh?: boolean;
  } = {},
): Promise<Envelope> {
  const headers = new Headers();
  if (options.returnTo) headers.set("X-Pero-Return-To", options.returnTo);
  if (options.portalRefresh) headers.set("X-Pero-Portal-Refresh", "1");
  let body: BodyInit | undefined;
  if (values && path.endsWith("/permissions")) {
    headers.set("Content-Type", "application/json");
    body = JSON.stringify({
      revision: values.revision,
      csrf_token: values.csrf_token,
      global_permissions: JSON.parse(String(values.global_permissions)),
      app_grants: JSON.parse(String(values.app_grants)),
    });
  } else if (values) {
    body = new URLSearchParams();
    for (const [key, value] of Object.entries(values)) {
      if (value != null) body.append(key, String(value));
    }
  }
  const response = await fetchApi(path, {
    headers,
    method: values ? "POST" : "GET",
    body,
    signal: options.signal,
  });
  // fetch follows HTTP redirects. Resolve the final URL before rendering its
  // view, otherwise the content and the router location disagree.
  if (response.redirected && response.ok) {
    verifyJsonResponse(response);
    const destination = new URL(response.url);
    const source = new URL(path, window.location.origin);
    if (destination.href !== source.href) return { redirect: destination.href };
  }
  const result = (await readJson(response)) as Envelope;
  if (!result || typeof result !== "object" || Array.isArray(result))
    throw new RequestError("invalid_response", response.status);
  if (!result.view && result.error)
    throw new RequestError(
      typeof result.error === "string" ? result.error : "invalid_response",
      response.status,
    );
  if (!response.ok && !result.view)
    throw new RequestError(String(response.status), response.status);
  if (!result.view && result.redirect && !validRedirect(result.redirect))
    throw new RequestError("invalid_response", response.status);
  if (!result.view && !result.redirect && result.code !== 0)
    throw new RequestError("invalid_response", response.status);
  return result;
}
export const lower = (value: unknown) => String(value ?? "").toLowerCase();

// Lists reuse the same formats across rows. A device time-zone change can
// change the local offset while the tab is still open.
const dateFormats = new Map<string, Intl.DateTimeFormat>();
export function date(value?: string | null, includeTime = true) {
  const instant = value ? new Date(value) : undefined;
  if (!instant || Number.isNaN(instant.getTime())) return "—";
  const locale = getLocale();
  const key = `${locale}:${includeTime}:${instant.getTimezoneOffset()}`;
  let format = dateFormats.get(key);
  if (!format) {
    format = new Intl.DateTimeFormat(locale, {
      dateStyle: "medium",
      ...(includeTime && { timeStyle: "medium" }),
    });
    dateFormats.set(key, format);
  }
  return format.format(instant);
}

export function dateTimeInput(value: string) {
  const instant = new Date(value);
  if (Number.isNaN(instant.getTime())) return "";
  const local = new Date(
    instant.getTime() - instant.getTimezoneOffset() * 60_000,
  );
  return local.toISOString().slice(0, 16);
}
