export function credentialFragment(target: URL | Location = window.location) {
  const { pathname, search, hash } = window.location;
  if (target.pathname !== pathname || target.search !== search) return;
  if (
    (pathname === "/sso/reset-password" || pathname === "/sso/register") &&
    hash.startsWith("#token=")
  )
    return hash.slice("#token=".length);
}

export function documentNavigation(url: URL) {
  return (
    url.origin !== window.location.origin ||
    url.pathname.startsWith("//") ||
    url.pathname.startsWith("/oauth2") ||
    (url.pathname.includes("/social/") && !url.pathname.endsWith("/link"))
  );
}

export const isEnrollmentPath = (path: string) =>
  /^\/sso\/register(?:\/login)?(?:\?|$)/.test(path);
