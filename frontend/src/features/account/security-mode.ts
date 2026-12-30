import type { ViewDataMap } from "@/api/contracts";

export function isStandaloneSecurity(
  pathname: string,
  {
    pending,
    recovery,
    required,
    enabled,
    redirect,
  }: ViewDataMap["SecurityView"],
) {
  return (
    pending ||
    recovery ||
    (required && !enabled) ||
    pathname === "/sso/mfa" ||
    (!enabled &&
      pathname === "/account/security" &&
      (redirect === "/device" ||
        redirect?.startsWith("/oauth2/authorize/resume?")))
  );
}
