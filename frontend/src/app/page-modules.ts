import { lazy, type ComponentType } from "react";

export function lazyPage<M, P extends object>(
  load: () => Promise<M>,
  select: (module: M) => ComponentType<P>,
) {
  return lazy(async () => ({ default: select(await load()) }));
}

const loadHome = () => import("@/features/home/home");
const loadAuth = () => import("@/features/auth/auth");
const loadLayout = () => import("./layout");

export const Home = lazyPage(loadHome, (m) => m.Home);
export const Auth = lazyPage(loadAuth, (m) => m.Auth);
export const Layout = lazyPage(loadLayout, (m) => m.Layout);
export const ActionDialog = lazyPage(loadLayout, (m) => m.ActionDialog);

// Overlap the likely shell download with the loader's GET. A redirect or an
// access check can still select a different view. Only the rendered import
// should reach the router error boundary if a deployed chunk has expired.
export function preloadPage(path: string) {
  if (path === "/") void loadHome().catch(() => {});
  else if (
    path === "/account/login" ||
    path === "/login" ||
    path === "/device" ||
    (path.startsWith("/sso/") &&
      !path.startsWith("/sso/register") &&
      path !== "/sso/mfa")
  )
    void loadAuth().catch(() => {});
  else if (path.startsWith("/account/") || path.startsWith("/dashboard"))
    void loadLayout().catch(() => {});
}
