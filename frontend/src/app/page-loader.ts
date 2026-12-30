import {
  redirect,
  redirectDocument,
  type LoaderFunctionArgs,
} from "react-router-dom";
import { request, RequestError } from "@/api/client";
import { portalRefreshAt } from "@/features/applications/portal-refresh";
import { credentialFragment, documentNavigation } from "./navigation";
import { preloadPage } from "./page-modules";

// The router commits a location only after the server has resolved access and
// redirects. Existing content and its layout stay mounted while this runs.
export let loaderSequence = 0;
export async function pageLoader(
  { request: navigation }: LoaderFunctionArgs,
  revalidating: boolean,
) {
  const sequence = ++loaderSequence;
  try {
    const url = new URL(navigation.url);
    if (!revalidating) preloadPage(url.pathname);
    // Fragments never reach the HTTP server. Exchange the link once, then
    // refresh through the path-scoped HttpOnly cookie.
    const reset = url.pathname === "/sso/reset-password";
    const linkToken = credentialFragment(url);
    const result = await request(
      reset ? url.pathname : url.pathname + url.search,
      undefined,
      {
        signal: navigation.signal,
        portalRefresh: revalidating && url.pathname === "/account/applications",
        linkToken,
        resetFlow: reset ? window.history.state?.resetFlow : undefined,
      },
    );
    if (
      linkToken !== undefined &&
      !navigation.signal.aborted &&
      credentialFragment() === linkToken
    )
      window.history.replaceState(
        {
          ...window.history.state,
          resetFlow:
            result.view === "ResetPasswordView" ? result.data.flow : undefined,
        },
        "",
        url.pathname,
      );
    if (!result.view && result.redirect) {
      const target = new URL(result.redirect, window.location.origin);
      return documentNavigation(target)
        ? redirectDocument(target.href)
        : redirect(target.pathname + target.search);
    }
    if (!result.view) throw new RequestError("invalid_response");
    const refreshAt =
      result.view === "AdmissionView"
        ? portalRefreshAt(result.data, url.searchParams.get("tab") === "recent")
        : undefined;
    return { payload: result, sequence, refreshAt };
  } catch (error) {
    if (navigation.signal.aborted) throw error;
    return { failure: error, sequence };
  }
}
