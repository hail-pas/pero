import React from "react";
import ReactDOM from "react-dom/client";
import {
  createBrowserRouter,
  RouterProvider,
  type RouterProviderProps,
} from "react-router-dom";
import { App, InitialLoading, PageFailure } from "./app/app";
import { pageLoader } from "./app/page-loader";
import { credentialFragment } from "./app/navigation";
import { LocaleProvider } from "./i18n";
import { ThemeProvider } from "./theme";

// Opening another credential link in the same tab is a fragment-only navigation.
// Start with a fresh form even if the router would reuse the previous loader.
window.addEventListener("hashchange", () => {
  if (credentialFragment() !== undefined) window.location.reload();
});

// An idle revalidation is not a new visit. The initial loader can run before
// createBrowserRouter returns, and navigation may supersede a refresh.
let router: RouterProviderProps["router"];
router = createBrowserRouter([
  {
    path: "*",
    loader: (args) =>
      pageLoader(
        args,
        router?.state.revalidation === "loading" &&
          router.state.navigation.state === "idle",
      ),
    element: <App />,
    errorElement: <PageFailure />,
    hydrateFallbackElement: <InitialLoading />,
  },
]);
ReactDOM.createRoot(document.getElementById("root")!).render(
  <React.StrictMode>
    <LocaleProvider>
      <ThemeProvider>
        <RouterProvider router={router} />
      </ThemeProvider>
    </LocaleProvider>
  </React.StrictMode>,
);
