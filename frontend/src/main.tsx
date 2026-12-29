import React from "react";
import ReactDOM from "react-dom/client";
import {
  createBrowserRouter,
  RouterProvider,
  type RouterProviderProps,
} from "react-router-dom";
import { App, InitialLoading, pageLoader } from "./app";
import { LocaleProvider } from "./i18n";
import { ThemeProvider } from "./theme";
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
