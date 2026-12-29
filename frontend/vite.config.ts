import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";
export default defineConfig(({ command }) => ({
  base: command === "build" ? "/static/" : "/",
  plugins: [react()],
  build: {
    outDir: "dist",
    emptyOutDir: true,
    rolldownOptions: {
      output: {
        codeSplitting: {
          groups: [
            {
              name: "react",
              test: /node_modules\/(react|react-dom|react-router)(\/|$)/,
            },
            { name: "mui", test: /node_modules\/@mui\// },
            { name: "phone", test: /node_modules\/libphonenumber-js\// },
          ],
        },
      },
    },
  },
  server: {
    port: 3039,
    proxy: Object.fromEntries(
      [
        "^/($|\\?)",
        "/device",
        "/static",
        "/account",
        "/dashboard",
        "/sso",
        "/oauth2",
        "/api",
        "/.well-known",
        "/login",
        "/callback",
        "/logout",
      ].map((path) => [
        path,
        {
          target: process.env.PERO_API_ORIGIN || "http://127.0.0.1:8080",
          bypass(req) {
            const pathname = new URL(req.url || "/", "http://localhost")
              .pathname;
            const page =
              [
                "/",
                "/device",
                "/login",
                "/account/security",
                "/account/reauth",
                "/sso/mfa",
                "/dashboard/admins",
                "/dashboard/approvals",
                "/dashboard/access-diagnostics",
                "/dashboard/registration",
                "/dashboard/portal/categories",
                "/account/applications",
                "/account/requests",
                "/account/messages",
                "/sso/select-account",
                "/oauth2/authorize/access",
                "/account/login",
                "/account/profile",
                "/account/sessions",
                "/account/activity",
                "/account/authorizations",
                "/account/identities",
                "/dashboard/events",
                "/dashboard/audit",
                "/dashboard/notifications",
                "/dashboard/monitor",
                "/account/change-password",
                "/account/profile/verify-contact",
                "/sso/login",
                "/sso/register",
                "/sso/register/login",
                "/sso/forgot-password",
                "/sso/reset-password",
                "/sso/consent",
                "/sso/error",
                "/sso/social/link",
              ].includes(pathname) ||
              /^\/dashboard\/apps\/[^/]+\/(members|integration|portal)$/.test(
                pathname,
              ) ||
              /^\/dashboard\/users\/[^/]+\/security$/.test(pathname) ||
              /^\/dashboard\/audit\/[^/]+$/.test(pathname) ||
              /^\/(?:account|dashboard)\/tenants(?:\/[^/]+)?$/.test(pathname) ||
              /^\/dashboard(?:\/(?:apps|users|providers|groups)(?:\/[^/]+(?:\/edit)?)?)?$/.test(
                pathname,
              );
            if (
              req.method === "GET" &&
              page &&
              req.headers.accept?.includes("text/html")
            )
              return "/index.html";
          },
        },
      ]),
    ),
  },
}));
