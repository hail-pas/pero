import react from "@vitejs/plugin-react";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { brotliCompressSync, constants, gzipSync } from "node:zlib";
import { defineConfig } from "vite";
export default defineConfig(({ command }) => ({
  base: command === "build" ? "/static/" : "/",
  resolve: { tsconfigPaths: true },
  plugins: [
    react(),
    {
      name: "precompress-assets",
      apply: "build",
      writeBundle({ dir }, files) {
        if (!dir) return;
        for (const name of Object.keys(files)) {
          if (!/\.(js|css|svg)$/.test(name)) continue;
          const path = join(dir, name);
          const bytes = readFileSync(path);
          writeFileSync(
            path + ".br",
            brotliCompressSync(bytes, {
              params: { [constants.BROTLI_PARAM_QUALITY]: 7 },
            }),
          );
          writeFileSync(path + ".gz", gzipSync(bytes));
        }
      },
    },
  ],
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
            // Shared by lazy routes, but neither is used by home or sign-in.
            // Leave common MUI dependencies in the main vendor chunk.
            {
              name: "lists",
              test: /\/src\/components\/(data-list|pagination)\.|\/node_modules\/@mui\/material\/(Pagination|PaginationItem|usePagination|Table\w*)\//,
              priority: 10,
              includeDependenciesRecursively: false,
            },
            {
              name: "pickers",
              test: /\/src\/components\/user-picker\.|\/node_modules\/@mui\/material\/(Autocomplete|useAutocomplete)\//,
              priority: 10,
              includeDependenciesRecursively: false,
            },
            { name: "mui", test: /node_modules\/@mui\//, minShareCount: 2 },
            // Keep frequently shared helpers together while page modules load on demand.
            {
              name: "shared",
              test: /\/src\/(api|components|i18n|shared)\//,
              minShareCount: 2,
            },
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
              /^\/dashboard\/users\/[^/]+\/(security|lifecycle)$/.test(
                pathname,
              ) ||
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
