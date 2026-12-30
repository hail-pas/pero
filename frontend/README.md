# Pero frontend

React + TypeScript 7 + Vite 8 + MUI 9. Visual foundations come from [Minimal Free](https://free.minimals.cc/) and its [MIT source](https://github.com/minimal-ui-kit/material-kit-react) (package version 3.0.0, retrieved 2026-10-22). `src/theme` and `src/components/label` retain that design system under `LICENSE.minimal.md`. Numeric border-radius casts adapt upstream code to the installed MUI types.

## Development

Node.js 24.11+ and pnpm 12.30.1:

```sh
pnpm install --frozen-lockfile
pnpm dev
```

Start Rust separately. Requests go to `http://127.0.0.1:8080`; override with `PERO_API_ORIGIN`. Open `http://127.0.0.1:3039`. For passkeys, open the built app at the exact origin configured in `sso.base_url` (by default `http://localhost:8080`). OAuth callbacks and cookies remain owned by Rust. For a full OAuth flow, build once with `bash scripts/build-frontend.sh` from the repository root so protocol-driven navigation can also load the built application from Rust.

## Production

Run `bash scripts/build-frontend.sh` from the repository root. It builds only `frontend/dist/`. Both services' `local.toml.example` files point `[frontend].static_dir` directly to `../../frontend/dist` (relative to the service working directory). `make dev` sets the absolute build path automatically. No UI directories or symbolic links are needed under `services/`. Edit UI source and public assets only in `frontend/`; build output and `node_modules` are ignored by Git.

Rust serves the build at `/static/` using `[frontend].static_dir`. The build produces Brotli and gzip variants of JavaScript, CSS and SVG files. Deploy the full `frontend/dist/` directory so Rust can negotiate the encoding and serve the originals to clients that request them. Dynamic pages and credentials are excluded from compression. Docker copies the same output into its runtime image.

## Source layout

`src/main.tsx` mounts React, the router and the locale and theme providers. Only the entry point and Vite type declarations live directly under `src/`.

| Directory | Responsibility |
| --- | --- |
| [app](src/app) | Page loading, redirects, navigation, layout, action dialogs and global styles |
| [api](src/api) | HTTP client, CSRF submission, response contracts and summary polling |
| [features](src/features) | Pages, forms, hooks and styles owned by each business area |
| [components](src/components) | Reusable UI, including [forms](src/components/forms), page panels, lists and pagination |
| [shared](src/shared) | Action types, permission checks, filters, date formatting and browser helpers |
| [i18n](src/i18n) | Locale provider, language switcher, translations and server error messages |
| [theme](src/theme) and [assets](src/assets) | MUI theme, appearance switcher, graphics and provider icons |

### Features

| Directory | Screens and behavior |
| --- | --- |
| [home](src/features/home) | Public landing page |
| [auth](src/features/auth) | Sign-in, password recovery, passkeys, consent and device authorization |
| [account](src/features/account) | Profile, requests, account security, sessions, activity and audit views |
| [enrollment](src/features/enrollment) | Registration, invitations, policy and progress |
| [access](src/features/access) | Memberships, [group list and detail screens](src/features/access/groups), change previews, approvals, access sources and diagnostics |
| [applications](src/features/applications) | Application portal, integration diagnostics and OAuth client settings |
| [organizations](src/features/organizations) | Workspace selection, membership and tenant administration |
| [management](src/features/management) | Separate application, user and provider detail screens with [shared panels](src/features/management/management-detail.tsx), portal categories and administrator roles |
| [messaging](src/features/messaging) | Inbox, unread counts, notifications and delivery history |
| [dashboard](src/features/dashboard) | Overview, metrics and operations monitoring |

### Adding a view

1. Describe the server response in [ViewDataMap](src/api/contracts.ts).
2. Keep the page, its form rules and its styles in the owning feature. Use relative imports inside a module and `@/` for other directories under `src/`. TypeScript and Vite share the path mapping in `tsconfig.json`.
3. Add the view to the exhaustive switch in [PageContent](src/app/page-content.tsx). Import lazy pages directly. If another screen needs a helper, extract it from the page so both screens can load it independently.
4. Add a browser regression in [tests](tests) and update the language catalogue. The TypeScript build checks for unused locals and parameters.

Page endpoints return `{ view, data }` when requested with `Accept: application/json`. JSON clients receive `{ redirect }` instead of an HTTP redirect, preserving OAuth navigation and cookies without cross-origin fetches. All server-side authorization and CSRF checks run before data is returned. No secrets or session tokens are stored in localStorage.

### Loading and requests

- [page-loader.ts](src/app/page-loader.ts) starts the likely [page module](src/app/page-modules.ts) alongside the page GET. The server response determines which view to render. The workspace loads its action dialog before a write can return a one-time secret. Keep sensitive responses out of persistent caches.
- [usePageRefresh](src/app/use-page-refresh.ts) coordinates focus, writes and portal deadlines. The read after a successful write covers earlier focus events. A focus during that read still triggers a follow-up.
- Actions normally refresh the page and invalidate the inbox and applicable approval counts. Use [refreshOnly](src/shared/actions.ts) only when those counts cannot change. Portal preferences refresh the page. A delivery retry refreshes the affected queue at its current cursor.
- [watchSummary](src/api/summary.ts) pauses in hidden tabs and coalesces invalidations during a read. Approval counts follow the account, permission revision and session. Dashboard overview and approval pages include the counts in their own responses.
- Use [ListSearch](src/components/forms/list-search.tsx) for submit-only queries and [useListFilters](src/shared/filters.ts) to reset the appropriate page number and skip unchanged queries. [useRowMenu](src/components/use-row-menu.ts) mounts menus on demand and retains the trigger until the exit animation ends.
- For remote pickers, pass a stable callback and an abort signal through [useDebouncedLookup](src/shared/use-debounced-lookup.ts). Pass `undefined` as the query while the picker is inactive. An empty string requests the first page. Group and user lifecycle forms share [useChangePreview](src/features/access/use-change-preview.ts) to cancel abandoned previews.
- The [HTTP client](src/api/client.ts) exposes `request` for page and action envelopes. Use `getJsonObject` for plain dashboard responses and validate each endpoint’s fields before rendering them.

## Checks

`pnpm test` runs Playwright against Vite. Browser regressions such as [platform.spec.ts](tests/platform.spec.ts) use API fixtures. The Rust integration suite runs the [logout browser test](tests/backend-logout.cjs) against the service with PostgreSQL and Redis.

```sh
pnpm build
pnpm exec playwright install chromium
pnpm test
```

[production-loading.spec.ts](tests/production-loading.spec.ts) builds an isolated production bundle and checks the scripts Chromium requests on cold visits. It covers home, sign-in, international phone entry, group and tenant lists, and user details. Run it alone with `pnpm test tests/production-loading.spec.ts`. To investigate a regression, run `pnpm build --manifest` and inspect the static imports of both `index.html` and the selected modules in `dist/.vite/manifest.json`. Include the layout for workspace pages and the English catalogue for English visits.

## Languages

Chinese and English are available from the language control on public pages, authentication pages, and the workspace header. The initial language follows the browser. The selection is persisted in `pero.lang` and synchronized across tabs. The English catalogue loads on demand. During a switch, the current form stays visible while the catalogue downloads. Switching languages preserves routes and unsaved form input. MUI labels and backend error messages follow the selected language, and requests include the selected `Accept-Language`.

`src/i18n/index.tsx` provides the locale context and interpolation. Product messages use their Chinese source text as catalogue keys, with English translations in `src/i18n/en.json`. Backend error codes map to source messages in `src/i18n/messages.json`. The catalogue check uses `@babel/parser` to read TypeScript and JSX source strings. Business data such as user names and application descriptions is preserved. Add translations to this catalogue when adding product text; the catalogue regression test checks coverage and interpolation parameters.
