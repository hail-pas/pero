import { expect, test } from "@playwright/test";

test("access diagnosis clears old evidence on failure and retries the selected workspace", async ({
  page,
}) => {
  const path = "/dashboard/access-diagnostics";
  const app = { id: "app", label: "Notes · note", system: false };
  const user = { id: "user", label: "Reader · reader" };
  const tenant = { id: "team", label: "Team North" };
  let fail = true;
  let visible = true;
  await page.route("**/*", async (route) => {
    const req = route.request();
    if (!req.headers().accept?.includes("application/json"))
      return route.continue();
    const url = new URL(req.url());
    if (url.pathname !== path) return route.fulfill({ json: {} });
    const params = url.searchParams;
    const search = params.get("search");
    if (params.has("user_id") && !visible)
      return route.fulfill({ status: 404, json: { error: "not_found" } });
    if (params.get("tenant_id") && !search && fail) {
      fail = false;
      return route.fulfill({
        status: 503,
        json: { error: "temporarily_unavailable" },
      });
    }
    const result =
      params.get("user_id") && !search
        ? {
            decision: params.get("tenant_id") ? "conditional" : "allowed",
            checked_at: "2026-04-04T01:02:03Z",
            session: "unknown",
            mfa_required: false,
            groups: [],
            account_active: true,
            app_active: true,
            tenant_mode: "both",
            origin: "explicit",
            first_login: params.get("tenant_id") ? "organization" : null,
          }
        : null;
    return route.fulfill({
      json: {
        view: "AccessDiagnosticsView",
        data: {
          layout: {
            user_name: "Admin",
            user_username: "admin",
            can_access_dashboard: true,
            admin_access: {
              super_admin: true,
              revision: 0,
              global_permissions: [],
              app_grants: {},
            },
          },
          csrf_token: "csrf",
          app,
          user: params.has("user_id") ? user : null,
          tenant: params.has("tenant_id") ? tenant : null,
          options:
            search === "user" ? [user] : search === "tenant" ? [tenant] : [],
          result,
        },
      },
    });
  });
  await page.setViewportSize({ width: 375, height: 812 });
  await page.goto(`${path}?app_id=app`);
  const person = page.getByRole("combobox", { name: "诊断用户" });
  await person.fill("reader");
  await expect(page.getByRole("option", { name: /Reader/ })).toBeVisible();
  await person.press("ArrowDown");
  await person.press("Enter");
  const run = page.getByRole("button", { name: "开始诊断" });
  await run.click();
  await expect(page.getByText("当前可进入", { exact: true })).toBeVisible();
  await person.fill("different");
  await expect(person).toHaveValue("different");
  await expect(run).toBeDisabled();
  await expect(page.getByText("当前可进入", { exact: true })).toHaveCount(0);
  await person.fill("reader");
  await page.getByRole("option", { name: /Reader/ }).click();
  await page.getByRole("combobox", { name: "诊断组织" }).fill("North");
  await page.getByRole("option", { name: /Team North/ }).click();
  await run.click();
  await expect(page.getByText("诊断暂不可用，请重试。")).toBeVisible();
  await expect(page.getByText("当前可进入", { exact: true })).toHaveCount(0);
  await run.click();
  await expect(
    page.getByText("满足附加条件后可进入", { exact: true }),
  ).toBeVisible();
  await expect(page.getByText(/会话状态未知/)).toBeVisible();
  visible = false;
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  await expect(
    page.getByText("对象不可用或访问权限已变更，请刷新页面。"),
  ).toBeVisible();
  await expect(page.getByText(/会话状态未知/)).toHaveCount(0);
});

test("permission changes discard in-page reports, selected labels and late picker choices", async ({
  page,
}) => {
  const path = "/dashboard/access-diagnostics";
  const app = { id: "notes", label: "Notes", system: false };
  const user = { id: "owner", label: "Private member", system: false };
  let revision = 0;
  let scope = "first-account";
  await page.route("**/*", async (route) => {
    if (!route.request().headers().accept?.includes("application/json"))
      return route.continue();
    const url = new URL(route.request().url());
    if (url.pathname !== path) return route.fulfill({ json: {} });
    const params = url.searchParams;
    const search = params.get("search");
    const first = search === "app" && !params.has("after");
    const report = !search && params.has("user_id");
    return route.fulfill({
      json: {
        view: "AccessDiagnosticsView",
        data: {
          layout: {
            user_name: "Admin",
            user_username: "admin",
            can_access_dashboard: true,
            inbox_scope: scope,
            admin_access: {
              super_admin: revision === 0,
              revision,
              global_permissions: [],
              app_grants: { notes: ["apps.read", "apps.members.read"] },
            },
          },
          csrf_token: "csrf",
          app: report ? app : null,
          user: report ? user : null,
          tenant: null,
          options: first
            ? [{ ...app, id: "a", label: "Other" }]
            : search === "app"
              ? [app]
              : [user],
          more: first,
          result: report
            ? {
                decision: "allowed",
                checked_at: "2026-04-04T01:02:03Z",
                session: "unknown",
                account_active: true,
                app_active: true,
                groups: [],
                origin: "explicit",
              }
            : null,
        },
      },
    });
  });
  await page.goto(path);
  const application = page.getByRole("combobox", { name: "诊断应用" });
  const person = page.getByRole("combobox", { name: "诊断用户" });
  await application.click();
  await expect(page.getByRole("option", { name: "下一页" })).toBeVisible();
  await application.press("End");
  await application.press("Enter");
  await expect(page.getByRole("option", { name: "Notes" })).toBeVisible();
  await expect(application).toBeFocused();
  await application.press("Home");
  await application.press("Enter");
  await person.fill("Private");
  await page.getByRole("option", { name: user.label }).click();
  await page.getByRole("button", { name: "开始诊断" }).click();
  await expect(page.getByText("当前可进入", { exact: true })).toBeVisible();
  // Usernames can be reused. A replacement account must not inherit evidence.
  scope = "another-account";
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  await expect(person).toHaveValue("");
  await expect(application).toHaveValue("");
  await expect(page.getByText("当前可进入", { exact: true })).toHaveCount(0);
  await application.click();
  await page.getByRole("option", { name: "下一页" }).click();
  await page.getByRole("option", { name: "Notes" }).click();
  await person.fill("Private");
  await page.getByRole("option", { name: user.label }).click();
  await page.getByRole("button", { name: "开始诊断" }).click();
  await expect(page.getByText("当前可进入", { exact: true })).toBeVisible();
  revision = 1;
  await page.getByRole("link", { name: "访问诊断", exact: true }).click();
  await expect(person).toBeDisabled();
  await expect(person).toHaveValue("");
  await expect(application).toHaveValue("");
  await expect(page.getByText("当前可进入", { exact: true })).toHaveCount(0);
  await application.click();
  await page.getByRole("option", { name: "下一页" }).click();
  await page.getByRole("option", { name: "Notes" }).click();
  revision = 2;
  await person.fill("Private");
  await expect(
    page.getByText("对象不可用或访问权限已变更，请刷新页面。"),
  ).toBeVisible();
  await expect(page.getByRole("option", { name: user.label })).toHaveCount(0);
  await expect(application).toHaveCount(0);
});
