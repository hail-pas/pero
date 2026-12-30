import { securityFields } from "./view-fixtures";
import { test, expect } from "@playwright/test";

for (const allowed of [true, false]) {
  test(`home and account navigation follow server entitlement: ${allowed}`, async ({
    page,
  }) => {
    let canAccess = allowed;
    let forbidden = false;
    const layout = () => ({
      user_name: "成员",
      user_username: "member",
      user_avatar_url: "",
      can_access_dashboard: canAccess,
    });
    await page.route("**/*", async (route) => {
      if (!route.request().headers().accept?.includes("application/json"))
        return route.continue();
      const path = new URL(route.request().url()).pathname;
      await route.fulfill({
        status: forbidden ? 403 : 200,
        json: forbidden
          ? { view: "ForbiddenView", data: { code: "forbidden" } }
          : path === "/"
            ? { view: "HomeView", data: { layout: layout() } }
            : {
                view: "SecurityView",
                data: {
                  layout: layout(),
                  csrf_token: "csrf",
                  providers: [],
                  ...securityFields,
                  codes: [],
                },
              },
      });
    });
    await page.goto("/");
    await expect(
      page.getByRole("link", { name: "管理控制台", exact: true }),
    ).toHaveCount(allowed ? 1 : 0);
    if (allowed)
      await expect(
        page.getByRole("link", { name: "管理控制台", exact: true }),
      ).toHaveAttribute("href", "/dashboard");
    await expect(
      page.getByRole("link", { name: "个人中心", exact: true }),
    ).toBeVisible();
    await expect(
      page.getByRole("link", { name: "登录", exact: true }),
    ).toHaveCount(0);
    await page.getByRole("link", { name: "个人中心", exact: true }).click();
    await expect(
      page.getByRole("link", { name: "管理控制台", exact: true }),
    ).toHaveCount(allowed ? 1 : 0);
    await page.getByRole("button", { name: "账户菜单" }).click();
    await expect(
      page.getByRole("menuitem", { name: "账户安全" }),
    ).toBeVisible();
    await page.keyboard.press("Escape");

    // Returning to a tab must refresh role changes without a full page reload.
    canAccess = !allowed;
    await page.evaluate(() => window.dispatchEvent(new Event("focus")));
    await expect(
      page.getByRole("link", { name: "管理控制台", exact: true }),
    ).toHaveCount(canAccess ? 1 : 0);

    // A dashboard URL alone must never create administrator navigation.
    forbidden = true;
    await page.goto("/dashboard/apps");
    await expect(page.getByRole("alert")).toBeVisible();
    await expect(page.locator('a[href^="/dashboard"]')).toHaveCount(0);
    await expect(page.getByRole("button", { name: "账户菜单" })).toHaveCount(0);
  });
}

test("anonymous home has no dashboard entry", async ({ page }) => {
  await page.route("**/*", async (route) => {
    if (!route.request().headers().accept?.includes("application/json"))
      return route.continue();
    await route.fulfill({ json: { view: "HomeView", data: { layout: null } } });
  });
  await page.goto("/");
  await expect(
    page.getByRole("link", { name: "登录", exact: true }),
  ).toBeVisible();
  await expect(
    page.getByRole("link", { name: "注册账户", exact: true }),
  ).toBeVisible();
  await expect(
    page.getByRole("link", { name: "管理控制台", exact: true }),
  ).toHaveCount(0);
});

test("permission refresh preserves one-time MFA recovery codes", async ({
  page,
}) => {
  let requests = 0;
  await page.route("**/*", async (route) => {
    if (!route.request().headers().accept?.includes("application/json"))
      return route.continue();
    requests++;
    await route.fulfill({
      json: {
        view: "SecurityView",
        data: {
          layout: {
            user_name: "管理员",
            user_username: "admin",
            user_avatar_url: "",
            can_access_dashboard: true,
            admin_access: {
              super_admin: true,
              revision: 0,
              global_permissions: [],
              app_grants: {},
            },
          },
          csrf_token: "csrf",
          ...securityFields,
          codes: ["one-time-recovery-code"],
          redirect: "/account/profile",
        },
      },
    });
  });
  await page.goto("/account/security");
  await expect(page.getByText("one-time-recovery-code")).toBeVisible();
  const beforeFocus = requests;
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  await expect(page.getByText("one-time-recovery-code")).toBeVisible();
  expect(requests).toBe(beforeFocus);
});

test("approval polls cannot carry a count or a late response across sessions", async ({
  page,
}) => {
  const path = "/dashboard/apps";
  let session = 1;
  const old = Promise.withResolvers<void>();
  const held = Promise.withResolvers<void>();
  const next = Promise.withResolvers<void>();
  let requests = 0;
  await page.clock.install();
  await page.route("**/dashboard/apps**", (route) => {
    if (!route.request().headers().accept?.includes("application/json"))
      return route.continue();
    return route.fulfill({
      json: {
        view: "AppListView",
        data: {
          apps: [],
          page: 1,
          total_pages: 1,
          csrf_token: "session-" + session,
          layout: {
            inbox_scope: "operator",
            user_name: "Operator",
            can_access_dashboard: true,
            has_visible_apps: true,
            admin_access: {
              super_admin: true,
              revision: 0,
              global_permissions: [],
              app_grants: {},
            },
          },
        },
      },
    });
  });
  await page.route("**/account/messages/summary", (route) =>
    route.fulfill({
      json: { code: 0, data: { inbox_scope: "operator", unread_count: 0 } },
    }),
  );
  await page.route("**/dashboard/pending-approvals", async (route) => {
    const index = ++requests;
    if (index === 2) {
      held.resolve();
      await old.promise;
    }
    if (index === 3) await next.promise;
    await route.fulfill({
      json: {
        code: 0,
        data: {
          approval_scope: "operator:true:0",
          approval_apps: [],
          approvals: { registrations: index, tenants: 0, apps: {} },
        },
      },
    });
  });
  await page.goto(path);
  const approvalLink = page.locator('a[href="/dashboard/approvals"]').first();
  await expect(approvalLink).toHaveAccessibleName(/待审批 1 项/);
  await page.clock.fastForward(30_000);
  await held.promise;
  try {
    session++;
    await page.getByRole("button", { name: "待办应用" }).click();
    await expect.poll(() => requests).toBe(3);
    old.resolve();
    await expect(approvalLink).toHaveAccessibleName("访问审批");
  } finally {
    old.resolve();
    next.resolve();
  }
  await expect(approvalLink).toHaveAccessibleName(/待审批 3 项/);
});
