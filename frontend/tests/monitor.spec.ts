import { expect, test } from "@playwright/test";

test("operations exposes sampled stages, partial windows, unavailable gauges and no-data states", async ({
  page,
}) => {
  await page.setViewportSize({ width: 375, height: 790 });
  let privileged = true;
  await page.route("**/account/messages/summary", (route) =>
    route.fulfill({ json: { code: 0, data: { unread_count: 0 } } }),
  );
  await page.route("**/dashboard/pending-approvals", (route) =>
    route.fulfill({
      json: {
        code: 0,
        data: {
          approvals: { registrations: 0, apps: {}, tenants: 0 },
          approval_apps: [],
        },
      },
    }),
  );
  await page.route("**/dashboard/monitor", (r) => {
    if (!r.request().headers().accept?.includes("application/json"))
      return r.continue();
    const layout = {
      user_name: "Operator",
      user_username: "ops",
      can_access_dashboard: true,
      operations_monitor: true,
      admin_access: {
        super_admin: privileged,
        revision: 1,
        global_permissions: ["events.read"],
        app_grants: {},
      },
    };
    return r.fulfill({
      json: {
        view: "MonitorView",
        data: {
          layout,
          csrf_token: "test",
          observed_at: 1770000300,
          coverage: {
            from: 1769999460,
            started: 1770000000,
            local_started: 1770000000,
            shared: false,
            instances: 1,
            missing_minutes: 10,
            partial: true,
          },
          stages: [
            {
              stage: "primary",
              success_rate: 0.75,
              success: 3,
              terminals: 4,
              rejected: 1,
              rate_limited: 0,
              dependency: 0,
              restricted: 0,
              expired: 0,
              cancelled: 0,
              unknown: 0,
              pending: 0,
              slow_down: 0,
            },
            {
              stage: "mfa",
              success_rate: null,
              success: 0,
              terminals: 0,
              rejected: 0,
              rate_limited: 0,
              dependency: 0,
              restricted: 0,
              expired: 0,
              cancelled: 0,
              unknown: 0,
              pending: 0,
              slow_down: 0,
            },
          ],
          sessions: privileged ? { browser: 19, device: 2, clients: 24 } : null,
          queues: privileged
            ? {
                notifications: {
                  pending: 3,
                  overdue: 1,
                  failing: 0,
                  oldest_seconds: 439,
                },
                sync: null,
                logout: null,
              }
            : null,
          routes: privileged
            ? [
                {
                  path: "/api/oauth2/token",
                  requests: 28,
                  errors: 1,
                  p50: 10,
                  p95: 100,
                  p99: 500,
                },
              ]
            : null,
        },
      },
    });
  });
  await page.goto("/dashboard/monitor");
  await expect(
    page.getByRole("heading", { name: "认证运行监控" }),
  ).toBeVisible();
  await expect(page.getByText("75%")).toBeVisible();
  await expect(page.getByText("暂无样本").first()).toBeVisible();
  await expect(page.getByText(/仅显示本实例/)).toBeVisible();
  await expect(
    page.getByText("/api/oauth2/token", { exact: true }),
  ).toBeVisible();
  await expect(page.getByText("采集暂不可用").first()).toBeVisible();
  expect(
    await page.evaluate(() => document.documentElement.scrollWidth),
  ).toBeLessThanOrEqual(375);
  privileged = false;
  await page.getByRole("button", { name: "刷新", exact: true }).click();
  await expect(page.getByText("75%")).toBeVisible();
  await expect(page.getByText("/api/oauth2/token")).toHaveCount(0);
  await expect(page.getByRole("heading", { name: "投递积压" })).toHaveCount(0);
});
