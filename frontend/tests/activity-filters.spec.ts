import { test, expect } from "@playwright/test";

test.use({ timezoneId: "Asia/Shanghai" });

test("activity queries refresh rows and preserve combined filters", async ({
  page,
}) => {
  const events = [
    {
      id: "recent",
      username: "admin",
      event_type: "login_success",
      ip: "127.0.0.1",
      created_at: "2026-10-30T06:15:50Z",
    },
    {
      id: "older",
      username: "admin",
      event_type: "logout",
      ip: "127.0.0.1",
      created_at: "2026-10-30T04:55:51Z",
    },
    {
      id: "other",
      username: "member",
      event_type: "login_failure",
      ip: "192.0.2.1",
      created_at: "2026-10-29T04:00:00Z",
    },
  ];
  await page.route("**/account/messages/summary", (route) =>
    route.fulfill({ json: { code: 0, data: { unread_count: 0 } } }),
  );
  await page.route(/\/dashboard\/events(?:\?|$)/, async (route) => {
    if (!route.request().headers().accept?.includes("application/json"))
      return route.continue();
    const params = new URL(route.request().url()).searchParams;
    const { q, ip, from, to, event_type } = Object.fromEntries(params);
    const rows = events.filter(
      (event) =>
        (!q || event.username.includes(q)) &&
        (!ip || event.ip === ip) &&
        (!from || Date.parse(event.created_at) >= Date.parse(from)) &&
        (!to || Date.parse(event.created_at) <= Date.parse(to)) &&
        (!event_type || event.event_type === event_type),
    );
    await route.fulfill({
      json: {
        view: "ActivityListView",
        data: {
          layout: {
            user_name: "admin",
            user_username: "admin",
            can_access_dashboard: true,
            admin_access: {
              super_admin: false,
              revision: 0,
              global_permissions: ["events.read"],
              app_grants: {},
            },
          },
          csrf_token: "csrf-test",
          rows,
          page: Number(params.get("page") || 1),
          total_pages: params.get("page") === "2" ? 2 : 1,
        },
      },
    });
  });
  await page.goto("/dashboard/events?user_id=member-id&page=2");
  await expect(page.getByText(/用户 ID.*member-id/)).toBeVisible();
  await page.getByRole("button", { name: "清除用户筛选" }).click();
  await expect(page).toHaveURL(/\/dashboard\/events$/);
  const rows = page.locator("tbody tr");
  await expect(rows).toHaveCount(3);
  await page.getByLabel("用户名", { exact: true }).fill("admin");
  await page.getByLabel("IP 地址", { exact: true }).fill("127.0.0.1");
  await page.getByLabel("开始时间", { exact: true }).fill("2026-10-30T12:00");
  await page.getByLabel("结束时间", { exact: true }).fill("2026-10-30T11:00");
  await page.getByLabel("IP 地址", { exact: true }).press("Enter");
  await expect(
    page.getByLabel("结束时间", { exact: true }),
  ).toHaveAccessibleDescription("结束时间不能早于开始时间。");
  await expect(page).toHaveURL(/\/dashboard\/events$/);
  await page.getByLabel("结束时间", { exact: true }).fill("2026-10-30T13:00");
  await page.getByRole("button", { name: "查询", exact: true }).click();
  await expect(rows).toHaveCount(1);
  await expect(rows).toContainText("退出登录");
  await page.getByLabel("事件类型", { exact: true }).click();
  await page.getByRole("option", { name: "登录成功", exact: true }).click();
  await expect(page.getByText("暂无记录。", { exact: true })).toBeVisible();
  expect(Object.fromEntries(new URL(page.url()).searchParams)).toEqual({
    q: "admin",
    ip: "127.0.0.1",
    from: "2026-10-30T04:00:00.000Z",
    to: "2026-10-30T05:00:00.000Z",
    event_type: "login_success",
  });
});
