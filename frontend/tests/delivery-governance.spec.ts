import { setVisibility } from "./requests";
import { expect, test } from "@playwright/test";

test("delivery history keeps independent cursors and requires explicit resync confirmation", async ({
  page,
}) => {
  await page.clock.install();
  let progressReads = 0;
  let posted = false;
  let retried = false;
  let malformed = false;
  const reads: string[] = [];
  page.on("request", (request) => {
    if (
      request.method() === "GET" &&
      request.headers().accept?.includes("application/json")
    )
      reads.push(new URL(request.url()).pathname);
  });
  await page.route("**/account/messages/summary", (route) =>
    route.fulfill({
      json: { code: 0, data: { unread_count: 0, inbox_scope: "admin" } },
    }),
  );
  await page.route("**/dashboard/pending-approvals", (route) =>
    route.fulfill({
      json: {
        code: 0,
        data: {
          approval_scope: "admin:true:0",
          approval_apps: [],
          approvals: { registrations: 0, tenants: 0, apps: {} },
        },
      },
    }),
  );
  const row = {
    id: "logout-1",
    identifier: "billing",
    attempts: 3,
    status: "retrying",
    can_retry: true,
    created_at: "2026-10-10T00:00:00Z",
  };
  await page.route(/\/dashboard\/notifications(?:\?|$)/, (route) => {
    if (!route.request().headers().accept?.includes("application/json"))
      return route.continue();
    expect(
      new URL(route.request().url()).searchParams.has("include_history"),
    ).toBe(false);
    return route.fulfill({
      json: {
        view: "NotificationListView",
        data: {
          layout: {
            user_name: "admin",
            user_username: "admin",
            inbox_scope: "admin",
            can_access_dashboard: true,
            admin_access: {
              revision: 0,
              super_admin: true,
              global_permissions: [],
              app_grants: {},
            },
          },
          csrf_token: "csrf",
          enabled: true,
          rows: [],
          page: 1,
          total_pages: 1,
          summary: { pending: 0, overdue: 0, failing: 0 },
        },
      },
    });
  });
  await page.route(
    /\/dashboard\/(account-sync|logout)-deliveries(?:\?|$)/,
    (route) => {
      const url = new URL(route.request().url());
      const sync = url.pathname.includes("account-sync");
      const next = url.searchParams.has("before");
      if (!sync && malformed) return route.fulfill({ json: {} });
      return route.fulfill({
        json: {
          rows: [
            {
              ...row,
              can_retry: sync || !retried,
              ...(sync && { kind: "sync.requested", user_id: "member" }),
              identifier: sync
                ? "sync-current"
                : next
                  ? "logout-old"
                  : "logout-current",
            },
          ],
          next: next ? null : "cursor",
          summary: next
            ? null
            : { pending: 1, overdue: 0, failing: 1, oldest_seconds: 300 },
        },
      });
    },
  );
  await page.route("**/dashboard/logout-deliveries/logout-1/retry", (route) => {
    retried = true;
    return route.fulfill({ json: { code: 0 } });
  });
  await page.route(/\/dashboard\/account-sync-resync/, (route) => {
    const params = new URL(route.request().url()).searchParams;
    const reassigned = params.get("client") === "reassigned";
    if (params.get("client") === "malformed")
      return route.fulfill({ json: { enabled: true } });
    const progress = params.get("progress") === "true";
    if (progress) progressReads++;
    return route.fulfill({
      json: {
        client_id: reassigned && progress ? "replacement" : "client",
        enabled: true,
        revision: 3,
        accounts: 4,
        memberships: 7,
        latest:
          reassigned && !progress
            ? { id: "running", status: "accounts", accounts: 1, memberships: 0 }
            : posted
              ? { id: "job", status: "completed", accounts: 4, memberships: 7 }
              : null,
      },
    });
  });
  await page.route("**/dashboard/clients/client/resync", (route) => {
    const body = new URLSearchParams(route.request().postData()!);
    expect(body.get("request_id")).toBeTruthy();
    expect(body.get("revision")).toBe("3");
    expect(body.get("csrf_token")).toBe("csrf");
    posted = true;
    return route.fulfill({ json: { code: 0 } });
  });
  await page.goto("/dashboard/notifications");
  await expect(page.getByText("logout-current")).toBeVisible();
  await page.getByRole("button", { name: "下一页" }).first().click();
  await expect(page.getByText("logout-old")).toBeVisible();
  await expect(page.getByText("sync-current")).toBeVisible();
  await expect(page.getByText("请求同步")).toBeVisible();
  const logout = page.locator("section").filter({
    has: page.getByRole("heading", { name: /^应用注销通知/ }),
  });
  await expect(logout.getByText(/最老等待 300 秒/)).toBeVisible();
  const retry = logout.getByRole("button", { name: "立即重试" });
  await retry.click();
  const dialog = page.getByRole("dialog");
  const confirm = dialog.getByRole("button", { name: "确认", exact: true });
  const refreshed = page.waitForResponse((response) => {
    const url = new URL(response.url());
    return (
      retried &&
      url.pathname === "/dashboard/logout-deliveries" &&
      url.searchParams.get("before") === "cursor"
    );
  });
  reads.length = 0;
  await confirm.click();
  await refreshed;
  await expect(dialog).toBeHidden();
  await expect(retry).toBeDisabled();
  await expect(logout.getByText("logout-old")).toBeVisible();
  await expect(logout.getByText(/最老等待/)).toHaveCount(0);
  expect(reads).toEqual(["/dashboard/logout-deliveries"]);
  await logout.getByLabel("客户端 ID（精确匹配）").fill("   billing   ");
  await logout.getByLabel("开始时间").fill("2026-10-10T01:30");
  await logout.getByLabel("结束时间").fill("2026-10-10T01:00");
  const search = logout.getByRole("button", { name: "查询" });
  await search.click();
  await expect(
    logout.getByText("结束时间不能早于开始时间。").first(),
  ).toBeVisible();
  await logout.getByLabel("结束时间").fill("2026-10-10T02:00");
  const query = page.waitForRequest((req) =>
    req.url().includes("logout-deliveries?client="),
  );
  await search.click();
  const filters = new URL((await query).url()).searchParams;
  expect(filters.get("client")).toBe("billing");
  expect(filters.has("before")).toBe(false);
  expect(
    Date.parse(filters.get("to")!) - Date.parse(filters.get("from")!),
  ).toBe(1800000);
  await expect(logout.getByText("logout-current")).toBeVisible();
  await expect(page.getByText("sync-current")).toBeVisible();
  await page.getByLabel("重新同步客户端 ID").fill("malformed");
  await page.getByRole("button", { name: "查看同步范围" }).click();
  await expect(page.getByText(/服务响应异常/)).toBeVisible();
  await expect(
    page.getByRole("button", { name: "重新同步当前状态" }),
  ).toHaveCount(0);
  await page.getByLabel("重新同步客户端 ID").fill("billing");
  await page.getByRole("button", { name: "查看同步范围" }).click();
  await page.getByRole("button", { name: "重新同步当前状态" }).click();
  await expect(dialog).toContainText("billing");
  expect(posted).toBe(false);
  await confirm.click();
  await expect(page.getByText(/已完成入队/)).toBeVisible();
  await page.getByLabel("重新同步客户端 ID").fill("reassigned");
  await page.getByRole("button", { name: "查看同步范围" }).click();
  await expect(page.getByText(/正在安排账户同步/)).toBeVisible();
  await setVisibility(page, "hidden");
  await page.clock.fastForward(15_000);
  expect(progressReads).toBe(0);
  const resumed = page.waitForResponse(
    "**/account-sync-resync?client=reassigned&progress=false",
  );
  await setVisibility(page, "visible", true);
  await resumed;
  await expect(page.getByText(/正在安排账户同步/)).toBeVisible();
  const progressed = page.waitForResponse((response) => {
    const url = new URL(response.url());
    return (
      url.pathname === "/dashboard/account-sync-resync" &&
      url.searchParams.get("client") === "reassigned" &&
      url.searchParams.get("progress") === "true"
    );
  });
  await page.clock.fastForward(5_100);
  await progressed;
  expect(progressReads).toBe(1);
  await expect(page.getByText(/重新查看同步范围/)).toBeVisible();
  await expect(
    page.getByRole("button", { name: "重新同步当前状态" }),
  ).toHaveCount(0);
  malformed = true;
  await logout.getByRole("button", { name: "刷新" }).click();
  await expect(logout.getByText(/服务响应异常/)).toBeVisible();
  malformed = false;
  await logout.getByRole("button", { name: "刷新" }).click();
  await expect(logout.getByText("logout-current")).toBeVisible();
  await expect(logout.getByText(/服务响应异常/)).toHaveCount(0);
  await expect(
    page.getByRole("button", { name: "查看同步范围" }),
  ).toBeVisible();
});
