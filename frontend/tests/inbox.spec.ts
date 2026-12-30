import { setVisibility, waitForPost } from "./requests";
import { expect, test, type Page } from "@playwright/test";

const path = "/account/messages";
const id = "01900000-0000-7000-8000-000000000001";
const invitation = "01900000-0000-7000-8000-000000000002";
const layout = {
  user_username: "member",
  inbox_scope: "member",
  user_name: "Reader",
  user_avatar_url: "",
  can_access_dashboard: false,
};
const box = {
  view: "AccountMessagesView",
  data: {
    layout,
    csrf_token: "csrf",
    rows: [
      {
        id,
        kind: "tenant_invitation",
        current: true,
        unread: true,
        target: "invitation",
        target_id: invitation,
        created_at: "2026-01-01T00:00:00Z",
      },
    ],
    more: false,
    archived: false,
    unread: true,
  },
};
const focus = (page: Page) =>
  page.evaluate(() => window.dispatchEvent(new Event("focus")));

test("failed read leaves explicit route to the exact invitation and filtered inbox", async ({
  page,
}) => {
  const posts: string[] = [];
  await page.route("**/account/**", async (route) => {
    const req = route.request();
    if (!req.headers().accept?.includes("application/json"))
      return route.continue();
    if (req.method() === "POST") {
      posts.push(new URL(req.url()).pathname);
      return route.fulfill({ status: 503, json: { error: "unavailable" } });
    }
    const url = new URL(req.url());
    if (url.pathname === "/account/requests")
      return route.fulfill({
        json: {
          view: "AccountRequestsView",
          data: {
            layout,
            csrf_token: "csrf",
            target_id: invitation,
            applications: [],
            invitations: [
              {
                id: invitation,
                tenant_name: "Team A",
                role: "member",
                status: "pending",
                expires_at: "2027-01-01T00:00:00Z",
              },
            ],
          },
        },
      });
    return route.fulfill({
      json:
        url.pathname === path
          ? box
          : { code: 0, data: { inbox_scope: "member", unread_count: 1 } },
    });
  });
  await page.goto(path + "?unread=true");
  await page.getByRole("button", { name: "查看", exact: true }).click();
  await page.getByRole("link", { name: "继续查看" }).click();
  await expect(page).toHaveURL("/account/requests?invitation=" + invitation);
  await expect(page.getByRole("button", { name: "接受邀请" })).toBeVisible();
  expect(posts).toEqual([path]);
  await page.getByRole("link", { name: "返回站内消息" }).click();
  await expect(page).toHaveURL(path + "?unread=true");
});

test("a cached list cannot substitute a different invitation; a switched account forgets the failed target", async ({
  page,
}) => {
  let switched = false;
  await page.route("**/account/**", async (route) => {
    const req = route.request();
    if (!req.headers().accept?.includes("application/json"))
      return route.continue();
    if (req.method() === "POST")
      return route.fulfill({ status: 503, json: { error: "unavailable" } });
    const url = new URL(req.url());
    if (url.pathname === "/account/requests")
      return route.fulfill({
        json: {
          view: "AccountRequestsView",
          data: {
            layout,
            csrf_token: "csrf",
            applications: [],
            target_id: invitation,
            progress: null,
            history: null,
            invitations: [{ id, tenant_name: "Wrong team", status: "pending" }],
          },
        },
      });
    if (url.pathname === path)
      return route.fulfill({
        json: switched
          ? {
              ...box,
              data: {
                ...box.data,
                layout: {
                  ...layout,
                  user_username: "other",
                  inbox_scope: "other",
                },
                csrf_token: "other",
                rows: [],
              },
            }
          : box,
      });
    return route.fulfill({
      json: { code: 0, data: { inbox_scope: "member", unread_count: 1 } },
    });
  });
  await page.goto("/account/requests?invitation=" + invitation);
  await expect(page.getByText("原记录已失效或不可见。")).toBeVisible();
  await expect(page.getByRole("button", { name: "接受邀请" })).toHaveCount(0);
  await page.goto(path);
  await page.getByRole("button", { name: "查看", exact: true }).click();
  await expect(page.getByRole("link", { name: "继续查看" })).toBeVisible();
  switched = true;
  await focus(page);
  await expect(page.getByText("暂无消息")).toBeVisible();
  await expect(page.getByRole("link", { name: "继续查看" })).toHaveCount(0);
});

test("a slow read cannot override a newer folder navigation", async ({
  page,
}) => {
  const read = Promise.withResolvers<void>();
  const archive = Promise.withResolvers<void>();
  await page.route("**/account/**", async (route) => {
    const request = route.request();
    if (!request.headers().accept?.includes("application/json"))
      return route.continue();
    if (request.method() === "POST") {
      await read.promise;
      return route.fulfill({ json: { code: 0 } });
    }
    if (request.url().endsWith("/summary"))
      return route.fulfill({
        json: { code: 0, data: { inbox_scope: "member", unread_count: 1 } },
      });
    if (request.url().endsWith("?archived=true")) {
      await archive.promise;
      return route.fulfill({
        json: { ...box, data: { ...box.data, archived: true, rows: [] } },
      });
    }
    return route.fulfill({ json: box });
  });
  await page.goto(path + "?unread=true");
  const view = page.getByRole("button", { name: "查看", exact: true });
  const posted = waitForPost(page);
  await view.click();
  await posted;
  const loading = page.waitForRequest("**/account/messages?archived=true");
  await page.getByRole("link", { name: "已归档" }).click();
  await loading;
  // The pending folder makes the old content inert and hides it from role queries.
  const pending = page.locator("[inert] button").filter({ hasText: /^查看$/ });
  await expect(pending).toBeDisabled();
  read.resolve();
  await expect(pending).toBeEnabled();
  archive.resolve();
  await expect(page).toHaveURL(path + "?archived=true");
  await expect(page.getByText("暂无消息")).toBeVisible();
});

test("hidden tabs stop polling and resume once visible", async ({ page }) => {
  await page.clock.install();
  let count = 0;
  let pageReads = 0;
  await page.route("**/account/messages**", async (route) => {
    if (!route.request().headers().accept?.includes("application/json"))
      return route.continue();
    if (!route.request().url().endsWith("/summary")) {
      pageReads++;
      return route.fulfill({ json: box });
    }
    return route.fulfill({
      json: { code: 0, data: { inbox_scope: "member", unread_count: ++count } },
    });
  });
  await page.goto(path);
  const bell = page.locator('a[aria-label^="站内消息，"]');
  await expect(bell).toHaveAccessibleName(/1 条未读/);
  await setVisibility(page, "hidden");
  await page.clock.fastForward(65000);
  await focus(page);
  expect(count).toBe(1);
  await setVisibility(page, "visible", true);
  await expect(bell).toHaveAccessibleName(/2 条未读/);
  await expect(page.locator('[aria-busy="true"]')).toHaveCount(0);
  expect(pageReads).toBe(2);
  expect(count).toBe(2);
  // A focus refresh just before the next interval replaces that poll.
  await page.clock.fastForward(27_000);
  await focus(page);
  await expect(bell).toHaveAccessibleName(/3 条未读/);
  await page.clock.fastForward(5_000);
  expect(count).toBe(3);
  await page.clock.fastForward(25_000);
  await expect(bell).toHaveAccessibleName(/4 条未读/);
  expect(count).toBe(4);
});
test("a cross-tab change supersedes the pending count without concurrent fetches", async ({
  page,
}) => {
  let requests = 0;
  const { promise: held, resolve: release } = Promise.withResolvers<void>();
  const scoped = {
    ...box,
    data: { ...box.data, layout: { ...layout, inbox_scope: "first" } },
  };
  await page.route("**/account/messages**", async (route) => {
    if (!route.request().headers().accept?.includes("application/json"))
      return route.continue();
    if (!route.request().url().endsWith("/summary"))
      return route.fulfill({ json: scoped });
    const index = ++requests;
    if (index === 1) await held;
    return route.fulfill({
      json: {
        code: 0,
        data: {
          inbox_scope: index > 2 ? "second" : "first",
          unread_count: index,
        },
      },
    });
  });
  const other = await page.context().newPage();
  await other.route("**/signal", (route) =>
    route.fulfill({ contentType: "text/html", body: "<title>Signal</title>" }),
  );
  await other.goto("/signal");
  await page.bringToFront();
  await page.goto(path);
  await expect.poll(() => requests).toBe(1);
  await page.evaluate(() => {
    const listener = new BroadcastChannel("pero-inbox-changed");
    listener.onmessage = () => {
      listener.close();
      document.title = "received";
    };
  });
  await other.evaluate(() => {
    const sender = new BroadcastChannel("pero-inbox-changed");
    sender.postMessage("refresh");
    sender.close();
  });
  await expect(page).toHaveTitle("received");
  expect(requests).toBe(1);
  release();
  const bell = page.locator('a[aria-label^="站内消息，"]');
  await expect(bell).toHaveAccessibleName(/2 条未读/);
  await focus(page);
  await expect(bell).toHaveAccessibleName(/未知/);
  await other.close();
});
test("focus during a slow poll refreshes once and malformed responses recover", async ({
  page,
}) => {
  const { promise: held, resolve: release } = Promise.withResolvers<void>();
  let requests = 0;
  await page.route("**/account/messages**", async (route) => {
    if (!route.request().headers().accept?.includes("application/json"))
      return route.continue();
    if (!route.request().url().endsWith("/summary"))
      return route.fulfill({
        json: {
          ...box,
          data: { ...box.data, layout: { ...layout, inbox_scope: "member" } },
        },
      });
    const index = ++requests;
    if (index === 1) await held;
    return route.fulfill({
      json:
        index === 3
          ? { code: 1, error: "unavailable" }
          : { code: 0, data: { inbox_scope: "member", unread_count: index } },
    });
  });
  await page.goto(path);
  await expect.poll(() => requests).toBe(1);
  await focus(page);
  await focus(page);
  expect(requests).toBe(1);
  release();
  const bell = page.locator('a[aria-label^="站内消息，"]');
  await expect(bell).toHaveAccessibleName(/2 条未读/);
  await focus(page);
  await expect(bell).toHaveAccessibleName(/2 条未读.*暂不可用/);
  await focus(page);
  await expect(bell).toHaveAccessibleName(/4 条未读/);
});

test("bell distinguishes temporary failure, recovery and invalid session", async ({
  page,
}) => {
  await page.clock.install();
  let status = 503;
  let count = 7;
  let calls = 0;
  await page.route("**/account/messages**", async (route) => {
    if (!route.request().headers().accept?.includes("application/json"))
      return route.continue();
    if (!route.request().url().endsWith("/summary"))
      return route.fulfill({ json: box });
    calls++;
    return route.fulfill({
      status,
      json:
        status === 200
          ? { code: 0, data: { inbox_scope: "member", unread_count: count } }
          : { error: "unavailable" },
    });
  });
  const unavailable = page.waitForResponse(
    (r) => r.url().endsWith("/messages/summary") && r.status() === 503,
  );
  await page.goto(path);
  await unavailable;
  const bell = page.locator('a[aria-label^="站内消息，"]');
  await expect(bell).toHaveAccessibleName(/未知/);
  status = 200;
  await focus(page);
  await expect(bell).toHaveAccessibleName(/7 条未读/);
  status = 503;
  await focus(page);
  await expect(bell).toHaveAccessibleName(/7 条未读.*暂不可用/);
  status = 200;
  count = 2;
  await focus(page);
  await expect(bell).toHaveAccessibleName(/2 条未读/);
  status = 401;
  await focus(page);
  await expect(bell).toHaveAccessibleName(/未知/);
  const total = calls;
  status = 200;
  // Router revalidation may already be in progress. Exercise the bell's
  // focus handler and two polling intervals, not a second unrelated page GET.
  await focus(page);
  await page.clock.fastForward(65_000);
  await expect(bell).toHaveAccessibleName(/未知/);
  expect(calls).toBe(total);
});
