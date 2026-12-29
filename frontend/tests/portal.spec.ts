import { expect, test, type Page } from "@playwright/test";

const path = "/account/applications";
const appId = "0195422e-a501-7000-9000-000000000001";
const otherId = "0195422e-a501-7000-9000-000000000002";
const category = {
  id: "0195422e-a501-7000-9000-000000000003",
  name: "Tools",
  enabled: true,
  revision: 3,
};
const reminder = "0195422e-a501-7000-9000-000000000004";
const space = "0195422e-a501-7000-9000-000000000005";
const base = {
  csrf_token: "csrf-test",
  layout: {
    user_name: "成员",
    user_username: "member",
    can_access_dashboard: true,
    admin_access: {
      super_admin: true,
      revision: 1,
      global_permissions: [],
      app_grants: {},
    },
  },
};
const notice = "<b>Planned maintenance</b>";
const app = {
  id: appId,
  code: "studio-blue",
  name: "Studio",
  category: category.name,
  status: "active",
  self_service_open: true,
  require_mfa: false,
  favorite: true,
  entry_host: "studio.example.org",
  has_space: true,
  notice,
  access: {
    origin: "explicit",
    direct: "admin",
    groups: [],
    until: "2098-01-01T00:00:00Z",
    direct_until: "2098-01-01T00:00:00Z",
  },
};
const other = { ...app, id: otherId, code: "studio-green", notice: null };

async function views(page: Page, resolve: (url: URL) => unknown) {
  await page.route("**/*", async (route) => {
    const request = route.request();
    if (!request.headers().accept?.includes("application/json"))
      return route.continue();
    const url = new URL(request.url());
    if (request.method() === "POST")
      return route.fulfill({ json: { code: 0 } });
    if (url.pathname === "/account/messages/summary")
      return route.fulfill({ json: { code: 0, data: { unread_count: 0 } } });
    if (url.pathname === "/dashboard/pending-approvals")
      return route.fulfill({
        json: {
          code: 0,
          data: {
            approvals: { registrations: 0, apps: {}, tenants: 0 },
            approval_apps: [],
          },
        },
      });
    await route.fulfill({ json: await resolve(url) });
  });
}
function catalogue(rows: unknown[], extra: Record<string, unknown> = {}) {
  return {
    view: "AdmissionView",
    data: {
      ...base,
      username: "member",
      mfa_enabled: true,
      portal_version: 1,
      categories: [category],
      page: 1,
      rows,
      ...extra,
    },
  };
}

test("portal refreshes the 24-hour warning, group, renewal and recent boundaries without polling stale timestamps", async ({
  page,
}) => {
  const start = Date.parse("2030-01-01T00:00:00Z");
  const day = 86_400_000;
  const at = (ms: number) => new Date(start + ms).toISOString();
  await page.clock.install({ time: new Date(start) });
  let phase = 0;
  let reads = 0;
  await views(page, (url) => {
    if (url.pathname !== path) return {};
    reads++;
    const detail = {
      ...app,
      expiring: phase >= 1,
      access: {
        ...app.access,
        until: at(day + 60_000),
        groups: phase < 2 ? [{ name: null, until: at(120_000) }] : [],
      },
      request_status: phase < 3 ? "pending" : "closed",
      request_intent: "renew",
      request_until: at(3 * day),
      request_expiry: at(180_000),
    };
    return catalogue(
      phase < 4 ? [{ ...other, last_opened_at: at(240_000 - 30 * day) }] : [],
      { selected_app: detail, observed_at: at(phase * 60_000) },
    );
  });
  await page.goto(`${path}?tab=recent&app=${appId}`);
  const dialog = page.getByRole("dialog");
  await expect(dialog).toContainText("用户组");
  await expect(dialog).not.toContainText("个人资格将在 24 小时内结束");
  phase = 1;
  await page.clock.fastForward(61_000);
  await expect(dialog).toContainText("个人资格将在 24 小时内结束");
  phase = 2;
  await page.clock.fastForward(60_000);
  await expect(dialog).not.toContainText("用户组");
  phase = 3;
  await page.clock.fastForward(60_000);
  await expect(dialog).toContainText("申请已关闭");
  phase = 4;
  await page.clock.fastForward(60_000);
  await expect(page.getByText("暂无可用应用")).toHaveCount(1);
  const settled = reads;
  await page.clock.fastForward(60_000);
  expect(reads).toBe(settled);
});

const serverEpoch = Date.parse("2030-01-01T00:00:00Z");
const serverTime = (seconds: number) =>
  new Date(serverEpoch + seconds * 1000).toISOString();

test("an open detail enables reapplication when the server cooldown ends", async ({
  page,
}) => {
  await page.clock.install({ time: new Date(serverEpoch) });
  let ready = false;
  await views(page, () =>
    catalogue([], {
      observed_at: serverTime(ready ? 300 : 0),
      selected_app: {
        ...app,
        status: null,
        access: null,
        request_status: "rejected",
        self_service_open: ready,
        request_retry_at: ready ? null : serverTime(300),
      },
    }),
  );
  await page.goto(`${path}?app=${appId}`);
  const dialog = page.getByRole("dialog");
  const apply = dialog.getByRole("button", { name: "申请访问", exact: true });
  await expect(dialog).toContainText("可重新申请时间");
  await expect(apply).toHaveCount(0);
  ready = true;
  await page.clock.fastForward(301_000);
  await expect(apply).toBeEnabled();
  await expect(dialog).not.toContainText("可重新申请时间");
});

function scheduledNotice(seconds: number) {
  return catalogue(
    [
      {
        ...app,
        notice: seconds >= 60 && seconds < 120 ? notice : null,
        notice_change:
          seconds < 60
            ? serverTime(60)
            : seconds < 120
              ? serverTime(120)
              : null,
      },
    ],
    { observed_at: serverTime(seconds) },
  );
}

function watchRefreshes(page: Page) {
  const reads: {
    query: Record<string, string>;
    passive: string | undefined;
  }[] = [];
  const leaks: string[] = [];
  page.on("request", (request) => {
    const url = new URL(request.url());
    const headers = request.headers();
    const passive = headers["x-pero-portal-refresh"];
    if (
      url.pathname === path &&
      request.method() === "GET" &&
      headers.accept?.includes("application/json")
    ) {
      reads.push({ query: Object.fromEntries(url.searchParams), passive });
    } else if (passive !== undefined) {
      leaks.push(`${request.method()} ${url.pathname}`);
    }
  });
  return { reads, leaks };
}

for (const skew of [3600, -3600]) {
  test(`server notice starts and ends with browser skew ${skew}s, even after a rerender`, async ({
    page,
  }) => {
    await page.clock.install({ time: new Date(serverTime(skew)) });
    let seconds = 0;
    const { reads, leaks } = watchRefreshes(page);
    await views(page, () => scheduledNotice(seconds));
    await page.goto(path);
    const table = page.getByRole("table");
    await expect(table).toContainText(app.code);
    await expect(table).not.toContainText(notice);
    const historyLength = await page.evaluate(() => history.length);
    await page.clock.fastForward(40_000);
    // Changing locale renders the same payload again, not a new observation.
    await page.getByRole("button", { name: "切换语言" }).click();
    await page.getByRole("menuitem", { name: /English/ }).click();
    await expect(page.getByLabel("Search apps")).toBeVisible();
    expect(reads).toHaveLength(1);
    seconds = 61;
    await page.clock.fastForward(21_000);
    await expect(table).toContainText(notice);
    seconds = 121;
    await page.clock.fastForward(60_000);
    await expect(table).not.toContainText(notice);
    await expect(table).toContainText(app.code);
    const query = { portal_version: "1" };
    expect(reads).toEqual([
      { query, passive: undefined },
      { query, passive: "1" },
      { query, passive: "1" },
    ]);
    expect(leaks).toEqual([]);
    expect(new URL(page.url()).search).toBe("");
    expect(await page.evaluate(() => history.length)).toBe(historyLength);
  });
}

test("hidden portal defers a deadline until visible, then search and detail are active", async ({
  page,
}) => {
  await page.clock.install({ time: new Date(serverEpoch) });
  const { reads, leaks } = watchRefreshes(page);
  let seconds = 0;
  await views(page, (url) => {
    if (url.searchParams.has("q"))
      return catalogue([other], {
        observed_at: serverTime(seconds),
        selected_app: url.searchParams.get("app") === otherId ? other : null,
      });
    return scheduledNotice(seconds);
  });
  await page.goto(path);
  const table = page.getByRole("table");
  await expect(table).toContainText(app.code);
  const visibility = (state: DocumentVisibilityState) =>
    page.evaluate((value) => {
      Object.defineProperty(document, "visibilityState", {
        configurable: true,
        value,
      });
      Object.defineProperty(document, "hidden", {
        configurable: true,
        value: value === "hidden",
      });
      document.dispatchEvent(new Event("visibilitychange"));
    }, state);
  await visibility("hidden");
  seconds = 75;
  await page.clock.fastForward(75_000);
  await expect(table).not.toContainText(notice);
  expect(reads).toHaveLength(1);
  await visibility("visible");
  await expect(table).toContainText(notice);
  await page.getByLabel("搜索应用").fill(other.code);
  await expect(table).toContainText(other.code);
  await table.getByRole("button", { name: "应用详情" }).click();
  await expect(page.getByRole("dialog")).toContainText(other.code);
  const query = { portal_version: "1" };
  expect(reads).toEqual([
    { query, passive: undefined },
    { query, passive: "1" },
    { query: { ...query, q: other.code }, passive: undefined },
    { query: { ...query, q: other.code, app: otherId }, passive: undefined },
  ]);
  expect(leaks).toEqual([]);
  expect(Object.fromEntries(new URL(page.url()).searchParams)).toEqual({
    q: other.code,
    app: otherId,
  });
});

test("a slow passive notice refresh cannot replace a newer search", async ({
  page,
}) => {
  await page.clock.install({ time: new Date(serverEpoch) });
  const { reads, leaks } = watchRefreshes(page);
  const { promise: pending, resolve: release } = Promise.withResolvers<void>();
  const started = Promise.withResolvers<void>();
  const finished = Promise.withResolvers<void>();
  await views(page, (url) =>
    url.searchParams.has("q")
      ? catalogue([other], { observed_at: serverTime(61) })
      : scheduledNotice(0),
  );
  await page.goto(path);
  const table = page.getByRole("table");
  await expect(table).toContainText(app.code);
  await page.route(
    (url) => url.pathname === path,
    async (route) => {
      if (new URL(route.request().url()).searchParams.has("q"))
        return route.fallback();
      started.resolve();
      await pending;
      try {
        await route.fulfill({ json: scheduledNotice(61) });
      } finally {
        finished.resolve();
      }
    },
  );
  try {
    await page.clock.fastForward(61_000);
    await started.promise;
    expect(reads[1]?.passive).toBe("1");
    await page.getByLabel("搜索应用").fill(other.code);
    await expect(table).toContainText(other.code);
  } finally {
    release();
  }
  await finished.promise;
  await page.clock.fastForward(2_000);
  await expect(page).toHaveURL(/\?q=studio-green$/);
  await expect(table).toContainText(other.code);
  await expect(table).not.toContainText(notice);
  expect(reads.at(-1)).toEqual({
    query: { portal_version: "1", q: other.code },
    passive: undefined,
  });
  expect(leaks).toEqual([]);
});

for (const status of [503, 200]) {
  test(`notice deadline waits for an inline favorite write (${status}) and refreshes once`, async ({
    page,
  }) => {
    await page.clock.install({ time: new Date(serverEpoch) });
    const { reads, leaks } = watchRefreshes(page);
    const started = Promise.withResolvers<void>();
    const pending = Promise.withResolvers<void>();
    let seconds = 0;
    let favorite = true;
    await views(page, () => {
      const view = scheduledNotice(seconds);
      Object.assign(view.data.rows[0] as typeof app, { favorite });
      return view;
    });
    await page.route(`**${path}/${appId}/preferences`, async (route) => {
      const request = route.request();
      if (request.method() !== "POST") return route.fallback();
      started.resolve();
      await pending.promise;
      if (status === 200) {
        favorite = false;
        return route.fulfill({ json: { code: 0 } });
      }
      await route.fulfill({ status, json: { error: "service_unavailable" } });
    });
    await page.goto(path);
    const table = page.getByRole("table");
    const remove = table.getByRole("button", { name: "取消收藏" });
    await expect(remove).toBeEnabled();
    await page.clock.fastForward(55_000);
    try {
      await remove.click();
      await started.promise;
      seconds = 65;
      await page.clock.fastForward(10_000);
      await expect(remove).toBeDisabled();
      await expect(table).not.toContainText(notice);
      expect(reads).toHaveLength(1);
    } finally {
      pending.resolve();
    }
    await expect(table).toContainText(notice);
    await page.clock.fastForward(2_000);
    if (status === 503) {
      await expect(remove).toBeEnabled();
      await expect(
        page.getByRole("alert").filter({ hasText: "服务暂时不可用" }),
      ).toBeVisible();
    } else {
      await expect(
        table.getByRole("button", { name: "收藏应用" }),
      ).toBeEnabled();
    }
    const query = { portal_version: "1" };
    expect(reads).toEqual([
      { query, passive: undefined },
      { query, passive: "1" },
    ]);
    expect(leaks).toEqual([]);
  });
}

test("portal retains search, category, page and keyboard focus across duplicate-name details", async ({
  page,
}) => {
  await views(page, (url) => {
    const params = url.searchParams;
    const second = params.get("page") === "2";
    const filtered =
      params.get("category") === category.id && params.get("q") === "Studio";
    return catalogue(second && filtered ? [other, app] : [other], {
      page: second ? 2 : 1,
      has_next: !second && filtered,
      selected_app: params.get("app") === app.id ? app : null,
    });
  });
  await page.goto(path);
  await page.getByLabel("搜索应用").fill("Studio");
  await expect(page).toHaveURL(/q=Studio/);
  await page.getByRole("combobox", { name: "应用分类" }).click();
  await page.getByRole("option", { name: category.name }).click();
  await page.getByRole("button", { name: "下一页" }).click();
  const row = page.getByRole("row").filter({ hasText: "studio-blue" });
  await expect(row).toContainText(notice);
  await expect(row.locator("b")).toHaveCount(0);
  const trigger = row.getByRole("button", { name: "应用详情" });
  await trigger.press("Enter");
  const dialog = page.getByRole("dialog");
  await expect(dialog).toContainText("studio-blue");
  await expect(dialog).not.toContainText("studio-green");
  await page.keyboard.press("Escape");
  await expect(trigger).toBeFocused();
  await page.getByRole("button", { name: "切换语言" }).click();
  await page.getByRole("menuitem", { name: /English/ }).click();
  await expect(page.getByLabel("Search apps")).toHaveValue("Studio");
  await expect(page.getByRole("combobox")).toContainText("Tools");
  expect(Object.fromEntries(new URL(page.url()).searchParams)).toEqual({
    q: "Studio",
    category: category.id,
    page: "2",
  });
});

test("a pending search cannot cancel navigation away from the portal", async ({
  page,
}) => {
  await page.clock.install({ time: new Date(serverEpoch) });
  const pending = Promise.withResolvers<void>();
  await views(page, async (url) => {
    if (url.pathname === path) return catalogue([app]);
    await pending.promise;
    return {
      view: "AccountRequestsView",
      data: {
        ...base,
        applications: [],
        invitations: [],
        progress: { rows: [], page: 1, total_pages: 1, pending_count: 0 },
      },
    };
  });
  await page.goto(path);
  const search = page.getByLabel("搜索应用");
  await expect(search).toBeVisible();
  await page.clock.pauseAt(new Date(serverEpoch + 60_000));
  const visiting = page.waitForRequest("**/account/requests");
  await search.fill("Studio");
  await page.getByRole("link", { name: "我的申请与邀请" }).first().click();
  await visiting;
  try {
    // Let the router render the pending transition before advancing virtual time.
    await expect(
      page.locator("[inert]").filter({ has: search }),
    ).toBeAttached();
    await page.clock.fastForward(1000);
  } finally {
    pending.resolve();
  }
  await expect(page).toHaveURL(/\/account\/requests$/);
});

test("typing while a slow search commits preserves the newest draft", async ({
  page,
}) => {
  const { promise: pending, resolve: release } = Promise.withResolvers<void>();
  await views(page, async (url) => {
    const q = url.searchParams.get("q");
    if (q === "Stu") await pending;
    return catalogue(q === "Studio" ? [app] : [other]);
  });
  await page.goto(path);
  const search = page.getByLabel("搜索应用");
  const started = page.waitForRequest(
    (r) => new URL(r.url()).searchParams.get("q") === "Stu",
  );
  await search.fill("Stu");
  await started;
  try {
    await search.blur();
    await search.fill("Studio", { timeout: 3000 });
  } finally {
    release();
  }
  await expect(search).toHaveValue("Studio");
  await expect(page).toHaveURL(/q=Studio/);
  await expect(page.getByRole("table")).toContainText("studio-blue");
});

test("off-page expiry deep link requires a deliberate space switch and binds the renewal to the reminder", async ({
  page,
}) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await views(page, (url) => {
    const params = url.searchParams;
    const selected =
      params.get("portal_version") === "1" &&
      params.get("app") === appId &&
      params.get("reminder") === reminder;
    return catalogue([other], {
      reminder_id: reminder,
      selected_app: selected
        ? {
            ...app,
            uses_client: true,
            space_reselection_required: true,
            spaces: [
              { id: space, name: "West", kind: "organization", role: "member" },
            ],
          }
        : null,
    });
  });
  await page.goto(`${path}?app=${appId}&reminder=${reminder}`);
  const dialog = page.getByRole("dialog", { name: "Studio" });
  await expect(dialog).toContainText("studio-blue");
  const open = dialog.getByRole("button", { name: "打开应用" });
  await expect(open).toBeDisabled();
  await dialog.getByRole("combobox", { name: "选择空间" }).click();
  await page.getByRole("option", { name: "West" }).click();
  await expect(open).toBeEnabled();
  await expect(dialog.locator("form")).toHaveAttribute(
    "rel",
    "noopener noreferrer",
  );
  await expect(dialog.locator("input[name=tenant_id]")).toHaveValue(space);
  await dialog.getByRole("button", { name: "申请续期" }).click();
  const editor = page.getByRole("dialog", { name: /申请续期/ });
  await editor.locator("input[type=datetime-local]").fill("2099-01-01T12:00");
  await editor.getByLabel("申请说明").fill("Keep access");
  const submitted = page.waitForRequest(
    (r) =>
      r.method() === "POST" && new URL(r.url()).pathname === `${path}/${appId}`,
  );
  await editor.locator("button[type=submit]").click();
  const renewal = await submitted;
  expect(renewal.headers()["x-pero-portal-refresh"]).toBeUndefined();
  const values = new URLSearchParams(renewal.postData()!);
  expect(Object.fromEntries(values)).toMatchObject({
    action: "reminder_renew",
    reminder_id: reminder,
    csrf_token: "csrf-test",
    request_note: "Keep access",
  });
  expect(Date.parse(values.get("requested_until")!)).toBeGreaterThan(
    Date.parse(app.access.until),
  );
});

test("an obsolete reminder and an old server cannot open the current grant for renewal", async ({
  page,
}) => {
  await views(page, (url) =>
    catalogue(
      [app],
      url.searchParams.has("legacy")
        ? { portal_version: undefined }
        : { selected_app: app, reminder_id: null },
    ),
  );
  const deep = `${path}?app=${appId}&reminder=${reminder}`;
  await page.goto(deep);
  await expect(page.getByRole("dialog")).toContainText(
    "当前应用或提醒已不可用",
  );
  await expect(page.getByRole("button", { name: "申请续期" })).toHaveCount(0);
  await page.goto(`${deep}&legacy=1`);
  await expect(
    page.getByText("此服务暂不支持应用详情，请升级后刷新。"),
  ).toBeVisible();
  await expect(page.getByRole("button", { name: "申请续期" })).toHaveCount(0);
});

test("category forms distinguish duplicate names from revision conflicts and keep the draft", async ({
  page,
}) => {
  const categories = "/dashboard/portal/categories";
  await views(page, ({ pathname }) =>
    pathname === categories
      ? {
          view: "PortalCategoriesView",
          data: { ...base, categories: [category] },
        }
      : {
          view: "AppListView",
          data: { ...base, apps: [app, { ...other, category: null }] },
        },
  );
  await page.route(`**${categories}`, (route) => {
    if (route.request().method() !== "POST") return route.fallback();
    const fields = new URLSearchParams(route.request().postData()!);
    const error = fields.has("id")
      ? "portal_revision_conflict"
      : "portal_category_name_exists";
    return route.fulfill({ status: 409, json: { error } });
  });
  await page.goto("/dashboard/apps");
  await expect(page.getByText("studio-blue · Tools")).toBeVisible();
  await expect(page.getByText("studio-green · 未分类")).toBeVisible();
  await expect(page.getByRole("link", { name: "应用分类" })).toHaveCount(0);
  await page.getByRole("button", { name: "应用分类" }).click();
  await expect(page.getByRole("link", { name: "应用管理" })).toHaveAttribute(
    "aria-current",
    "page",
  );
  await page.getByRole("button", { name: "新建分类" }).click();
  const form = page.getByRole("dialog");
  await expect(form.getByRole("checkbox", { name: "启用" })).toBeChecked();
  await form.getByLabel("分类名称").fill(category.name);
  await form.getByRole("button", { name: "保存更改" }).click();
  await expect(form.getByRole("alert")).toHaveText(
    "分类名称已存在，请使用其他名称。",
  );
  await expect(form.getByLabel("分类名称")).toHaveValue(category.name);
  await form.getByRole("button", { name: "取消" }).click();
  await page.getByRole("button", { name: "编辑", exact: true }).click();
  await form.getByLabel("分类名称").fill("Revised");
  await form.getByRole("checkbox").uncheck();
  const submitted = page.waitForRequest(
    (r) => r.method() === "POST" && new URL(r.url()).pathname === categories,
  );
  await form.getByRole("button", { name: "保存更改" }).click();
  expect(
    Object.fromEntries(new URLSearchParams((await submitted).postData()!)),
  ).toMatchObject({
    action: "save",
    revision: "3",
    id: category.id,
    name: "Revised",
    enabled: "false",
  });
  await expect(form.getByRole("alert")).toContainText("门户设置已变更");
  await expect(form.getByLabel("分类名称")).toHaveValue("Revised");
});
for (const mode of ["create", "edit"]) {
  test(`app ${mode} selects or clears a category in the same submission`, async ({
    page,
  }) => {
    const editing = mode === "edit";
    const endpoint = editing
      ? `/dashboard/apps/${appId}/edit`
      : "/dashboard/apps/new";
    const choices = editing ? [category] : [];
    await views(page, () => ({
      view: "AppFormView",
      data: {
        ...base,
        mode,
        categories: choices,
        form: editing
          ? {
              code: app.code,
              name: app.name,
              category_id: category.id,
              portal_revision: 3,
            }
          : {},
      },
    }));
    await page.goto(endpoint);
    if (!editing) {
      await page
        .getByRole("textbox", { name: "应用标识", exact: true })
        .fill(app.code);
      await page
        .getByRole("textbox", { name: "应用名称", exact: true })
        .fill(app.name);
      await page.getByRole("button", { name: "新建分类" }).click();
      const dialog = page.getByRole("dialog");
      await dialog.getByLabel("分类名称").fill(category.name);
      choices.push(category);
      await dialog.getByRole("button", { name: "保存更改" }).click();
      await expect(dialog).toHaveCount(0);
      await expect(
        page.getByRole("textbox", { name: "应用名称", exact: true }),
      ).toHaveValue(app.name);
    }
    const select = page.getByRole("combobox", { name: "应用分类" });
    await expect(select).toContainText(editing ? "Tools" : "未分类");
    await select.click();
    await page
      .getByRole("option", { name: editing ? "未分类" : "Tools" })
      .click();
    const submitted = page.waitForRequest(
      (r) => r.method() === "POST" && new URL(r.url()).pathname === endpoint,
    );
    await page.getByRole("button", { name: "保存更改" }).click();
    const fields = new URLSearchParams((await submitted).postData()!);
    expect(fields.get("category_id")).toBe(editing ? "" : category.id);
    if (editing) expect(fields.get("portal_revision")).toBe("3");
  });
}
test("an app manager can keep a disabled category but cannot create categories", async ({
  page,
}) => {
  const endpoint = `/dashboard/apps/${appId}/edit`;
  await views(page, () => ({
    view: "AppFormView",
    data: {
      ...base,
      layout: {
        ...base.layout,
        admin_access: {
          ...base.layout.admin_access,
          super_admin: false,
          app_grants: { [appId]: ["apps.read", "apps.manage"] },
        },
      },
      mode: "edit",
      categories: [],
      form: {
        code: app.code,
        name: app.name,
        category_id: category.id,
        portal_revision: 2,
      },
    },
  }));
  await page.goto(endpoint);
  await expect(page.getByRole("combobox", { name: "应用分类" })).toContainText(
    "原分类已停用",
  );
  await expect(page.getByRole("button", { name: "新建分类" })).toHaveCount(0);
  const submitted = page.waitForRequest(
    (r) => r.method() === "POST" && new URL(r.url()).pathname === endpoint,
  );
  await page.getByRole("button", { name: "保存更改" }).click();
  expect(
    new URLSearchParams((await submitted).postData()!).has("category_id"),
  ).toBe(false);
});

test("notice-only edits preserve the disabled category and exact instants through a role change", async ({
  page,
}) => {
  const settings = `/dashboard/apps/${appId}/portal`;
  const from = "2098-05-04T10:00:15.123456Z";
  const until = "2098-05-04T10:00:48.654321Z";
  const view = (privileged: boolean) => ({
    view: "PortalSettingsView",
    data: {
      ...base,
      layout: {
        ...base.layout,
        admin_access: {
          ...base.layout.admin_access,
          super_admin: privileged,
          app_grants: { [appId]: ["apps.manage", "apps.read"] },
        },
      },
      settings: {
        id: appId,
        name: app.name,
        revision: 1,
        categories: [],
        category_id: category.id,
        notice: "original",
        notice_from: from,
        notice_until: until,
        ...(privileged
          ? {
              launch_client_id: "client",
              clients: [
                {
                  id: "client",
                  identifier: "browser",
                  login_uri: "https://example.test/",
                },
              ],
            }
          : {}),
      },
    },
  });
  let privileged = true;
  await views(page, () => view(privileged));
  await page.goto(settings);
  const binding = page.getByRole("combobox", { name: "空间登录入口" });
  await expect(binding).toContainText("browser");
  // Hold the post-save refresh with the old permissions until focus returns.
  const pending = Promise.withResolvers<void>();
  const started = Promise.withResolvers<void>();
  await page.route(`**${settings}`, async (route) => {
    if (route.request().method() !== "GET" || !privileged)
      return route.fallback();
    started.resolve();
    await pending.promise;
    await route.fulfill({ json: view(true) });
  });
  const bindingPost = page.waitForRequest(
    (r) => r.method() === "POST" && new URL(r.url()).pathname === settings,
  );
  await page.getByRole("button", { name: "保存更改" }).click();
  expect(
    Object.fromEntries(new URLSearchParams((await bindingPost).postData()!)),
  ).toMatchObject({
    launch_client_id: "client",
    expected_login_uri: "https://example.test/",
  });
  await started.promise;
  await expect(page.getByRole("button", { name: "保存更改" })).toBeDisabled();
  privileged = false;
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  pending.resolve();
  await expect(binding).toHaveCount(0);
  await expect(page.getByRole("combobox", { name: "应用分类" })).toHaveCount(0);
  await page.getByLabel("维护公告").fill("updated");
  const submitted = page.waitForRequest(
    (r) => r.method() === "POST" && new URL(r.url()).pathname === settings,
  );
  await page.getByRole("button", { name: "保存更改" }).click();
  const fields = new URLSearchParams((await submitted).postData()!);
  expect(Object.fromEntries(fields)).toMatchObject({
    notice: "updated",
    notice_from: from,
    notice_until: until,
  });
  expect(fields.has("category_id")).toBe(false);
  expect(fields.has("launch_client_id")).toBe(false);
  expect(fields.has("expected_login_uri")).toBe(false);
});

test("app manager saves a timed notice without changing the category or protected login binding", async ({
  page,
}) => {
  const settings = `/dashboard/apps/${appId}/portal`;
  await views(page, () => ({
    view: "PortalSettingsView",
    data: {
      ...base,
      layout: {
        ...base.layout,
        admin_access: {
          super_admin: false,
          revision: 1,
          global_permissions: [],
          app_grants: { [appId]: ["apps.read", "apps.manage"] },
        },
      },
      settings: {
        id: appId,
        name: app.name,
        revision: 4,
        categories: [category],
      },
    },
  }));
  await page.goto(settings);
  await expect(
    page.getByRole("combobox", { name: "空间登录入口" }),
  ).toHaveCount(0);
  await page.getByLabel("维护公告").fill(notice);
  await page.getByLabel("开始时间").fill("2098-05-04T10:00");
  await page.getByLabel("结束时间").fill("2098-05-04T11:00");
  await page.getByRole("button", { name: "切换语言" }).click();
  await page.getByRole("menuitem", { name: /English/ }).click();
  await expect(page.getByLabel("Maintenance notice")).toHaveValue(notice);
  const submitted = page.waitForRequest(
    (r) => r.method() === "POST" && new URL(r.url()).pathname === settings,
  );
  await page.getByRole("button", { name: "Save Changes" }).click();
  const values = new URLSearchParams((await submitted).postData()!);
  expect(Object.fromEntries(values)).toMatchObject({
    revision: "4",
    notice,
  });
  expect(values.has("category_id")).toBe(false);
  expect(values.has("launch_client_id")).toBe(false);
  expect(
    Date.parse(values.get("notice_until")!) -
      Date.parse(values.get("notice_from")!),
  ).toBe(3600000);
});
