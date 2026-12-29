import { expect, test } from "@playwright/test";

const path = "/dashboard/apps/app/integration";
const personal = { id: "mine", name: "Me", kind: "personal", role: "owner" };
const org = {
  id: "team",
  name: "Studio",
  kind: "organization",
  role: "member",
};
const data = {
  layout: {
    user_name: "Member",
    user_username: "member",
    can_access_dashboard: true,
    admin_access: {
      super_admin: true,
      revision: 0,
      global_permissions: [],
      app_grants: [],
    },
  },
  csrf_token: "csrf",
  app: { id: "app", name: "Application", system: false },
  clients: ["one", "two"].map((id) => ({
    id,
    identifier: id,
    type: "public",
    redirect_uris: [],
    scopes: ["openid"],
    grant_types: ["authorization_code"],
  })),
  selected_client: "one",
  issuer: "https://issuer.example",
  callback_uri: "https://issuer.example/oauth2/diagnostic/callback",
  checks: [],
  test: "",
  test_ready: false,
  test_success: false,
  error: "",
};

test("mixed grants retain browser checks but isolate device and service templates", async ({
  page,
}) => {
  const grant = "urn:ietf:params:oauth:grant-type:device_code";
  let upgraded = true;
  await page.route("**/*", async (route) => {
    if (!route.request().headers().accept?.includes("application/json"))
      return route.continue();
    const view = {
      ...data,
      issuer: data.issuer + "//",
      checks: [{ code: "device_scopes", passed: false }],
      grant_checks: upgraded
        ? { verification_uri: data.issuer + "/device" }
        : undefined,
      clients: [
        { ...data.clients[0], grant_types: ["authorization_code", grant] },
      ],
      diagnostic_tenants: [personal],
    };
    return route.fulfill({ json: { view: "IntegrationView", data: view } });
  });
  await page.goto(path);
  await expect(
    page.getByRole("button", { name: "开始测试登录" }),
  ).toBeVisible();
  await expect(
    page.locator("code").filter({ hasText: "device.py client.json --check" }),
  ).toBeVisible();
  await expect(page.getByText("检查未通过：设备权限范围有效")).toBeVisible();
  const config = JSON.parse(
    await page.locator("code").filter({ hasText: "discovery_url" }).innerText(),
  );
  expect(config.issuer).toBe(data.issuer + "//");
  expect(config.discovery_url).toBe(
    data.issuer + "/.well-known/openid-configuration",
  );
  expect(config.device_authorization_endpoint).toBe(
    data.issuer + "/api/oauth2/device_authorization",
  );
  const environment = page.getByRole("combobox", { name: /应用运行方式/ });
  const dialog = page.getByRole("dialog");
  for (const machine of [true, false]) {
    await environment.click();
    await page
      .getByRole("option", { name: machine ? /服务调用/ : /设备授权/ })
      .click();
    await page.getByRole("button", { name: "使用推荐配置创建客户端" }).click();
    await expect(dialog.locator("[name=redirect_uris]")).toHaveCount(0);
    await expect(dialog.locator("[name=scopes]")).toHaveValue(
      machine ? "" : "openid",
    );
    await expect(dialog.locator("[name=access_token_ttl]")).toHaveValue(
      machine ? "300" : "7200",
    );
    await dialog.getByRole("button", { name: "取消" }).click();
    await expect(dialog).toHaveCount(0);
  }
  upgraded = false;
  await page.reload();
  await expect(page.getByText(/当前服务端不支持设备/)).toBeVisible();
  await expect(
    page.locator("code").filter({ hasText: "device.py" }),
  ).toHaveCount(0);
  await environment.click();
  await expect(page.getByRole("option")).toHaveCount(2);
});
test("diagnostics select a workspace, isolate late results, and preserve legacy mode", async ({
  page,
}) => {
  let tenants: (typeof org)[] | undefined = [personal, org];
  const { promise: blocked, resolve: release } = Promise.withResolvers<void>();
  const { promise: nextPage, resolve: resume } = Promise.withResolvers<void>();
  await page.route("**/*", async (route) => {
    const req = route.request();
    if (!req.headers().accept?.includes("application/json"))
      return route.continue();
    const client = new URL(req.url()).searchParams.get("client") || "one";
    const view = {
      ...data,
      selected_client: client,
      diagnostic_tenants: tenants,
    };
    if (req.method() === "POST") {
      await blocked;
      const target = new URLSearchParams(req.postData()!).get("client_id");
      if (target === "one")
        return route.fulfill({ json: { redirect: "/sso/consent" } });
      return route.fulfill({
        json: {
          view: "IntegrationView",
          data: {
            ...view,
            selected_client: target,
            test_success: true,
            test_tenant_id: "team",
          },
        },
      });
    }
    if (client === "two") await nextPage;
    return route.fulfill({ json: { view: "IntegrationView", data: view } });
  });
  await page.goto(path);
  const choose = page.getByRole("combobox", { name: /诊断空间/ });
  const start = page.getByRole("button", { name: "开始测试登录" });
  await expect(start).toBeDisabled();
  await choose.click();
  await page.getByRole("option", { name: /Studio/ }).click();
  const started = page.waitForRequest((req) => req.method() === "POST");
  await start.click();
  expect(
    new URLSearchParams((await started).postData()!).get("tenant_id"),
  ).toBe("team");
  await page.getByRole("combobox", { name: "OAuth 客户端" }).click();
  const switching = page.waitForRequest((req) =>
    req.url().includes("client=two"),
  );
  await page.getByRole("option", { name: "two" }).click();
  await switching;
  const completed = page.waitForResponse(
    (response) => response.request().method() === "POST",
  );
  release();
  await (await completed).finished();
  resume();
  await expect(page).toHaveURL(/client=two/);
  await expect(start).toBeDisabled();
  await expect(choose).not.toContainText("Studio");
  await expect(page.getByText(/诊断成功/)).toHaveCount(0);
  tenants = [org];
  await page.reload();
  await expect(choose).toContainText("Studio");
  await start.click();
  await expect(page.getByText(/已验证空间/)).toContainText("Studio");
  tenants = [];
  await page.reload();
  await expect(page.getByRole("link", { name: "检查应用成员" })).toBeVisible();
  await expect(start).toHaveCount(0);
  tenants = undefined;
  await page.reload();
  await expect(page.getByText(/升级服务端/)).toBeVisible();
  await expect(choose).toHaveCount(0);
  const legacy = page.waitForRequest((req) => req.method() === "POST");
  await start.click();
  expect(new URLSearchParams((await legacy).postData()!).has("tenant_id")).toBe(
    false,
  );
});

test.beforeEach(async ({ page }) => {
  await page.route(
    /\/(account\/messages\/summary|dashboard\/pending-approvals)$/,
    (route) => route.fulfill({ json: { code: 0, data: { unread_count: 0 } } }),
  );
});

test("same-client refresh supersedes a pending diagnostic result", async ({
  page,
}) => {
  const { promise, resolve } = Promise.withResolvers<void>();
  let refreshed = false;
  await page.route(`**${path}`, async (route) => {
    const request = route.request();
    if (!request.headers().accept?.includes("application/json"))
      return route.continue();
    const posting = request.method() === "POST";
    if (posting) await promise;
    const view = {
      ...data,
      diagnostic_tenants: [posting || !refreshed ? personal : org],
      test_success: posting,
    };
    return route.fulfill({ json: { view: "IntegrationView", data: view } });
  });
  await page.goto(path);
  const start = page.getByRole("button", { name: "开始测试登录" });
  const started = page.waitForRequest((req) => req.method() === "POST");
  await start.click();
  await started;
  refreshed = true;
  await page.getByRole("button", { name: "刷新客户端列表" }).click();
  const workspace = page.getByRole("combobox", { name: /诊断空间/ });
  await expect(workspace).toContainText("Studio");
  const completed = page.waitForResponse(
    (res) => res.request().method() === "POST",
  );
  resolve();
  await (await completed).finished();
  await expect(workspace).toBeEnabled();
  await expect(workspace).toContainText("Studio");
  await expect(page.getByText(/诊断成功/)).toHaveCount(0);
});
test("refreshing the default client clears the previous diagnostic workspace", async ({
  page,
}) => {
  await page.setViewportSize({ width: 375, height: 780 });
  await page.addInitScript(() => localStorage.setItem("pero.lang", "en"));
  let selected = "one";
  let scope = "first-operator";
  const { promise: blocked, resolve: release } = Promise.withResolvers<void>();
  await page.route(`**${path}`, async (route) => {
    if (!route.request().headers().accept?.includes("application/json"))
      return route.continue();
    const posting = route.request().method() === "POST";
    const view = {
      ...data,
      layout: { ...data.layout, inbox_scope: scope },
      selected_client: posting ? "one" : selected,
      diagnostic_tenants: [personal, org],
    };
    if (posting) await blocked;
    return route.fulfill({ json: { view: "IntegrationView", data: view } });
  });
  await page.goto(path);
  const workspace = page.getByRole("combobox", {
    name: /Diagnostic workspace/,
  });
  await workspace.click();
  await page.getByRole("option", { name: /Studio/ }).click();
  const start = page.getByRole("button", { name: "Start test login" });
  const started = page.waitForRequest((req) => req.method() === "POST");
  await start.click();
  await started;
  selected = "two";
  await page.getByRole("button", { name: "Refresh client list" }).click();
  await expect(
    page.getByRole("combobox").filter({ hasText: "two" }),
  ).toBeVisible();
  await expect(workspace).not.toContainText("Studio");
  await expect(start).toBeDisabled();
  const response = page.waitForResponse(
    (res) => res.request().method() === "POST",
  );
  release();
  await (await response).finished();
  await workspace.click();
  await page.getByRole("option", { name: /Studio/ }).click();
  await expect(
    page.getByRole("combobox").filter({ hasText: "two" }),
  ).toBeVisible();
  // The new operator can see both workspaces and the same client. The old
  // selection must still be discarded, even when the username was reused.
  await expect(start).toBeEnabled();
  scope = "replacement-operator";
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  await expect(workspace).not.toContainText("Studio");
  await expect(start).toBeDisabled();
  expect(
    await page.evaluate(() => document.documentElement.scrollWidth),
  ).toBeLessThanOrEqual(375);
});
