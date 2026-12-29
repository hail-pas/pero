import { createServer as createHttpServer } from "node:http";
import type { AddressInfo } from "node:net";
import { createServer as createViteServer } from "vite";
import { test, expect, type Page } from "@playwright/test";
const layout = {
  user_name: "林知远",
  user_username: "lin",
  user_avatar_url: "",
  can_access_dashboard: true,
  admin_access: {
    super_admin: true,
    revision: 0,
    global_permissions: [],
    app_grants: {},
  },
};
const user = {
  id: "u1",
  username: "lin",
  nickname: "林知远",
  email: "lin@example.com",
  phone: "+8613800000000",
  status: "active",
  has_password: true,
  email_verified: true,
  phone_verified: false,
  created_at: "2026-10-20T12:00:00Z",
};
const app = {
  id: "app-1",
  name: "团队协作平台",
  code: "workspace",
  status: "active",
  description: "让工作更有条理",
  created_at: "2026-10-20T12:00:00Z",
};
async function mock(page: Page, responses: Record<string, unknown> = {}) {
  await page.route("**/*", async (route) => {
    const req = route.request(),
      url = new URL(req.url());
    if (!req.headers().accept?.includes("application/json"))
      return route.continue();
    if (req.method() === "POST")
      return route.fulfill({
        json: { code: 0, ...((responses[url.pathname] as object) || {}) },
      });
    const view =
      url.pathname === "/"
        ? "HomeView"
        : url.pathname === "/account/login"
          ? "AccountLoginView"
          : url.pathname === "/account/profile"
            ? "ProfileView"
            : url.pathname === "/account/security"
              ? "SecurityView"
              : url.pathname === "/account/change-password"
                ? "ChangePasswordView"
                : url.pathname === "/dashboard/users"
                  ? "UserListView"
                  : url.pathname === "/dashboard/providers"
                    ? "ProviderListView"
                    : url.pathname.endsWith("/new")
                      ? "AppFormView"
                      : url.pathname === "/dashboard/apps/app-1"
                        ? "AppDetailView"
                        : "AppListView";
    await route.fulfill({
      json: responses[url.pathname] || {
        view,
        data: {
          layout,
          enabled: false,
          required: false,
          pending: false,
          recovery: false,
          secret: "",
          qr: "",
          codes: [],
          redirect: "/account/profile",
          error: "",
          csrf_token: "csrf-test",
          user,
          has_password: true,
          apps: [app],
          users: [user],
          providers: [],
          page: 1,
          total_pages: 2,
          form: {},
          mode: "create",
          app,
          clients: [],
          invitation_domains: [],
        },
      },
    });
  });
}
test("home and all main navigation routes render without runtime errors", async ({
  page,
}) => {
  const errors: string[] = [];
  page.on("pageerror", (e) => errors.push(e.message));
  await mock(page);
  await page.goto("/");
  const favicon = page.locator('link[rel="icon"]');
  await expect(favicon).toHaveAttribute("type", "image/svg+xml");
  const brandLogo = page
    .getByRole("link", { name: /^pero\s*\.$/ })
    .locator("img");
  const assetUrl = (url: string) => {
    const { origin, pathname } = new URL(url);
    return origin + pathname;
  };
  expect(
    assetUrl(await brandLogo.evaluate((image: HTMLImageElement) => image.src)),
  ).toBe(
    assetUrl(await favicon.evaluate((link: HTMLLinkElement) => link.href)),
  );
  await expect
    .poll(() =>
      brandLogo.evaluate((image: HTMLImageElement) => image.naturalWidth),
    )
    .toBeGreaterThan(0);
  await expect(page.getByRole("heading", { name: /用户中心/ })).toBeVisible();
  const filing = page.getByRole("link", { name: "渝ICP备2025069387号-1" });
  await expect(filing).toBeVisible();
  await expect(filing).toHaveAttribute("href", "https://beian.miit.gov.cn");
  await expect(filing).toHaveAttribute("target", "_blank");
  await page.goto("/account/login");
  await expect(filing).toBeVisible();
  for (const [path, title] of [
    ["/account/profile", "个人资料"],
    ["/account/change-password", "账户安全"],
    ["/dashboard/apps", "应用管理"],
    ["/dashboard/users", "用户管理"],
    ["/dashboard/providers", "身份提供方管理"],
    ["/dashboard/apps/new", "新建应用"],
  ]) {
    await page.goto(path);
    await expect(
      page.getByRole("heading", { name: title, exact: true }),
    ).toBeVisible();
  }
  expect(errors).toEqual([]);
});
test("appearance follows the system, persists overrides and preserves form input", async ({
  page,
  context,
}) => {
  await mock(page);
  await page.addInitScript(() => {
    if (localStorage.getItem("pero.theme") === null)
      localStorage.setItem("pero.theme", "invalid");
    localStorage.setItem("mui-color-scheme-dark", "light");
  });
  await page.emulateMedia({ colorScheme: "dark" });
  await page.goto("/account/login");
  const canvas = page.locator("body");
  await expect(canvas).toHaveCSS("background-color", "rgb(19, 20, 31)");
  const username = page.getByRole("textbox", { name: "用户名", exact: true });
  await username.fill("member");

  const otherTab = await context.newPage();
  await mock(otherTab);
  await otherTab.emulateMedia({ colorScheme: "light" });
  await otherTab.goto("/");
  await expect(
    otherTab.getByRole("button", { name: "切换外观" }),
  ).toBeVisible();

  const appearance = page.getByRole("button", { name: "切换外观" });
  await appearance.press("Enter");
  await expect(
    page.getByRole("menuitemradio", { name: "跟随系统" }),
  ).toHaveAttribute("aria-checked", "true");
  await page.keyboard.press("ArrowDown");
  await expect(page.getByRole("menuitemradio", { name: "浅色" })).toBeFocused();
  await page.keyboard.press("Enter");
  await expect(canvas).toHaveCSS("background-color", "rgb(246, 247, 251)");
  await expect(username).toHaveValue("member");

  await appearance.click();
  await page.getByRole("menuitemradio", { name: "深色" }).click();
  await expect(otherTab.locator("html")).toHaveAttribute(
    "data-color-scheme",
    "dark",
  );
  await otherTab.goto("/account/profile");
  const avatar = otherTab.locator("main .MuiAvatar-root");
  await expect(avatar).toHaveCSS("background-color", "rgb(37, 38, 58)");
  await expect(avatar).toHaveCSS("color", "rgb(190, 175, 251)");

  await page.emulateMedia({ colorScheme: "light" });
  await page.reload();
  await expect(canvas).toHaveCSS("background-color", "rgb(19, 20, 31)");

  await appearance.click();
  await page.getByRole("menuitemradio", { name: "跟随系统" }).click();
  await expect(canvas).toHaveCSS("background-color", "rgb(246, 247, 251)");
  await expect(otherTab.locator("html")).toHaveAttribute(
    "data-color-scheme",
    "light",
  );
  await expect(avatar).toHaveCSS("background-color", "rgb(238, 235, 255)");
  await expect(avatar).toHaveCSS("color", "rgb(48, 34, 125)");
  await page.emulateMedia({ colorScheme: "dark" });
  await expect(canvas).toHaveCSS("background-color", "rgb(19, 20, 31)");
});
test("server search resets pagination and preserves filters", async ({
  page,
}) => {
  await mock(page);
  await page.goto("/dashboard/apps?page=2&status=active");
  const search = page.getByRole("searchbox", { name: "搜索应用名称或标识" });
  await search.fill("workspace");
  await search.press("Enter");
  await expect(page).toHaveURL(/status=active&q=workspace/);
  expect(new URL(page.url()).searchParams.has("page")).toBeFalsy();
  await expect(page.getByText("团队协作平台", { exact: true })).toBeVisible();
});
test("workspace switches replace the old page without fading or moving its cards", async ({
  page,
}) => {
  await page.setViewportSize({ width: 1440, height: 1000 });
  await page.emulateMedia({ reducedMotion: "no-preference" });
  await mock(page, {
    "/dashboard": {
      view: "AppListView",
      data: {
        layout,
        csrf_token: "csrf-test",
        apps: Array.from({ length: 12 }, (_, i) => ({
          ...app,
          id: `app-${i}`,
        })),
        page: 1,
        total_pages: 1,
      },
    },
  });
  await page.goto("/account/profile");
  await expect(
    page.getByRole("heading", { name: "个人资料", exact: true }),
  ).toBeVisible();
  // Sample painted frames: screenshots normally wait for CSS animations to finish.
  await page.evaluate(() => {
    let unstable = 0;
    Object.assign(window, { workspaceUnstableFrames: () => unstable });
    function sample() {
      for (const card of document.querySelectorAll("main .MuiCard-root")) {
        const style = getComputedStyle(card);
        if (style.opacity !== "1" || style.transform !== "none") {
          unstable++;
        }
      }
      requestAnimationFrame(sample);
    }
    requestAnimationFrame(sample);
  });
  for (const [workspace, title, previous] of [
    ["管理控制台", "应用管理", "个人资料"],
    ["返回个人中心", "个人资料", "应用管理"],
    ["管理控制台", "应用管理", "个人资料"],
  ]) {
    await page.getByRole("link", { name: workspace, exact: true }).click();
    await expect(
      page.getByRole("heading", { name: title, exact: true }),
    ).toBeVisible();
    await expect(
      page.getByRole("heading", { name: previous, exact: true }),
    ).toHaveCount(0);
  }
  expect(
    await page.evaluate(() =>
      (Reflect.get(window, "workspaceUnstableFrames") as () => number)(),
    ),
  ).toBe(0);
  await page.setViewportSize({ width: 1440, height: 600 });
  await page.getByRole("link", { name: "返回个人中心", exact: true }).click();
  await expect(
    page.getByRole("heading", { name: "个人资料", exact: true }),
  ).toBeVisible();
  await page.evaluate(() => window.scrollTo(0, document.body.scrollHeight));
  const previousScroll = await page.evaluate(() => window.scrollY);
  expect(previousScroll).toBeGreaterThan(0);
  await page.getByRole("link", { name: "管理控制台", exact: true }).click();
  await expect(page).toHaveURL(/\/dashboard$/);
  await expect.poll(() => page.evaluate(() => window.scrollY)).toBe(0);
  await page.goBack();
  await expect
    .poll(() => page.evaluate(() => window.scrollY))
    .toBe(previousScroll);
});
test("password mismatch is blocked before mutation", async ({ page }) => {
  await mock(page);
  await page.goto("/account/change-password");
  await page.locator('[name="old_password"]').fill("Current123!");
  await page.locator('[name="new_password"]').fill("New12345!");
  await page.locator('[name="confirm_password"]').fill("Other12345!");
  await page.getByRole("button", { name: "保存更改" }).click();
  await expect(
    page.getByRole("alert").filter({ hasText: "两次输入的密码不一致" }),
  ).toBeVisible();
});
test("contact change submits csrf and closes the dialog", async ({ page }) => {
  await mock(page);
  let finish!: () => void;
  const pending = new Promise<void>((resolve) => {
    finish = resolve;
  });
  await page.route("**/account/profile/change-email", async (route) => {
    await pending;
    await route.fulfill({ json: { code: 0 } });
  });
  await page.goto("/account/profile");
  await page.getByRole("button", { name: "更换邮箱" }).click();
  await page.getByLabel("新邮箱").fill("new@example.com");
  const submitted = page.waitForRequest(
    (r) =>
      r.url().endsWith("/account/profile/change-email") &&
      r.method() === "POST",
  );
  await page
    .getByRole("dialog")
    .getByRole("button", { name: "保存更改" })
    .click();
  const req = await submitted;
  expect(new URLSearchParams(req.postData()!).get("csrf_token")).toBe(
    "csrf-test",
  );
  expect(new URLSearchParams(req.postData()!).get("value")).toBe(
    "new@example.com",
  );
  await expect(
    page.getByRole("dialog").getByRole("button", { name: "取消" }),
  ).toBeDisabled();
  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog")).toBeVisible();
  finish();
  await expect(page.getByRole("dialog")).not.toBeVisible();
});

test("phone binding keeps the selected dial code separate from typed and pasted numbers", async ({
  page,
}) => {
  await mock(page, {
    "/account/profile": {
      view: "ProfileView",
      data: { layout, csrf_token: "csrf-test", user: { ...user, phone: "" } },
    },
  });
  await page.goto("/account/profile");
  await page.getByRole("button", { name: "绑定手机" }).click();
  const dialog = page.getByRole("dialog", { name: "绑定手机" });
  const dialCode = dialog.getByRole("combobox", { name: "区号" });
  const phone = dialog.getByRole("textbox", { name: /手机号/ });
  const save = dialog.getByRole("button", { name: "保存更改" });
  await expect(phone).toHaveAttribute("autocomplete", "tel-national");
  await page.context().grantPermissions(["clipboard-read", "clipboard-write"]);
  await page.evaluate(() => navigator.clipboard.writeText("+44"));
  await dialCode.press("ControlOrMeta+V");
  await page.getByRole("option", { name: "英国 +44" }).click();
  await expect(phone).toBeEmpty();
  await expect(phone).toBeFocused();

  await page.evaluate(() => navigator.clipboard.writeText("+47 412 34 567"));
  await phone.press("ControlOrMeta+V");
  await save.click();
  await expect(phone).toHaveAttribute("aria-invalid", "true");
  await expect(dialCode).toHaveValue("+44");

  for (const international of ["0044 7400 123456", "447400123456"]) {
    await phone.fill(international);
    await save.click();
    await expect(phone).toHaveAttribute("aria-invalid", "true");
  }

  await phone.press("ControlOrMeta+A");
  await page.evaluate(() => navigator.clipboard.writeText("07400 123-456"));
  await phone.press("ControlOrMeta+V");
  await expect(phone).toHaveValue("07400 123-456");
  await expect(dialCode).toHaveValue("+44");
  const submitted = page.waitForRequest(
    (request) =>
      request.method() === "POST" &&
      request.url().endsWith("/account/profile/change-phone"),
  );
  await save.click();
  expect(
    Object.fromEntries(new URLSearchParams((await submitted).postData()!)),
  ).toMatchObject({ value: "+447400123456", csrf_token: "csrf-test" });
  await expect(dialog).not.toBeVisible();
});
test("client creation displays generated secret once", async ({ page }) => {
  await mock(page, {
    "/dashboard/clients/new": { data: { secret: "test-once-only-secret" } },
  });
  await page.goto("/dashboard/apps/app-1");
  await page.getByRole("button", { name: "添加客户端" }).click();
  await page.locator('[name="identifier"]').fill("new-client");
  await page
    .locator('[name="redirect_uris"]')
    .fill("https://example.com/callback");
  await page
    .getByRole("dialog")
    .getByRole("button", { name: "保存更改" })
    .click();
  await expect(
    page.getByRole("dialog").getByText("请保存客户端密钥"),
  ).toBeVisible();
  await expect(page.getByLabel("客户端密钥", { exact: true })).toHaveValue(
    "test-once-only-secret",
  );
  await page.keyboard.press("Escape");
  await expect(page.getByLabel("客户端密钥", { exact: true })).toHaveValue(
    "test-once-only-secret",
  );
  await page.mouse.click(5, 5);
  await expect(page.getByLabel("客户端密钥", { exact: true })).toHaveValue(
    "test-once-only-secret",
  );
  await page.getByRole("button", { name: "已保存，关闭" }).click();
  await expect(page.getByRole("dialog")).not.toBeVisible();
});
test("passkey sign-in sits between password sign-in and registration", async ({
  page,
}) => {
  await page.emulateMedia({ reducedMotion: "reduce" });
  await mock(page, {
    "/account/login": {
      view: "AccountLoginView",
      data: { passkey_enabled: true, csrf_token: "csrf-test", providers: [] },
    },
  });
  await page.goto("/account/login");
  const login = page.getByRole("button", { name: "登录", exact: true });
  const passkey = page.getByRole("button", { name: "使用通行密钥登录" });
  const signup = page.getByRole("link", { name: "创建账户" });
  await expect(passkey).toBeEnabled();
  for (const width of [1440, 320]) {
    await page.setViewportSize({ width, height: 900 });
    // Avoid comparing button coordinates from different stages of the reflow.
    await page.evaluate(async () => {
      await document.fonts.ready;
      await new Promise((resolve) => requestAnimationFrame(resolve));
    });
    const [main, key, link] = await Promise.all([
      login.boundingBox(),
      passkey.boundingBox(),
      signup.boundingBox(),
    ]);
    expect(key!.y - main!.y - main!.height).toBe(12);
    expect(key!.width).toBe(main!.width);
    expect(key!.y + key!.height).toBeLessThanOrEqual(link!.y);
  }
});
test("phone login keeps its identifier separate and submits the full number", async ({
  page,
}) => {
  await mock(page);
  await page.goto("/account/login");
  const methods = page.getByRole("group", { name: "登录方式" });
  const username = page.getByRole("textbox", { name: /用户名/ });
  const phone = page.getByRole("textbox", { name: /手机号/ });
  const login = page.getByRole("button", { name: "登录", exact: true });
  await username.fill("lin");
  await page.getByLabel(/^密码/).fill("Test123!");
  await methods.getByRole("button", { name: "手机号" }).click();
  await expect(phone).toBeEmpty();
  await expect(phone).toHaveAttribute("autocomplete", "username");
  await expect(page.getByRole("combobox", { name: "区号" })).toHaveCount(0);
  await phone.pressSequentially("13800000000");
  await login.click();
  await expect(phone).toHaveAccessibleDescription("请输入有效的手机号");
  const invalidPhone = page
    .getByRole("alert")
    .filter({ hasText: "请输入有效的手机号" });
  await expect(invalidPhone).toBeVisible();
  await methods.getByRole("button", { name: "用户名" }).click();
  await expect(username).toHaveValue("lin");
  await expect(invalidPhone).toBeHidden();
  await methods.getByRole("button", { name: "手机号" }).click();
  await expect(phone).toHaveValue("13800000000");
  await expect(phone).not.toHaveAttribute("aria-invalid", "true");

  await page.context().grantPermissions(["clipboard-read", "clipboard-write"]);
  await page.evaluate(() => navigator.clipboard.writeText("+86 138-0000-0000"));
  await phone.press("ControlOrMeta+A");
  await phone.press("ControlOrMeta+V");
  await expect(phone).toHaveValue("+86 138-0000-0000");
  const submitted = page.waitForRequest(
    (request) =>
      request.method() === "POST" && request.url().endsWith("/account/login"),
  );
  await login.click();
  const form = new URLSearchParams((await submitted).postData()!);
  expect(Object.fromEntries(form)).toMatchObject({
    identifier_type: "phone",
    identifier: "+8613800000000",
    password: "Test123!",
  });
  expect(form.has("phone")).toBe(false);
});

test("login stays busy while loading the redirected profile", async ({
  page,
}) => {
  await mock(page);
  await page.route("**/account/login", (route) =>
    route.request().method() === "POST"
      ? route.fulfill({ json: { redirect: "/account/profile" } })
      : route.fallback(),
  );
  let release!: () => void;
  const waiting = new Promise<void>((resolve) => {
    release = resolve;
  });
  await page.route("**/account/profile", async (route) => {
    await waiting;
    await route.fallback();
  });
  await page.goto("/account/login");
  await page.locator('[name="identifier"]').fill("lin");
  await page.locator('[name="password"]').fill("Test123!");
  const submit = page.locator('button[type="submit"]');
  try {
    await submit.click();
    await expect(
      page.getByRole("progressbar", { name: "正在加载" }),
    ).toBeVisible();
    await expect(submit).toHaveText("正在提交…");
    await expect(submit).toBeDisabled();
  } finally {
    release();
  }
  await expect(page).toHaveURL(/\/account\/profile$/);
  await expect(page.getByRole("heading", { name: "个人资料" })).toBeVisible();
});

test("login can retry when the OAuth redirect leaves the document unchanged", async ({
  page,
}) => {
  const destination = "/oauth2/authorize/resume";
  await mock(page);
  await page.route("**/account/login", (route) =>
    route.request().method() === "POST"
      ? route.fulfill({ json: { redirect: destination } })
      : route.fallback(),
  );
  await page.route(`**${destination}`, (route) =>
    route.fulfill({ status: 204 }),
  );
  await page.goto("/account/login");
  await page.locator('[name="identifier"]').fill("lin");
  await page.locator('[name="password"]').fill("Test123!");
  const interrupted = page.waitForRequest(
    (request) =>
      request.url().endsWith(destination) && request.isNavigationRequest(),
  );
  await page.locator('button[type="submit"]').click({ noWaitAfter: true });
  await interrupted;
  // Read the current document because Playwright waits for a new one in locator assertions.
  await expect
    .poll(() =>
      page.evaluate(
        () =>
          document.querySelector<HTMLButtonElement>('button[type="submit"]')
            ?.disabled,
      ),
    )
    .toBe(false);
});

test("forbidden response has a clear recoverable state", async ({ page }) => {
  await mock(page, {
    "/dashboard/apps": { view: "ForbiddenView", data: { code: "forbidden" } },
  });
  await page.goto("/dashboard/apps");
  await expect(page.getByRole("alert")).toContainText(
    "没有此工作空间的管理权限",
  );
  await expect(
    page.getByRole("link", { name: "返回首页" }).first(),
  ).toBeVisible();
});
test("desktop icon rail keeps navigation usable independently of the mobile drawer", async ({
  page,
}) => {
  await mock(page);
  await page.goto("/account/profile");
  const navigation = page.getByRole("navigation", { name: "主导航" });
  const collapse = page.getByRole("button", { name: "折叠侧栏" });
  const expand = page.getByRole("button", { name: "展开侧栏" });
  const security = navigation.getByRole("link", { name: "账户安全" });
  const securityLabel = security.getByText("账户安全", { exact: true });
  await expect(navigation).toBeVisible();
  await collapse.press("Enter");
  await expect(expand).toHaveAttribute("aria-expanded", "false");
  await expect(security).toBeVisible();
  await expect(securityLabel).toBeHidden();
  await expect(page.getByRole("link", { name: "Pero", exact: true })).toHaveCSS(
    "height",
    "35px",
  );
  await expect
    .poll(async () => (await page.getByRole("banner").boundingBox())?.x)
    .toBe(64);
  await security.hover();
  await expect(page.getByRole("tooltip", { name: "账户安全" })).toBeVisible();
  await security.press("Enter");
  await expect(security).toHaveAttribute("aria-current", "page");

  await page.reload();
  await expect(expand).toBeVisible();
  await page.setViewportSize({ width: 390, height: 844 });
  await page.getByRole("button", { name: "打开导航" }).click();
  await expect(securityLabel).toBeVisible();
  await navigation.getByRole("link", { name: "个人资料" }).click();
  await expect(navigation).toBeHidden();

  await page.setViewportSize({ width: 1280, height: 800 });
  await expand.press("Enter");
  await expect(collapse).toHaveAttribute("aria-expanded", "true");
  await expect(securityLabel).toBeVisible();
});
test("profile panels share row and column edges as contact details grow", async ({
  page,
}) => {
  await mock(page, {
    "/account/profile": {
      view: "ProfileView",
      data: {
        layout,
        user: {
          ...user,
          pending_email_nonce: "pending",
          pending_email_value: "long-address-for-verification@example.test",
        },
      },
    },
  });
  await page.emulateMedia({ reducedMotion: "reduce" });
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto("/account/profile");
  const cards = page
    .locator("main section")
    .filter({ has: page.locator("h2") });
  await expect(cards).toHaveCount(4);
  const edges = () =>
    cards.evaluateAll((panels) =>
      panels.map((panel) => panel.getBoundingClientRect().toJSON()),
    );
  const [basic, contact, progress, security] = await edges();
  expect(basic.top).toBe(contact.top);
  expect(basic.bottom).toBe(contact.bottom);
  expect(progress.top).toBe(security.top);
  expect(progress.right).toBe(basic.right);
  expect(security.left).toBe(contact.left);
  expect(progress.top - basic.bottom).toBe(contact.left - basic.right);

  await page.setViewportSize({ width: 390, height: 844 });
  const stacked = await edges();
  for (const [index, card] of stacked.entries()) {
    expect(card.left).toBe(stacked[0].left);
    expect(card.right).toBe(stacked[0].right);
    if (index) expect(card.top).toBeGreaterThan(stacked[index - 1].bottom);
  }
});

test("expanded authenticator panel follows the login and recovery column", async ({
  page,
}) => {
  await mock(page, {
    "/account/security": {
      view: "SecurityView",
      data: {
        layout,
        enabled: true,
        required: true,
        codes: [],
        providers: [],
        readiness: { recovery_codes_remaining: 8 },
      },
    },
  });
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto("/account/security");
  const manage = page.getByRole("button", { name: "管理验证器" });
  await manage.click();
  await expect(manage).toHaveAttribute("aria-expanded", "true");
  const panels = page.locator(".panel-grid section").filter({
    has: page.getByRole("heading", {
      name: /^(登录与恢复|双重验证已启用)$/,
    }),
  });
  await expect(panels).toHaveCount(2);
  for (const width of [1440, 1024, 390]) {
    await page.setViewportSize({ width, height: 900 });
    await expect
      .poll(() =>
        panels.evaluateAll(([recovery, authenticator]) => {
          const above = recovery.getBoundingClientRect();
          const below = authenticator.getBoundingClientRect();
          return (
            below.left === above.left &&
            below.width === above.width &&
            below.top > above.bottom
          );
        }),
      )
      .toBe(true);
  }
});

test("mobile layout has accessible navigation without horizontal overflow", async ({
  page,
}) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await mock(page);
  await page.goto("/account/profile");
  await page.getByRole("button", { name: "打开导航" }).click();
  await expect(page.getByRole("navigation", { name: "主导航" })).toBeVisible();
  await expect(page.getByRole("link", { name: "账户安全" })).toBeVisible();
  await page.getByRole("link", { name: "账户安全" }).click();
  await expect(
    page.getByRole("heading", { name: "账户安全", exact: true }),
  ).toBeVisible();
  await page.getByRole("button", { name: "打开导航" }).click();
  await page.getByRole("link", { name: "管理控制台", exact: true }).click();
  await expect(page).toHaveURL(/\/dashboard$/);
  await expect(page.getByRole("navigation", { name: "主导航" })).toBeHidden();
  expect(
    await page.evaluate(
      () => document.documentElement.scrollWidth <= window.innerWidth,
    ),
  ).toBeTruthy();
});
test("visual review of desktop account and dashboard", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 1080 });
  await mock(page);
  await page.goto("/account/profile");
  await expect(page.getByRole("heading", { name: "个人资料" })).toBeVisible();
  await page.screenshot({
    path: "test-results/account.png",
    fullPage: true,
    animations: "disabled",
  });
  await page.goto("/dashboard/apps");
  await expect(page.getByRole("heading", { name: "应用管理" })).toBeVisible();
  await page.screenshot({
    path: "test-results/dashboard.png",
    fullPage: true,
    animations: "disabled",
  });
});

test("all remaining auth and recovery views render with their server context", async ({
  page,
}) => {
  await mock(page);
  const cases: [string, string, string, object][] = [
    [
      "/sso/register",
      "EnrollmentView",
      "账户注册",
      { mode: "self_service", status: "", app: null, sent: false },
    ],
    ["/sso/error?flow=ended", "EndSessionView", "你已安全退出", {}],
    ["/sso/forgot-password", "ForgotPasswordView", "找回密码", {}],
    [
      "/sso/reset-password?token=test",
      "ResetPasswordView",
      "设置新密码",
      { token: "test" },
    ],
    [
      "/sso/consent",
      "ConsentView",
      "授权应用访问",
      {
        request_token: "displayed-request-token",
        client_name: "团队协作平台",
        user_name: "林知远",
        scopes: ["openid", "profile", "email"],
      },
    ],
    [
      "/sso/social/link",
      "SocialLinkView",
      "关联已有账户",
      {
        nonce: "test-link",
        has_password: true,
        provider_name: "GitHub",
        account_email: "lin@example.com",
      },
    ],
    [
      "/sso/error?flow=logout",
      "ConfirmLogoutView",
      "确认退出登录",
      { session_id: "test-session", id_token_hint: "test-hint" },
    ],
    [
      "/account/profile/verify-contact?nonce=pending",
      "VerifyContactView",
      "验证联系方式",
      { nonce: "pending", masked_value: "l***@example.com", layout },
    ],
  ];
  for (const [path, view, title, extra] of cases) {
    await page.route(`**${path.split("?")[0]}*`, (route) => {
      if (route.request().headers().accept?.includes("application/json"))
        return route.fulfill({
          json: { view, data: { csrf_token: "csrf-test", ...extra } },
        });
      return route.fallback();
    });
    await page.goto(path);
    await expect(
      page.getByRole("heading", { name: title, exact: true }),
    ).toBeVisible();
    if (view === "EndSessionView") {
      const home = page.getByRole("link", { name: "返回首页", exact: true });
      await expect(home).toHaveCount(1);
      await expect(home).toHaveClass(/MuiButton-contained/);
    }
    if (view === "ConsentView") {
      const submitted = page.waitForRequest(
        (r) =>
          r.method() === "POST" && new URL(r.url()).pathname === "/sso/consent",
      );
      await page.getByRole("button", { name: "允许访问", exact: true }).click();
      const request = await submitted;
      expect(
        new URLSearchParams(request.postData()!).get("request_token"),
      ).toBe("displayed-request-token");
    }
  }
});
test("provider key activation addresses the key identifier and asks for confirmation", async ({
  page,
}) => {
  await page.setViewportSize({ width: 360, height: 800 });
  await mock(page, {
    "/dashboard/providers/provider-1": {
      view: "ProviderDetailView",
      data: {
        layout,
        csrf_token: "csrf-test",
        provider: {
          id: "provider-1",
          code: "local",
          name: "本地账户",
          kind: "local",
          enabled: true,
        },
        keys: [
          {
            id: "row-uuid",
            kid: "signing-2026",
            algorithm: "RS256",
            active: false,
            activate_at: "2026-12-01T00:00:00Z",
          },
        ],
      },
    },
  });
  await page.goto("/dashboard/providers/provider-1");
  expect(
    await page
      .getByRole("button", { name: "紧急撤销", exact: true })
      .evaluate(
        (button) =>
          button.getBoundingClientRect().right <=
          button.closest(".MuiCard-root")!.getBoundingClientRect().right,
      ),
  ).toBeTruthy();
  await page.getByRole("button", { name: "激活", exact: true }).click();
  await expect(page.getByRole("dialog")).toContainText("激活密钥");
  const submitted = page.waitForRequest(
    (r) =>
      r.url().endsWith("/keys/signing-2026/activate") && r.method() === "POST",
  );
  await page.getByRole("button", { name: "确认", exact: true }).click();
  await submitted;
});
test("disabling an application submits the target state", async ({ page }) => {
  await mock(page);
  await page.goto("/dashboard/apps/app-1");
  await page.getByRole("button", { name: "停用", exact: true }).click();
  const submitted = page.waitForRequest(
    (req) =>
      req.method() === "POST" &&
      new URL(req.url()).pathname === "/dashboard/apps/app-1/set-enabled",
  );
  await page
    .getByRole("dialog")
    .getByRole("button", { name: "确认", exact: true })
    .click();
  const form = new URLSearchParams((await submitted).postData() ?? "");
  expect(form.get("enabled")).toBe("false");
  expect(form.get("csrf_token")).toBe("csrf-test");
});
test("application list formats timestamps in the selected language", async ({
  page,
}) => {
  const timestamp = "2026-10-22T12:30:00Z";
  await mock(page, {
    "/dashboard/apps": {
      view: "AppListView",
      data: {
        layout,
        csrf_token: "csrf-test",
        apps: [{ ...app, created_at: timestamp }],
        page: 1,
        total_pages: 1,
      },
    },
  });
  await page.goto("/dashboard/apps");
  const dates = await page.evaluate(
    (value) =>
      ["zh-CN", "en"].map((locale) =>
        new Date(value).toLocaleString(locale, {
          dateStyle: "medium",
          timeStyle: "medium",
        }),
      ),
    timestamp,
  );
  await expect(
    page.getByRole("cell", { name: dates[0], exact: true }),
  ).toBeVisible();
  await page.getByRole("button", { name: "切换语言" }).click();
  await page.getByRole("menuitem", { name: /English/ }).click();
  await expect(
    page.getByRole("cell", { name: dates[1], exact: true }),
  ).toBeVisible();
  await expect(page.getByRole("link", { name: app.name })).toBeVisible();
});

test("language switch persists across navigation and reload without losing form edits", async ({
  page,
}) => {
  await mock(page);
  await page.goto("/account/profile");
  await page.locator('[name="nickname"]').fill("Unsubmitted edit");
  await page.getByRole("button", { name: "切换语言", exact: true }).click();
  await page.getByRole("menuitem", { name: /English/ }).click();
  await expect(
    page.getByRole("heading", { name: "Profile", exact: true }),
  ).toBeVisible();
  await expect(page.locator('[name="nickname"]')).toHaveValue(
    "Unsubmitted edit",
  );
  await expect(page.getByLabel("Nickname", { exact: true })).toBeVisible();
  await expect(page.locator("html")).toHaveAttribute("lang", "en");
  expect(await page.evaluate(() => localStorage.getItem("pero.lang"))).toBe(
    "en",
  );
  await page.goto("/dashboard/apps");
  await expect(
    page.getByRole("heading", { name: "Applications", exact: true }),
  ).toBeVisible();
  await page.reload();
  await expect(
    page.getByRole("heading", { name: "Applications", exact: true }),
  ).toBeVisible();
  await page
    .getByRole("button", { name: "Change language", exact: true })
    .click();
  await page.getByRole("menuitem", { name: /简体中文/ }).click();
  await expect(
    page.getByRole("heading", { name: "应用管理", exact: true }),
  ).toBeVisible();
  await expect(page.locator("html")).toHaveAttribute("lang", "zh-CN");
});
test("English forms, modals, validation and sign-in are fully localized", async ({
  page,
}) => {
  await page.addInitScript(() => localStorage.setItem("pero.lang", "en"));
  await mock(page);
  await page.goto("/account/profile");
  await page.getByRole("button", { name: "Change Email", exact: true }).click();
  await expect(page.getByRole("dialog")).toContainText("New Email");
  await page.getByRole("button", { name: "Cancel", exact: true }).click();
  await page.goto("/account/change-password");
  await page.locator('[name="old_password"]').fill("Current123!");
  await page.locator('[name="new_password"]').fill("New12345!");
  await page.locator('[name="confirm_password"]').fill("Other12345!");
  await page.getByRole("button", { name: "Save Changes", exact: true }).click();
  await expect(
    page.getByRole("alert").filter({ hasText: /match/ }),
  ).toBeVisible();
  await page.goto("/dashboard/apps/new");
  await expect(
    page.getByRole("textbox", { name: "App Name", exact: true }),
  ).toBeVisible();
  expect(await page.locator("main").innerText()).not.toMatch(/[\u3400-\u9fff]/);
  await page.goto("/account/login");
  await expect(
    page.getByRole("heading", { name: "Welcome back", exact: true }),
  ).toBeVisible();
  await expect(page.locator('[name="password"]')).toHaveAttribute(
    "autocomplete",
    "current-password",
  );
  // The registered filing number stays unchanged in either language.
  const bodyText = await page.locator("body").innerText();
  expect(bodyText.replace("渝ICP备2025069387号-1", "")).not.toMatch(
    /[\u3400-\u9fff]/,
  );
});

test("an open profile dialog updates its field labels and errors when another tab changes language", async ({
  page,
  context,
}) => {
  await mock(page);
  await page.route("**/account/profile/change-email", (route) =>
    route.fulfill({ status: 400, json: { error: "same_email" } }),
  );
  await page.goto("/account/profile");
  await page.getByRole("button", { name: "更换邮箱", exact: true }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByLabel("新邮箱").fill(user.email);
  await dialog.getByRole("button", { name: "保存更改" }).click();
  await expect(dialog.getByRole("alert")).toHaveText(
    "新邮箱不能与当前邮箱相同",
  );

  const otherTab = await context.newPage();
  await mock(otherTab);
  await otherTab.goto("/");
  await otherTab.getByRole("button", { name: "切换语言" }).click();
  await otherTab.getByRole("menuitem", { name: /English/ }).click();
  await expect(
    dialog.getByRole("heading", { name: "Change Email" }),
  ).toBeVisible();
  await expect(dialog.getByLabel("New Email")).toHaveValue(user.email);
  await expect(dialog.getByRole("alert")).toHaveText(
    "New email must be different from current email",
  );
  await expect
    .poll(
      async () =>
        (await context.cookies()).find((cookie) => cookie.name === "pero_lang")
          ?.value,
    )
    .toBe("en");
  await otherTab.close();
});
test("language is available on mobile and errors from the backend use the selected language", async ({
  page,
}) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await mock(page);
  await page.goto("/account/login");
  await page.getByRole("button", { name: "切换语言", exact: true }).click();
  await page.getByRole("menuitem", { name: /English/ }).click();
  await page.route("**/account/login", (route) =>
    route.request().method() === "POST"
      ? route.fulfill({ status: 400, json: { error: "invalid_credentials" } })
      : route.fallback(),
  );
  await page.locator('[name="identifier"]').fill("demo");
  await page.locator('[name="password"]').fill("Bad123!");
  await page
    .getByRole("button", { name: /Sign In|Log in|Login/, exact: true })
    .click();
  await expect(page.getByRole("alert")).not.toContainText("用户名");
  await expect(page.getByRole("alert")).toContainText(/password|credentials/i);
  expect(
    await page.evaluate(
      () => document.documentElement.scrollWidth <= innerWidth,
    ),
  ).toBeTruthy();
});

test("English visual review across account, dashboard and login", async ({
  page,
}) => {
  await page.addInitScript(() => localStorage.setItem("pero.lang", "en"));
  await page.setViewportSize({ width: 1440, height: 1000 });
  await mock(page);
  for (const [path, title, name] of [
    ["/account/profile", "Profile", "account-en"],
    ["/dashboard/apps", "Applications", "dashboard-en"],
    ["/account/login", "Welcome back", "login-en"],
  ]) {
    await page.goto(path);
    await expect(
      page.getByRole("heading", { name: title, exact: true }),
    ).toBeVisible();
    await page.screenshot({
      path: `test-results/${name}.png`,
      fullPage: true,
      animations: "disabled",
    });
  }
});

test("returning from registration preserves the login request contract", async ({
  page,
}) => {
  const authorizationRequestId = "00000000-0000-0000-0000-000000000123";
  await mock(page, {
    "/sso/register": {
      view: "EnrollmentView",
      data: {
        csrf_token: "csrf-test",
        mode: "self_service",
        status: "",
        app: null,
        sent: false,
      },
    },
    "/sso/login": {
      view: "LoginView",
      data: {
        csrf_token: "csrf-test",
        error: "",
        auth_request_id: authorizationRequestId,
        providers: [{ key: "google", name: "Google", icon: "google" }],
      },
    },
  });
  await page.goto("/sso/register");
  await page.getByRole("link", { name: "返回登录", exact: true }).click();
  await expect(
    page.getByRole("link", { name: "Google", exact: true }),
  ).toHaveAttribute(
    "href",
    `/sso/social/google/login?auth_request_id=${authorizationRequestId}`,
  );
  await page.locator('[name="identifier"]').fill("test-user");
  await page.locator('[name="password"]').fill("Password123!");
  const login = page.waitForRequest(
    (r) => r.method() === "POST" && new URL(r.url()).pathname === "/sso/login",
  );
  await page.getByRole("button", { name: "登录", exact: true }).click();
  const form = new URLSearchParams((await login).postData()!);
  expect(form.get("csrf_token")).toBe("csrf-test");
  expect(form.get("auth_request_id")).toBe(authorizationRequestId);
});

test("social login shows provider names and keeps wrapped links clickable", async ({
  page,
}) => {
  await page.setViewportSize({ width: 375, height: 812 });
  const responses = {
    "/account/login": {
      view: "AccountLoginView",
      data: {
        csrf_token: "csrf-test",
        error: "",
        redirect: "/account/profile",
        providers: [
          ...["Google", "GitHub", "GitLab", "Microsoft", "WeChat"].map(
            (name) => ({
              key: name.toLowerCase(),
              name,
              icon: name.toLowerCase(),
            }),
          ),
          { key: "employee", name: "Employee SSO", icon: "oidc" },
          { key: "partner", name: "Partner SSO", icon: "oauth2" },
          { key: "partners", name: "Microsoft Partners", icon: "microsoft" },
          { key: "company", name: "Company SSO", icon: "" },
          { key: "vendor", name: "Vendor SSO", icon: "unknown" },
        ],
      },
    },
  };
  await mock(page, responses);
  await page.goto("/account/login");
  const google = page.getByRole("link", { name: "Google", exact: true });
  const github = page.getByRole("link", { name: "GitHub", exact: true });
  await expect
    .poll(() =>
      google
        .locator("img")
        .evaluate((img: HTMLImageElement) => img.naturalWidth),
    )
    .toBeGreaterThan(0);
  await expect(google.getByText("Google", { exact: true })).toBeVisible();
  await expect(google).toHaveAttribute(
    "href",
    "/sso/social/google/login?redirect=%2Faccount%2Fprofile",
  );
  const defaultIcon = await page.evaluate(
    async (path) => (await import(path)).default as string,
    "/src/assets/provider-icons/default.svg?url",
  );
  for (const name of ["Company SSO", "Vendor SSO"]) {
    const provider = page.getByRole("link", { name, exact: true });
    await expect(provider.locator("img")).toHaveAttribute("src", defaultIcon);
    await expect(provider.getByText(name, { exact: true })).toBeVisible();
  }
  const microsoft = page.getByRole("link", { name: "Microsoft", exact: true });
  const partners = page.getByRole("link", { name: "Microsoft Partners" });
  await expect(microsoft.getByText("Microsoft")).toBeVisible();
  await expect(partners.getByText("Microsoft Partners")).toBeVisible();
  await expect(partners.locator("img")).toHaveAttribute(
    "src",
    (await microsoft.locator("img").getAttribute("src"))!,
  );
  const employeeSso = page.getByRole("link", {
    name: "Employee SSO",
    exact: true,
  });
  const partnerSso = page.getByRole("link", {
    name: "Partner SSO",
    exact: true,
  });
  await expect(employeeSso.getByText("Employee SSO")).toBeVisible();
  await expect(partnerSso.getByText("Partner SSO")).toBeVisible();
  expect((await partnerSso.boundingBox())!.y).toBeGreaterThan(
    (await google.boundingBox())!.y,
  );
  await page.getByRole("link", { name: "创建账户" }).focus();
  await page.keyboard.press("Tab");
  await expect(google).toBeFocused();
  await page.route(/\/sso\/social\/partner\/login\?/, (route) =>
    route.fulfill({ body: "Partner SSO" }),
  );
  await github.hover();
  await partnerSso.click();
  await expect(page).toHaveURL(
    "/sso/social/partner/login?redirect=%2Faccount%2Fprofile",
  );
});

for (const grant of ["authorization_code", ""]) {
  test(`editing a client preserves its identifier and grants (${grant || "none"})`, async ({
    page,
  }) => {
    await mock(page, {
      "/dashboard/apps/app-1": {
        view: "AppDetailView",
        data: {
          layout,
          csrf_token: "csrf-test",
          app,
          invitation_domains: [],
          clients: [
            {
              id: "client-1",
              identifier: "fixed-client",
              name: "Test client",
              type: "confidential",
              redirect_uris: ["https://example.com/callback"],
              post_logout_redirect_uris: [],
              scopes: ["openid"],
              grant_types: grant ? [grant] : [],
              require_pkce: true,
              access_token_ttl_seconds: 7200,
              refresh_token_ttl_seconds: 86400,
              id_token_ttl_seconds: 7200,
              status: "active",
            },
          ],
        },
      },
    });
    await page.goto("/dashboard/apps/app-1");
    await page.getByRole("button", { name: "编辑配置" }).click();
    await expect(
      page.getByRole("dialog").locator('[name="identifier"]'),
    ).toHaveCount(0);
    if (grant)
      await page.getByRole("checkbox", { name: "要求 PKCE" }).uncheck();
    const request = page.waitForRequest((req) => req.method() === "POST");
    await page
      .getByRole("dialog")
      .getByRole("button", { name: "保存更改" })
      .click();
    const form = new URLSearchParams((await request).postData()!);
    expect(form.has("identifier")).toBe(false);
    expect(form.get("grant_types")).toBe(grant);
    expect(form.get("require_pkce")).toBe(String(!grant));
    expect(form.get("csrf_token")).toBe("csrf-test");
    await expect(page.getByRole("dialog")).not.toBeVisible();
  });
}

test("malformed successful responses cannot report a saved profile", async ({
  page,
}) => {
  await mock(page);
  let validJson = false;
  await page.route("**/account/profile", (route) => {
    if (route.request().method() !== "POST") return route.fallback();
    return validJson
      ? route.fulfill({ json: {} })
      : route.fulfill({
          contentType: "text/html",
          body: "<html>Proxy login</html>",
        });
  });
  await page.goto("/account/profile");
  for (const json of [false, true]) {
    validJson = json;
    await page.getByRole("button", { name: "保存更改", exact: true }).click();
    await expect(page.getByRole("alert")).toContainText(
      "服务响应异常，请重试。",
    );
    await expect(page.getByText("操作已完成", { exact: true })).toHaveCount(0);
  }
});

test("navigation discards a previous page's secret dialog", async ({
  page,
}) => {
  await mock(page, {
    "/dashboard/clients/new": { data: { secret: "previous-page-secret" } },
  });
  await page.goto("/dashboard/apps");
  await page.getByText("团队协作平台", { exact: true }).click();
  await expect(page).toHaveURL(/\/dashboard\/apps\/app-1$/);
  await page.getByRole("button", { name: "添加客户端" }).click();
  await page.locator('[name="identifier"]').fill("new-client");
  await page
    .locator('[name="redirect_uris"]')
    .fill("https://example.com/callback");
  await page
    .getByRole("dialog")
    .getByRole("button", { name: "保存更改" })
    .click();
  await expect(page.getByLabel("客户端密钥", { exact: true })).toHaveValue(
    "previous-page-secret",
  );
  await page.goBack();
  await expect(
    page.getByRole("heading", { name: "应用管理", exact: true }),
  ).toBeVisible();
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expect(page.getByText("previous-page-secret")).toHaveCount(0);
});

test("social-only accounts are guided to set a password before linking", async ({
  page,
}) => {
  await mock(page, {
    "/sso/social/link": {
      view: "SocialLinkView",
      data: {
        csrf_token: "csrf-test",
        nonce: "social-only",
        has_password: false,
        provider_name: "GitHub",
        account_email: "lin@example.com",
      },
    },
  });
  await page.goto("/sso/social/link?nonce=social-only");
  await expect(
    page.getByText("此账户尚未设置密码。", { exact: false }),
  ).toBeVisible();
  await expect(page.getByLabel("已有账户密码")).toHaveCount(0);
  await expect(
    page.getByRole("link", { name: "登录原账户并设置密码" }),
  ).toHaveAttribute(
    "href",
    "/account/login?redirect=%2Faccount%2Fchange-password",
  );
});

test("social link confirmation uses the verified session after MFA", async ({
  page,
}) => {
  await mock(page, {
    "/sso/social/link": {
      view: "SocialLinkView",
      data: {
        csrf_token: "csrf-test",
        nonce: "pending-link",
        has_password: true,
        can_confirm: true,
        provider_name: "GitHub",
        account_email: "lin@example.com",
      },
    },
  });
  await page.route("**/sso/social/link", (route) =>
    route.request().method() === "POST"
      ? route.fulfill({ json: { redirect: "/account/profile" } })
      : route.fallback(),
  );
  await page.goto("/sso/social/link");
  await expect(page.getByLabel("已有账户密码")).toHaveCount(0);
  const confirmation = page.waitForRequest(
    (req) =>
      req.method() === "POST" &&
      new URL(req.url()).pathname === "/sso/social/link",
  );
  await page.getByRole("button", { name: "确认关联" }).click();
  const fields = new URLSearchParams((await confirmation).postData() ?? "");
  expect(Object.fromEntries(fields)).toEqual({
    nonce: "pending-link",
    csrf_token: "csrf-test",
  });
  await expect(page).toHaveURL("/account/profile");
});

test("security pages preserve confirmations, ownership contracts and event filters", async ({
  page,
}) => {
  const providerName = "WORKFORCEIDENTITYSSOPRODUCTIONUSWEST";
  const base = {
    layout,
    csrf_token: "csrf-test",
    page: 1,
    total_pages: 2,
    event_type: "",
  };
  const timestamp = "2026-10-23T08:00:00Z";
  await mock(page, {
    "/account/sessions": {
      view: "SessionListView",
      data: {
        ...base,
        rows: [
          {
            id: "session-1",
            ip: "127.0.0.1",
            user_agent: "Test browser",
            current: true,
            authentication_pending: false,
            created_at: timestamp,
            last_seen_at: timestamp,
            expires_at: timestamp,
          },
          {
            id: "session-pending",
            ip: "127.0.0.2",
            user_agent: "Unverified browser",
            current: false,
            authentication_pending: true,
            created_at: timestamp,
            last_seen_at: timestamp,
            expires_at: timestamp,
          },
        ],
      },
    },
    "/account/activity": {
      view: "ActivityListView",
      data: {
        ...base,
        rows: [
          {
            id: "event-1",
            username: "lin",
            event_type: "login_success",
            provider_name: "",
            ip: "127.0.0.1",
            user_agent: "Test browser",
            created_at: timestamp,
          },
        ],
      },
    },
    "/account/authorizations": {
      view: "AuthorizationListView",
      data: {
        ...base,
        rows: [
          {
            client_id: "client-1",
            app_id: "app-1",
            app_name: "团队协作平台",
            client_name: "Web",
            scopes: ["openid", "email"],
            granted_at: timestamp,
          },
        ],
      },
    },
    "/account/identities": {
      view: "IdentityListView",
      data: {
        ...base,
        error: "",
        has_password: true,
        rows: [
          {
            id: "identity-1",
            provider_name: "GitHub",
            provider_icon: "github",
            enabled: true,
            last_login_at: timestamp,
          },
        ],
        providers: [{ key: "oidc", name: providerName, icon: "oidc" }],
      },
    },
    "/dashboard/audit": {
      view: "AuditListView",
      data: {
        ...base,
        outcome: "",
        rows: [
          {
            id: "audit-1",
            actor_username: "lin",
            target: "/dashboard/users/user-1/reset-password",
            outcome: "success",
            http_status: 200,
            ip: "127.0.0.1",
            created_at: timestamp,
          },
        ],
      },
    },
  });
  await page.goto("/account/sessions");
  await expect(page.getByText("当前设备", { exact: true })).toBeVisible();
  await expect(page.getByText("待完成身份验证", { exact: true })).toBeVisible();
  await page.getByRole("button", { name: "退出其他设备", exact: true }).click();
  const revoke = page.waitForRequest(
    (request) =>
      request.method() === "POST" &&
      request.url().endsWith("/account/sessions/revoke"),
  );
  await page
    .getByRole("dialog")
    .getByRole("button", { name: "确认", exact: true })
    .click();
  const body = new URLSearchParams((await revoke).postData() || "");
  expect(body.get("scope")).toBe("others");
  expect(body.get("csrf_token")).toBe("csrf-test");
  await page.goto("/account/activity?page=2");
  await expect(page.getByText("登录成功", { exact: true })).toBeVisible();
  await page.getByLabel("事件类型").click();
  await page.getByRole("option", { name: "登录失败", exact: true }).click();
  await expect(page).toHaveURL(/event_type=login_failure/);
  expect(new URL(page.url()).searchParams.has("page")).toBe(false);
  await page.goto("/account/authorizations");
  await page.getByRole("button", { name: "撤销应用授权", exact: true }).click();
  await expect(page.getByRole("dialog")).toContainText("所有客户端");
  await page
    .getByRole("dialog")
    .getByRole("button", { name: "取消", exact: true })
    .click();
  await page.goto("/account/identities");
  const linkedIcon = page
    .getByRole("table", { name: "关联账号" })
    .getByRole("rowheader", { name: "GitHub" })
    .locator("img");
  await expect(linkedIcon).toHaveAttribute("src", /^data:image\/svg\+xml[,;]/);
  const bindProvider = page.getByRole("button", {
    name: providerName,
    exact: true,
  });
  const bindIcon = bindProvider.locator("img");
  await expect(bindIcon).toHaveAttribute("src", /^data:image\/svg\+xml[,;]/);
  expect(await bindIcon.getAttribute("src")).not.toBe(
    await linkedIcon.getAttribute("src"),
  );
  const viewport = page.viewportSize()!;
  await page.setViewportSize({ width: 375, height: 812 });
  expect(
    await bindProvider.evaluate(async (button) => {
      await document.fonts.ready;
      return button.scrollWidth <= button.clientWidth;
    }),
  ).toBeTruthy();
  await bindProvider.click();
  await expect(page.getByRole("dialog")).toContainText("绑定到当前账户");
  await page
    .getByRole("dialog")
    .getByRole("button", { name: "取消", exact: true })
    .click();
  await page.setViewportSize(viewport);
  await page.goto("/dashboard/audit");
  await expect(
    page.getByText("/dashboard/users/user-1/reset-password", { exact: true }),
  ).toBeVisible();
  await page.screenshot({ path: "test-results/audit.png", fullPage: true });
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto("/account/sessions");
  expect(
    await page.evaluate(
      () => document.documentElement.scrollWidth <= window.innerWidth,
    ),
  ).toBeTruthy();
});

test("MFA challenge offers recovery without exposing enrollment secrets", async ({
  page,
}) => {
  async function expectAlignedActions(backLabel: string, logoutLabel: string) {
    const back = page.getByRole("link", { name: backLabel, exact: true });
    const logout = page.getByRole("button", { name: logoutLabel, exact: true });
    await expect(back).toBeVisible();
    await expect(logout).toBeVisible();
    const [left, right] = await Promise.all([
      back.boundingBox(),
      logout.boundingBox(),
    ]);
    expect(right!.y).toBe(left!.y);
    expect(right!.height).toBe(left!.height);
  }
  await page.emulateMedia({ reducedMotion: "reduce" });
  await mock(page, {
    "/sso/mfa": {
      view: "SecurityView",
      data: {
        csrf_token: "csrf-test",
        enabled: true,
        required: false,
        pending: true,
        recovery: false,
        has_password: true,
        secret: "",
        qr: "",
        codes: [],
        redirect: "/account/profile",
        error: "invalid_mfa_code",
        mfa_verification: {
          mfa_only: true,
          token: "challenge",
          recovery_requires_login: false,
        },
        reauth_mfa_required: true,
        providers: [],
      },
    },
  });
  await page.goto("/sso/mfa");
  await expect(
    page.getByRole("button", { name: "使用恢复码", exact: true }),
  ).toBeVisible();
  await expect(page.getByLabel("验证器验证码")).toBeVisible();
  await expect(page.getByAltText("验证器二维码")).toHaveCount(0);
  await expectAlignedActions("返回个人中心", "退出登录");
  await page.evaluate(() => localStorage.setItem("pero.lang", "en"));
  await page.reload();
  await expect(
    page.getByText("The code is invalid or already used. Enter a new code.", {
      exact: true,
    }),
  ).toBeVisible();
  await page.setViewportSize({ width: 390, height: 844 });
  await expectAlignedActions("Back to Profile", "Sign Out");
  await page.setViewportSize({ width: 1280, height: 720 });
  await page.evaluate(() => localStorage.setItem("pero.lang", "zh-CN"));
  await page.reload();
  await page.screenshot({ path: "test-results/mfa.png", fullPage: true });
  let failSetup = true;
  await page.route("**/account/security", async (route) => {
    if (!route.request().headers().accept?.includes("application/json"))
      return route.continue();
    const setting = route.request().method() === "POST";
    if (setting && failSetup) {
      failSetup = false;
      return route.fulfill({
        status: 503,
        json: { error: "service_unavailable" },
      });
    }
    await route.fulfill({
      json: {
        view: "SecurityView",
        data: {
          layout,
          csrf_token: "csrf-test",
          enabled: false,
          required: false,
          pending: false,
          recovery: false,
          has_password: true,
          secret: setting ? "ENROLLMENT-KEY" : "",
          qr: "",
          codes: [],
          redirect: "/account/profile",
          error: "",
          providers: [],
        },
      },
    });
  });
  await page.goto("/account/security");
  await page.getByRole("button", { name: "开始设置", exact: true }).click();
  await expect(
    page.getByText("服务暂时不可用，请稍后再试", { exact: true }),
  ).toBeVisible();
  await page.getByRole("button", { name: "开始设置", exact: true }).click();
  await expect(page.getByAltText("验证器二维码")).toBeVisible();
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await page.route("**/account/reauth", async (route) => {
    if (!route.request().headers().accept?.includes("application/json"))
      return route.continue();
    await route.fulfill({
      json: {
        view: "SecurityView",
        data: {
          layout,
          csrf_token: "csrf-test",
          enabled: false,
          required: false,
          pending: false,
          recovery: false,
          has_password: false,
          secret: "",
          qr: "",
          codes: [],
          redirect: "/account/security",
          error: "",
          providers: [],
        },
      },
    });
  });
  await page.goto("/account/reauth");
  await expect(
    page.getByText(
      "请通过已验证联系方式设置本地密码，再登录完成身份验证。未配置恢复方式时，请联系管理员。",
      { exact: true },
    ),
  ).toBeVisible();
  await expect(
    page.getByRole("button", { name: "保存更改", exact: true }),
  ).toHaveCount(0);
});

test("notification operations filter records and confirm safe retries", async ({
  page,
}) => {
  const row = {
    id: "delivery-1",
    kind: "verify_contact",
    channel: "email",
    recipient: "***est",
    status: "retrying",
    attempts: 3,
    last_error: "http_error",
    http_status: 503,
    created_at: "2026-10-28T00:00:00Z",
    updated_at: "2026-10-28T00:01:00Z",
    can_retry: true,
  };
  await mock(page, {
    "/dashboard/notifications": {
      view: "NotificationListView",
      data: {
        layout,
        csrf_token: "csrf-test",
        enabled: true,
        summary: { pending: 1, overdue: 0, failing: 1 },
        rows: [
          row,
          { ...row, id: "delivery-2", status: "delivered", can_retry: false },
        ],
        logout_rows: [
          {
            ...row,
            id: "logout-1",
            identifier: "app-client",
            last_error: "signing_unavailable",
            can_retry: false,
          },
        ],
        sync_rows: [
          {
            ...row,
            id: "sync-1",
            identifier: "app-client",
            user_id: "u1",
            kind: "account.updated",
            last_error: "invalid_endpoint",
            can_retry: false,
          },
        ],
        page: 1,
        total_pages: 2,
      },
    },
  });
  await page.goto("/dashboard/notifications?page=2");
  await expect(
    page.getByRole("heading", { name: "通知投递", exact: true }),
  ).toBeVisible();
  await expect(page.getByText("发送服务拒绝请求 503").first()).toBeVisible();
  await expect(
    page.getByRole("button", { name: "立即重试", exact: true }).nth(1),
  ).toBeDisabled();
  await page.getByRole("combobox", { name: "投递状态" }).click();
  await page.getByRole("option", { name: "重试中", exact: true }).click();
  await expect(page).toHaveURL(/status=retrying/);
  expect(new URL(page.url()).searchParams.has("page")).toBeFalsy();
  await page
    .getByRole("button", { name: "立即重试", exact: true })
    .first()
    .click();
  const sent = page.waitForRequest(
    (req) =>
      req.method() === "POST" &&
      req.url().endsWith("/dashboard/notifications/delivery-1/retry"),
  );
  await page
    .getByRole("dialog")
    .getByRole("button", { name: "确认", exact: true })
    .click();
  expect((await sent).postData()).toContain("csrf_token=csrf-test");
  await expect(page.getByText("通知签名暂不可用")).toBeVisible();
  await expect(page.getByText("账户资料已更新")).toBeVisible();
  await page.getByRole("button", { name: "切换语言" }).click();
  await page.getByRole("menuitem", { name: /English/ }).click();
  await expect(
    page.getByText("Notification signing is unavailable"),
  ).toBeVisible();
  await expect(page.getByText("Account profile updated")).toBeVisible();
  await expect(page.getByText("Invalid notification endpoint")).toBeVisible();
});

test("admission pages preserve application policy and keep account closure out of applications", async ({
  page,
}) => {
  await mock(page, {
    "/dashboard/registration": {
      view: "EnrollmentAdminView",
      data: {
        layout,
        csrf_token: "csrf-test",
        app_name: "内部应用",
        policy: {
          id: "app-1",
          app_id: "app-1",
          mode: "self_service",
          domains: ["example.com"],
          approval_required: true,
          emergency_stop: false,
          version: 2,
        },
        inherited: false,
        can_invite: true,
        rows: [],
      },
    },
    "/account/applications": {
      view: "AdmissionView",
      data: {
        layout,
        csrf_token: "csrf-test",
        username: "lin",
        rows: [{ id: "app-1", name: "内部应用", status: "active" }],
      },
    },
  });
  await page.goto("/dashboard/registration?app=app-1");
  await expect(page.getByRole("heading", { level: 1 })).toHaveText(
    "应用注册与邀请（内部应用）",
  );
  await expect(
    page.getByRole("link", { name: "返回应用详情" }),
  ).toHaveAttribute("href", "/dashboard/apps/app-1");
  await expect(page.getByLabel("允许的邮箱域名")).toHaveValue("example.com");
  await expect(
    page.getByRole("checkbox", { name: "自助访问需要审批" }),
  ).toBeChecked();
  const saved = page.waitForRequest(
    (r) =>
      r.method() === "POST" &&
      new URL(r.url()).pathname === "/dashboard/registration",
  );
  await page.getByRole("button", { name: "保存更改", exact: true }).click();
  const values = new URLSearchParams((await saved).postData()!);
  expect(values.get("app")).toBe("app-1");
  expect(values.get("version")).toBe("2");
  expect(values.get("approval_required")).toBe("true");
  await page.goto("/account/applications");
  await expect(page.getByRole("button", { name: "退出应用" })).toBeVisible();
  await expect(page.getByText("注销账户", { exact: true })).toHaveCount(0);
});

test("account security requires the current username and explicit confirmation to close an account", async ({
  page,
}) => {
  await mock(page);
  await page.goto("/account/security");
  const panel = page.getByRole("region", { name: "注销账户" });
  const open = panel.getByRole("button", { name: "注销账户", exact: true });
  const input = panel.getByLabel("输入当前用户名确认");
  const submit = panel.getByRole("button", { name: "永久注销账户" });
  for (const width of [1440, 390]) {
    await page.setViewportSize({ width, height: 900 });
    await expect(open).toHaveAttribute("aria-expanded", "false");
    await expect(input).toBeHidden();
    await open.click();
    await expect(input).toHaveValue("");
    await expect(panel.getByText(/输入当前用户名 lin/)).toBeVisible();
    await expect(panel.getByRole("alert")).toContainText("此操作不可恢复");
    await expect(submit).toBeInViewport();
    expect(await panel.evaluate((el) => el.scrollWidth - el.clientWidth)).toBe(
      0,
    );
    await input.fill("林知远");
    await submit.click();
    await expect(input).toHaveAccessibleDescription("确认用户名不匹配。");
    await expect(page.getByRole("dialog")).toHaveCount(0);
    await panel.getByRole("button", { name: "取消" }).click();
  }
  await open.click();
  await input.fill("lin");
  await submit.click();
  const dialog = page.getByRole("dialog");
  await expect(
    dialog.getByText("确认删除个人资料并撤销全部访问资格？"),
  ).toBeVisible();
  const close = page.waitForRequest(
    (r) =>
      r.method() === "POST" && new URL(r.url()).pathname === "/account/close",
  );
  await dialog.getByRole("button", { name: "确认", exact: true }).click();
  const request = await close;
  const values = new URLSearchParams(request.postData()!);
  expect(values.get("confirmation")).toBe("lin");
  expect(values.get("csrf_token")).toBe("csrf-test");
  expect(request.headers()["x-pero-return-to"]).toBe("/account/security");
});

test("security notices, cards and footer actions keep their spacing and alignment", async ({
  page,
}) => {
  await mock(page, {
    "/account/security": {
      view: "SecurityView",
      data: {
        layout,
        csrf_token: "csrf-test",
        enabled: false,
        required: true,
        pending: true,
        recovery: false,
        codes: [],
        secret: "",
        qr: "",
        redirect: "/account/profile",
        error: "",
      },
    },
  });
  for (const width of [1440, 390]) {
    await page.setViewportSize({ width, height: 900 });
    await page.goto("/account/security");
    const notice = page.getByRole("alert");
    const card = page.locator("main .MuiCard-root");
    const setup = page.getByRole("button", { name: "开始设置", exact: true });
    await expect(setup).toBeVisible();
    await expect(page.getByText("注销账户", { exact: true })).toHaveCount(0);
    const n = (await notice.boundingBox())!;
    const c = (await card.boundingBox())!;
    expect(c.y - n.y - n.height).toBeGreaterThanOrEqual(20);
    expect(c.height).toBeLessThan(200);
    await expect(page.locator("aside")).toHaveCount(0);
    await expect(
      page.getByRole("link", { name: "返回个人中心", exact: true }),
    ).toHaveCount(0);
    await page.screenshot({
      path: `test-results/security-spacing-${width}.png`,
      fullPage: true,
    });
    const logout = (await page
      .getByRole("main")
      .getByRole("button", { name: "退出登录", exact: true })
      .boundingBox())!;
    expect(logout.width).toBeGreaterThan(0);
    expect(
      await page.evaluate(() => document.documentElement.scrollWidth),
    ).toBeLessThanOrEqual(width);
    await page.goto("/account/profile");
    await expect(
      page.getByRole("heading", { name: "个人资料", exact: true }),
    ).toBeVisible();
    const main = (await page.getByRole("main").boundingBox())!;
    const longFooter = (await page.locator("footer").boundingBox())!;
    expect(longFooter.y).toBeGreaterThanOrEqual(main.y + main.height - 1);
    await page.locator("footer").scrollIntoViewIfNeeded();
    await expect(page.locator("footer")).toBeVisible();
  }
});

test("HTTP login and MFA redirects commit the final route without an intermediate profile", async ({
  page,
}) => {
  await page.addInitScript(() => {
    const state = window as Window & { workspaceRendered?: boolean };
    new MutationObserver(() => {
      if (document.querySelector('[aria-label="切换工作空间"]'))
        state.workspaceRendered = true;
    }).observe(document, { childList: true, subtree: true });
  });
  await page.setViewportSize({ width: 1440, height: 1000 });
  const security = {
    view: "SecurityView",
    data: {
      layout,
      csrf_token: "csrf-test",
      enabled: false,
      required: true,
      pending: true,
      recovery: false,
      has_password: true,
      secret: "",
      qr: "",
      codes: [],
      redirect: "/account/profile",
      error: "",
      providers: [],
    },
  };
  // Browser routing does not intercept requests followed by an HTTP redirect.
  // Serve the final MFA response through a real backend and isolated Vite proxy.
  const backend = createHttpServer((_req, res) => {
    res.setHeader("Content-Type", "application/json");
    res.end(JSON.stringify(security));
  });
  await new Promise<void>((resolve) => backend.listen(0, "127.0.0.1", resolve));
  const previousOrigin = process.env.PERO_API_ORIGIN;
  process.env.PERO_API_ORIGIN = `http://127.0.0.1:${(backend.address() as AddressInfo).port}`;
  const vite = await createViteServer({
    server: { host: "127.0.0.1", port: 0, strictPort: true },
  });
  try {
    await vite.listen();
    const origin = `http://127.0.0.1:${(vite.httpServer!.address() as AddressInfo).port}`;
    await mock(page, { "/sso/mfa": security });
    await page.route("**/account/login", (route) =>
      route.request().method() === "POST"
        ? route.fulfill({ status: 303, headers: { Location: "/sso/mfa" } })
        : route.fallback(),
    );
    await page.goto(`${origin}/account/login`);
    await page.locator('[name="identifier"]').fill("lin");
    await page.locator('[name="password"]').fill("Password123!");
    await page.getByRole("button", { name: "登录", exact: true }).click();
    await expect(page).toHaveURL(/\/sso\/mfa$/);
    await expect(
      page.getByRole("heading", { name: "设置验证器", exact: true }),
    ).toBeVisible();
    await expect(
      page.getByRole("link", { name: "返回个人中心", exact: true }),
    ).toHaveCount(0);
    await expect(page.locator("aside")).toHaveCount(0);
    expect(
      await page.evaluate(
        () =>
          (window as Window & { workspaceRendered?: boolean })
            .workspaceRendered,
      ),
    ).toBeFalsy();
    await expect(
      page.getByRole("heading", { name: "个人资料", exact: true }),
    ).toHaveCount(0);
  } finally {
    await vite.close();
    await new Promise<void>((resolve, reject) =>
      backend.close((error) => (error ? reject(error) : resolve())),
    );
    if (previousOrigin === undefined) delete process.env.PERO_API_ORIGIN;
    else process.env.PERO_API_ORIGIN = previousOrigin;
  }
});

test("slow navigation and refresh preserve the current page and mounted workspace", async ({
  page,
}) => {
  await mock(page);
  await page.goto("/account/profile");
  const heading = page.getByRole("heading", { name: "个人资料", exact: true });
  await expect(heading).toBeVisible();
  await page.evaluate(() =>
    Object.assign(window, { originalMain: document.querySelector("main") }),
  );
  let release!: () => void;
  const pending = new Promise<void>((resolve) => {
    release = resolve;
  });
  await page.route("**/account/security", async (route) => {
    await pending;
    await route.fallback();
  });
  await page.locator('a[href="/account/security"]').first().click();
  await expect(
    page.getByRole("progressbar", { name: "正在加载", exact: true }),
  ).toBeVisible();
  await expect(heading).toBeVisible();
  await expect(page.locator(".MuiSkeleton-root")).toHaveCount(0);
  release();
  await expect(page).toHaveURL(/\/account\/security$/);
  await expect(
    page.getByRole("heading", { name: "启用双重验证", exact: true }),
  ).toBeVisible();
  expect(
    await page.evaluate(
      () =>
        document.querySelector("main") === Reflect.get(window, "originalMain"),
    ),
  ).toBe(true);
  await page.locator('a[href="/account/profile"]').first().click();
  await expect(heading).toBeVisible();
  let finishRefresh!: () => void;
  const refreshing = new Promise<void>((resolve) => {
    finishRefresh = resolve;
  });
  await page.route("**/account/profile", async (route) => {
    if (route.request().method() === "GET") await refreshing;
    await route.fallback();
  });
  await page.getByRole("button", { name: "保存更改", exact: true }).click();
  await expect(
    page.getByRole("progressbar", { name: "正在加载", exact: true }),
  ).toBeVisible();
  await expect(heading).toBeVisible();
  await expect(page.locator(".MuiSkeleton-root")).toHaveCount(0);
  finishRefresh();
  await expect(
    page.getByRole("button", { name: "保存更改", exact: true }),
  ).toBeEnabled();
  await expect(
    page.getByRole("progressbar", { name: "正在加载", exact: true }),
  ).toHaveCount(0);
});

test("login failures have one owner, preserve inputs and use refreshed CSRF on retry", async ({
  page,
}) => {
  await mock(page, {
    "/account/login": {
      view: "AccountLoginView",
      data: {
        csrf_token: "csrf-test",
        providers: [],
        error: "invalid_credentials",
      },
    },
  });
  let attempts = 0;
  await page.route("**/account/login", async (route) => {
    if (route.request().method() !== "POST") return route.fallback();
    attempts++;
    if (attempts === 1)
      return route.fulfill({
        json: {
          view: "AccountLoginView",
          data: {
            csrf_token: "csrf-refreshed",
            providers: [],
            error: "invalid_credentials",
          },
        },
      });
    expect(
      new URLSearchParams(route.request().postData()!).get("csrf_token"),
    ).toBe("csrf-refreshed");
    return route.fulfill({ json: { redirect: "/account/profile" } });
  });
  await page.goto("/account/login");
  await expect(page.getByRole("alert")).toHaveCount(1);
  await page.locator('[name="identifier"]').fill("lin");
  await expect(page.getByRole("alert")).toHaveCount(0);
  await page.locator('[name="password"]').fill("Wrong-password");
  await page.getByRole("button", { name: "登录", exact: true }).click();
  await expect(page.getByRole("alert")).toHaveCount(1);
  await expect(page.getByRole("alert")).toBeFocused();
  await expect(page.locator('[name="identifier"]')).toHaveValue("lin");
  await expect(page.locator('[name="password"]')).toHaveValue("Wrong-password");
  await page.getByRole("button", { name: "切换语言" }).click();
  await page.getByRole("menuitem", { name: /English/ }).click();
  await expect(page.getByRole("alert")).toHaveText("Invalid credentials");
  await expect(page.getByRole("menu")).toHaveCount(0);
  await expect(page.locator(".MuiMenu-root")).toHaveCount(0);
  await page.screenshot({
    path: "test-results/login-feedback.png",
    fullPage: true,
  });
  await page.getByRole("button", { name: "Sign In", exact: true }).click();
  await expect(page).toHaveURL(/account\/profile$/);
  await expect(page.getByRole("alert")).toHaveCount(0);
});

test("MFA view errors appear once and clear after editing", async ({
  page,
}) => {
  await page.setViewportSize({ width: 390, height: 600 });
  const data = {
    layout,
    csrf_token: "csrf-test",
    enabled: true,
    required: true,
    pending: true,
    recovery: false,
    codes: [],
    providers: [],
    error: "",
    redirect: "/account/profile",
    mfa_verification: {
      token: "challenge",
      mfa_only: true,
      recovery_requires_login: false,
    },
    reauth_mfa_required: true,
  };
  await mock(page, { "/sso/mfa": { view: "SecurityView", data } });
  let finish!: () => void;
  const pending = new Promise<void>((resolve) => {
    finish = resolve;
  });
  await page.route("**/sso/mfa", async (route) => {
    if (route.request().method() !== "POST") return route.fallback();
    await pending;
    return route.fulfill({
      json: {
        view: "SecurityView",
        data: { ...data, error: "invalid_mfa_code" },
      },
    });
  });
  await page.goto("/sso/mfa");
  await page.getByLabel("验证器验证码").fill("000000");
  await page.getByRole("button", { name: "验证并继续" }).click();
  await expect(
    page.getByRole("textbox", { name: "恢复码", exact: true }),
  ).toBeDisabled();
  await expect(
    page.getByRole("button", { name: "使用恢复码", exact: true }),
  ).toBeDisabled();
  await expect(
    page.getByRole("button", { name: "退出登录", exact: true }).last(),
  ).toBeDisabled();
  await page.evaluate(() => window.scrollTo(0, document.body.scrollHeight));
  finish();
  const errors = page
    .getByRole("alert")
    .filter({ hasText: "验证码无效或已使用" });
  await expect(errors).toHaveCount(1);
  await expect(errors).toBeFocused();
  await expect(errors).toBeInViewport();
  await expect(
    page.getByRole("textbox", { name: "恢复码", exact: true }),
  ).toBeEnabled();
  await page.getByLabel("验证器验证码").fill("123456");
  await expect(errors).toHaveCount(0);
});

test("network and malformed response failures are readable and recover on retry", async ({
  page,
}) => {
  await mock(page, {
    "/account/login": {
      view: "AccountLoginView",
      data: { csrf_token: "csrf-test", providers: [] },
    },
  });
  let attempts = 0;
  await page.route("**/account/login", async (route) => {
    if (route.request().method() !== "POST") return route.fallback();
    attempts++;
    if (attempts === 1) return route.abort("failed");
    if (attempts === 2)
      return route.fulfill({
        contentType: "application/json",
        body: "{invalid",
      });
    return route.fulfill({ json: { redirect: "/account/profile" } });
  });
  await page.goto("/account/login");
  await page.locator('[name="identifier"]').fill("lin");
  await page.locator('[name="password"]').fill("Test123!");
  await page.getByRole("button", { name: "登录", exact: true }).click();
  await expect(page.getByRole("alert")).toHaveText(
    "网络连接失败，请检查网络后重试。",
  );
  await page.getByRole("button", { name: "登录", exact: true }).click();
  await expect(page.getByRole("alert")).toHaveText("服务响应异常，请重试。");
  await page.getByRole("button", { name: "登录", exact: true }).click();
  await expect(page).toHaveURL(/account\/profile$/);
});

test("a business policy rejection keeps the editor and its input available", async ({
  page,
}) => {
  await mock(page, {
    "/dashboard/apps/new": {
      view: "AppFormView",
      data: {
        layout,
        mode: "create",
        form: {},
        csrf_token: "csrf-test",
        error: "code_exists",
      },
    },
  });
  let attempts = 0;
  await page.route("**/dashboard/apps/new", async (route) => {
    if (route.request().method() !== "POST") return route.fallback();
    if (++attempts > 1) return route.fulfill({ json: { code: 0 } });
    return route.fulfill({
      status: 403,
      json: { error: "registration_closed" },
    });
  });
  await page.goto("/dashboard/apps/new");
  await expect(page.getByRole("alert")).toHaveText("编码已存在");
  await page.locator('[name="code"]').fill("new-app");
  await page.locator('[name="name"]').fill("新应用");
  await page.getByRole("button", { name: "保存更改" }).click();
  await expect(page.getByRole("alert")).toHaveCount(1);
  await expect(page.getByRole("heading", { name: "新建应用" })).toBeVisible();
  await expect(page.locator('[name="code"]')).toHaveValue("new-app");
  await expect(page.getByRole("alert")).toHaveText(
    "此入口暂未开放注册，请联系管理员。",
  );
  await page.getByRole("button", { name: "保存更改" }).click();
  await expect(page).toHaveURL(/dashboard\/apps$/);
  await expect(page.getByRole("alert")).toHaveText("操作已完成");
  await page.getByText("团队协作平台", { exact: true }).click();
  await expect(page).toHaveURL(/dashboard\/apps\/app-1$/);
  await expect(page.getByRole("alert")).toHaveCount(0);
});

test("late forbidden mutations cannot replace a page after leaving and returning", async ({
  page,
}) => {
  await mock(page);
  let finish!: () => void;
  const responseReady = new Promise<void>((resolve) => {
    finish = resolve;
  });
  await page.route("**/dashboard/clients/new", async (route) => {
    await responseReady;
    await route.fulfill({ status: 403, json: { error: "forbidden" } });
  });
  await page.goto("/dashboard/apps");
  await page.getByText("团队协作平台", { exact: true }).click();
  await page.getByRole("button", { name: "添加客户端" }).click();
  await page.locator('[name="identifier"]').fill("new-client");
  await page
    .locator('[name="redirect_uris"]')
    .fill("https://example.com/callback");
  const requestStarted = page.waitForRequest((r) => r.method() === "POST");
  await page
    .getByRole("dialog")
    .getByRole("button", { name: "保存更改" })
    .click();
  await requestStarted;
  await page.goBack();
  await expect(
    page.getByRole("heading", { name: "应用管理", exact: true }),
  ).toBeVisible();
  await page.goForward();
  await expect(
    page.getByRole("heading", { name: "团队协作平台", exact: true }),
  ).toBeVisible();
  const completed = page.waitForResponse(
    (r) => r.request().method() === "POST",
  );
  finish();
  await completed;
  // Let the fetch promise and React state updates drain before checking the page.
  await page.evaluate(
    () =>
      new Promise((resolve) =>
        requestAnimationFrame(() => requestAnimationFrame(resolve)),
      ),
  );
  await expect(
    page.getByRole("heading", { name: "团队协作平台", exact: true }),
  ).toBeVisible();
  await expect(page.getByRole("dialog")).toHaveCount(0);
});

test("unusable reset links offer recovery instead of a password form", async ({
  page,
}) => {
  let error = "missing_token";
  await mock(page, {
    "/sso/forgot-password": {
      view: "ForgotPasswordView",
      data: { csrf_token: "csrf-test", error: "", success: false },
    },
  });
  await page.route("**/sso/reset-password*", (route) => {
    if (!route.request().headers().accept?.includes("application/json"))
      return route.fallback();
    return route.fulfill({
      json: {
        view: "ResetPasswordView",
        data: {
          csrf_token: "csrf-test",
          token: "reset-token",
          error,
          success: "",
        },
      },
    });
  });
  for (const code of ["missing_token", "invalid_token", "token_already_used"]) {
    error = code;
    await page.goto("/sso/reset-password?token=reset-token");
    await expect(page.locator("form")).toHaveCount(0);
    await expect(page.getByRole("alert")).toBeVisible();
    await expect(
      page.getByRole("link", { name: "重新申请重置链接" }),
    ).toHaveAttribute("href", "/sso/forgot-password");
  }
  // Policy errors remain editable; an expired token returned on submit does not.
  error = "password_mismatch";
  await page.goto("/sso/reset-password?token=reset-token");
  await page.locator('[name="new_password"]').fill("Test123!");
  await page.locator('[name="confirm_password"]').fill("Test123!");
  error = "invalid_token";
  await page.getByRole("button", { name: "保存新密码" }).click();
  await expect(page.locator("form")).toHaveCount(0);
  await expect(page.getByRole("alert")).toHaveText("重置链接无效或已过期");
  await page.getByRole("link", { name: "重新申请重置链接" }).click();
  await expect(page).toHaveURL(/\/sso\/forgot-password$/);
  await expect(
    page.getByRole("button", { name: "发送恢复通知" }),
  ).toBeVisible();
});

test("successful password reset removes the consumed-token form", async ({
  page,
}) => {
  await mock(page, {
    "/sso/reset-password": {
      view: "ResetPasswordView",
      data: {
        csrf_token: "csrf-test",
        token: "reset-token",
        error: "",
        success: "",
      },
    },
  });
  await page.route("**/sso/reset-password?token=reset-token", async (route) => {
    if (route.request().method() !== "POST") return route.fallback();
    return route.fulfill({
      json: {
        view: "ResetPasswordView",
        data: {
          csrf_token: "csrf-test",
          error: "",
          success: "password_reset_success",
        },
      },
    });
  });
  await page.goto("/sso/reset-password?token=reset-token");
  await page.locator('[name="new_password"]').fill("Test123!");
  await page.locator('[name="confirm_password"]').fill("Test123!");
  await page.getByRole("button", { name: "保存新密码" }).click();
  await expect(page.getByRole("alert")).toHaveText("密码已更新，请返回登录。");
  await expect(page.locator("form")).toHaveCount(0);
  await expect(page.getByRole("link", { name: "返回登录" })).toBeVisible();
});

for (const refreshFirst of [true, false]) {
  test(`an in-flight refresh cannot discard recovery codes: refresh first ${refreshFirst}`, async ({
    page,
  }) => {
    const data = {
      layout,
      csrf_token: "csrf-test",
      enabled: true,
      required: true,
      pending: false,
      recovery: false,
      secret: "",
      qr: "",
      codes: [],
      providers: [],
      error: "",
      redirect: "/account/profile",
    };
    await mock(page);
    let reads = 0;
    let releaseRefresh!: () => void;
    let releaseMutation!: () => void;
    const refreshing = new Promise<void>((resolve) => {
      releaseRefresh = resolve;
    });
    const mutating = new Promise<void>((resolve) => {
      releaseMutation = resolve;
    });
    await page.route("**/account/security", async (route) => {
      if (!route.request().headers().accept?.includes("application/json"))
        return route.fallback();
      if (route.request().method() === "POST") {
        await mutating;
        return route.fulfill({
          json: {
            view: "SecurityView",
            data: { ...data, codes: ["fresh-one-time-recovery-code"] },
          },
        });
      }
      if (++reads === 2) await refreshing;
      return route.fulfill({
        json: {
          view: "SecurityView",
          data: {
            ...data,
            layout: {
              ...layout,
              user_name: reads > 1 ? "refreshed-account" : layout.user_name,
            },
          },
        },
      });
    });
    await page.goto("/account/security");
    await page.getByRole("button", { name: "管理验证器" }).click();
    await page.getByLabel("验证器验证码").fill("123456");
    const refreshStarted = page.waitForRequest(
      (r) => r.method() === "GET" && r.url().endsWith("/account/security"),
    );
    await page.evaluate(() => window.dispatchEvent(new Event("focus")));
    await refreshStarted;
    const mutationStarted = page.waitForRequest((r) => r.method() === "POST");
    await page.getByRole("button", { name: "重新生成恢复码" }).click();
    await mutationStarted;
    const refreshCompleted = page.waitForResponse(
      (r) =>
        r.request().method() === "GET" && r.url().endsWith("/account/security"),
    );
    if (refreshFirst) {
      releaseRefresh();
      await expect(
        page.getByText("refreshed-account", { exact: true }).first(),
      ).toBeVisible();
      await page.evaluate(() => window.dispatchEvent(new Event("focus")));
      releaseMutation();
    } else {
      releaseMutation();
      await expect(
        page.getByText("fresh-one-time-recovery-code", { exact: true }),
      ).toBeVisible();
      releaseRefresh();
    }
    await (await refreshCompleted).finished();
    await page.evaluate(
      () =>
        new Promise((resolve) =>
          requestAnimationFrame(() => requestAnimationFrame(resolve)),
        ),
    );
    await expect(
      page.getByText("fresh-one-time-recovery-code", { exact: true }),
    ).toBeVisible();
    expect(reads).toBe(2);
  });
}

test("expired MFA setup accepts the server state and allows restarting", async ({
  page,
}) => {
  const data = {
    layout,
    csrf_token: "csrf-test",
    enabled: false,
    required: false,
    pending: false,
    recovery: false,
    secret: "expired-setup-secret",
    qr: "",
    codes: [],
    providers: [],
    error: "",
    redirect: "/account/profile",
  };
  await mock(page, { "/account/security": { view: "SecurityView", data } });
  await page.route("**/account/security", async (route) => {
    if (route.request().method() !== "POST") return route.fallback();
    const action = new URLSearchParams(route.request().postData()!).get(
      "action",
    );
    return route.fulfill({
      json: {
        view: "SecurityView",
        data: {
          ...data,
          secret: action === "setup" ? "fresh-setup-secret" : "",
          error: action === "setup" ? "" : "invalid_request",
        },
      },
    });
  });
  await page.goto("/account/security");
  await page.getByLabel("验证器验证码").fill("123456");
  await page.getByRole("button", { name: "启用双重验证" }).click();
  await expect(page.getByRole("alert")).toHaveCount(1);
  await expect(
    page.getByText("expired-setup-secret", { exact: true }),
  ).toHaveCount(0);
  await page.getByRole("button", { name: "开始设置" }).click();
  await expect(
    page.getByText("fresh-setup-secret", { exact: true }),
  ).toBeVisible();
  await expect(page.getByRole("alert")).toHaveCount(0);
});

test("admin workspace MFA can restart an expired challenge", async ({
  page,
}) => {
  const destination = "/dashboard/apps?status=active";
  const challenge = `/sso/mfa?${new URLSearchParams({ redirect: destination })}`;
  await mock(page, { "/dashboard": { redirect: challenge } });
  let issued = 0;
  await page.route("**/sso/mfa**", async (route) => {
    const request = route.request();
    if (!request.headers().accept?.includes("application/json"))
      return route.fallback();
    const submitted = request.method() === "POST";
    if (submitted) {
      const form = new URLSearchParams(request.postData() ?? "");
      expect(form.get("mfa_challenge")).toBe(`challenge-${issued}`);
      expect(form.get("redirect")).toBe(destination);
      if (issued === 2)
        return route.fulfill({ json: { redirect: destination } });
    } else {
      issued++;
    }
    await route.fulfill({
      json: {
        view: "SecurityView",
        data: {
          csrf_token: "csrf-test",
          enabled: true,
          required: true,
          pending: true,
          recovery: false,
          secret: "",
          codes: [],
          redirect: destination,
          error: submitted ? "mfa_challenge_expired" : "",
          mfa_verification: submitted
            ? undefined
            : {
                token: `challenge-${issued}`,
                mfa_only: true,
                recovery_requires_login: true,
              },
          reauth_mfa_required: true,
        },
      },
    });
  });
  await page.goto("/account/profile");
  await page.getByRole("link", { name: "管理控制台", exact: true }).click();
  await expect(page.getByText("完成双重验证后继续。")).toBeVisible();
  const code = page.getByLabel("验证器验证码");
  const verify = page.getByRole("button", { name: "验证并继续" });
  await code.fill("123456");
  await verify.click();
  await expect(page.getByText("验证已超时，请重新发起验证。")).toBeVisible();
  await expect(code).toBeHidden();
  await page.getByRole("link", { name: "重新发起验证" }).click();
  await code.fill("654321");
  await verify.click();
  await expect(page).toHaveURL(destination);
});

test("reauthentication with only stale MFA asks for the authenticator code", async ({
  page,
}) => {
  const redirect = "/account/profile";
  await mock(page, {
    "/account/reauth": {
      view: "SecurityView",
      data: {
        layout,
        csrf_token: "csrf-test",
        enabled: true,
        pending: false,
        has_password: true,
        codes: [],
        redirect,
        mfa_verification: {
          token: "challenge",
          mfa_only: true,
          recovery_requires_login: false,
        },
        reauth_mfa_required: true,
      },
    },
  });
  await page.route("**/account/reauth", async (route) => {
    if (route.request().method() !== "POST") return route.fallback();
    const form = new URLSearchParams(route.request().postData() ?? "");
    expect(form.get("mfa_challenge")).toBe("challenge");
    expect(form.has("password")).toBe(false);
    await route.fulfill({ json: { redirect } });
  });
  await page.goto("/account/reauth");
  await expect(page.getByLabel("当前密码")).toBeHidden();
  const loginUrl = new URL(
    (await page
      .getByRole("link", { name: "登录后使用恢复码" })
      .getAttribute("href"))!,
    page.url(),
  );
  expect(loginUrl.pathname).toBe("/account/login");
  expect(loginUrl.searchParams.get("force")).toBe("1");
  expect(loginUrl.searchParams.get("mfa_recovery")).toBe("1");
  const recoveryUrl = new URL(loginUrl.searchParams.get("redirect")!, loginUrl);
  expect(recoveryUrl.pathname).toBe("/sso/mfa");
  expect(recoveryUrl.searchParams.get("redirect")).toBe(redirect);
  await page.getByLabel("验证器验证码").fill("123456");
  await page.getByRole("button", { name: "验证并继续" }).click();
  await expect(page).toHaveURL(redirect);
});

test("OIDC reauthentication uses the provider icon and submits independently of the password form", async ({
  page,
}) => {
  const redirect = "/account/profile";
  await mock(page, {
    "/account/reauth": {
      view: "SecurityView",
      data: {
        layout,
        csrf_token: "csrf-test",
        has_password: true,
        providers: [
          { key: "work", name: "Deloitte", icon: "oidc" },
          { key: "other", name: "Partner", icon: "" },
        ],
        codes: [],
        redirect,
        mfa_verification: { token: "challenge", mfa_only: false },
        reauth_mfa_required: true,
      },
    },
  });
  await page.route("**/account/reauth/work", (route) =>
    route.fulfill({ status: 400, json: { error: "provider_error" } }),
  );
  await page.goto("/account/reauth");
  const password = page.getByRole("region", { name: "密码验证" });
  const oidc = page.getByRole("region", { name: "OIDC 账号验证" });
  const work = oidc.getByRole("button", { name: "Deloitte" });
  await expect(page.getByText("或", { exact: true })).toBeVisible();
  for (const [name, icon] of [
    ["Deloitte", "oidc"],
    ["Partner", "default"],
  ]) {
    const src = await page.evaluate(
      async (path) => (await import(path)).default as string,
      `/src/assets/provider-icons/${icon}.svg?url`,
    );
    await expect(
      oidc.getByRole("button", { name }).locator("img"),
    ).toHaveAttribute("src", src);
  }
  for (const width of [1440, 390]) {
    await page.setViewportSize({ width, height: 900 });
    const submit = await password
      .getByRole("button", { name: "验证并继续" })
      .boundingBox();
    expect(await work.boundingBox()).toMatchObject({
      x: submit!.x,
      width: submit!.width,
      height: submit!.height,
    });
  }
  await password.getByLabel("当前密码").fill("local-only");
  const request = page.waitForRequest("**/account/reauth/work");
  await work.click();
  expect(
    Object.fromEntries(new URLSearchParams((await request).postData()!)),
  ).toEqual({
    csrf_token: "csrf-test",
    redirect,
  });
  await expect(oidc.getByRole("alert")).toContainText("第三方授权未完成");
  await expect(password.getByRole("alert")).toHaveCount(0);
  await expect(password.getByLabel("当前密码")).toHaveValue("local-only");
});

test("reauthentication submits the same challenge with the password and OTP", async ({
  page,
}) => {
  const redirect = "/account/profile";
  await mock(page, {
    "/account/reauth": {
      view: "SecurityView",
      data: {
        layout,
        csrf_token: "csrf-test",
        enabled: true,
        pending: false,
        has_password: true,
        providers: [],
        codes: [],
        redirect,
        mfa_verification: {
          token: "challenge",
          mfa_only: false,
          recovery_requires_login: true,
        },
        reauth_mfa_required: true,
      },
    },
  });
  await page.route("**/account/reauth", async (route) => {
    if (route.request().method() !== "POST") return route.fallback();
    const form = new URLSearchParams(route.request().postData() ?? "");
    expect(form.get("action")).toBe("reauth");
    expect(form.get("mfa_challenge")).toBe("challenge");
    expect(form.get("password")).toBe("Password123!");
    expect(form.get("code")).toBe("123456");
    await route.fulfill({ json: { redirect } });
  });
  await page.goto("/account/reauth");
  await page.getByLabel("当前密码").fill("Password123!");
  await page.getByLabel("验证器验证码").fill("123456");
  await page.getByRole("button", { name: "验证并继续" }).click();
  await expect(page).toHaveURL(redirect);
});

test("first administrator enrollment can refresh expired proof and resume its destination", async ({
  page,
}) => {
  const destination = "/dashboard/apps?status=active";
  const challenge = `/sso/mfa?${new URLSearchParams({ redirect: destination })}`;
  const data = {
    layout,
    csrf_token: "csrf-test",
    enabled: false,
    required: true,
    pending: true,
    recovery: false,
    has_password: true,
    secret: "",
    qr: "",
    codes: [],
    providers: [],
    error: "",
    redirect: destination,
  };
  let fresh = false;
  await mock(page, { "/sso/mfa": { view: "SecurityView", data } });
  await page.route("**/sso/mfa**", async (route) => {
    if (route.request().method() !== "POST") return route.fallback();
    await route.fulfill({
      json: {
        view: "SecurityView",
        data: {
          ...data,
          error: fresh ? "" : "reauth_required",
          secret: fresh ? "fresh-enrollment-secret" : "",
        },
      },
    });
  });
  await page.route("**/account/reauth**", async (route) => {
    if (!route.request().headers().accept?.includes("application/json"))
      return route.fallback();
    const target =
      new URL(route.request().url()).searchParams.get("redirect") || challenge;
    if (route.request().method() === "POST") {
      fresh = true;
      await route.fulfill({ json: { redirect: target } });
    } else {
      await route.fulfill({
        json: { view: "SecurityView", data: { ...data, redirect: target } },
      });
    }
  });
  await page.goto(challenge);
  await page.getByRole("button", { name: "开始设置" }).click();
  await page.getByRole("link", { name: "重新验证身份", exact: true }).click();
  await expect(page).toHaveURL(/\/account\/reauth\?/);
  expect(new URL(page.url()).searchParams.get("redirect")).toBe(challenge);
  await page.locator('[name="password"]').fill("Password123!");
  await page.getByRole("button", { name: "验证并继续", exact: true }).click();
  await expect(page).toHaveURL(new RegExp("/sso/mfa\\?"));
  expect(new URL(page.url()).searchParams.get("redirect")).toBe(destination);
  await page.getByRole("button", { name: "开始设置" }).click();
  await expect(
    page.getByText("fresh-enrollment-secret", { exact: true }),
  ).toBeVisible();
  await expect(page.getByRole("button", { name: "账户菜单" })).toHaveCount(0);
});

test("recovery retries clear previous success before reporting a new failure", async ({
  page,
}) => {
  await mock(page, {
    "/sso/forgot-password": {
      view: "ForgotPasswordView",
      data: { csrf_token: "csrf-test", error: "", success: false },
    },
  });
  let attempts = 0;
  await page.route("**/sso/forgot-password", async (route) => {
    const request = route.request();
    if (request.method() !== "POST") return route.fallback();
    const form = new URLSearchParams(request.postData()!);
    expect(form.get("identifier_type")).toBe("email");
    if (++attempts === 1)
      return route.fulfill({
        json: {
          view: "ForgotPasswordView",
          data: { csrf_token: "csrf-test", error: "", success: true },
        },
      });
    return route.abort("failed");
  });
  await page.goto("/sso/forgot-password");
  await page.getByRole("textbox", { name: "邮箱" }).fill("lin@example.com");
  await page.getByRole("button", { name: "发送恢复通知" }).click();
  await expect(
    page.getByText("如果账户可恢复，你将收到重置密码的通知。", { exact: true }),
  ).toBeVisible();
  await page.getByRole("button", { name: "发送恢复通知" }).click();
  await expect(
    page.getByText("网络连接失败，请检查网络后重试。", { exact: true }),
  ).toBeVisible();
  await expect(
    page.getByText("如果账户可恢复，你将收到重置密码的通知。", { exact: true }),
  ).toHaveCount(0);
});

test("phone recovery validates the number and permits retry after a server rejection", async ({
  page,
}) => {
  const data = { csrf_token: "csrf-test", error: "", success: false };
  await mock(page, {
    "/sso/forgot-password": {
      view: "ForgotPasswordView",
      data,
    },
  });
  const identifiers: (string | null)[] = [];
  await page.route("**/sso/forgot-password", async (route) => {
    const request = route.request();
    if (request.method() !== "POST") return route.fallback();
    const form = new URLSearchParams(request.postData()!);
    expect(form.get("identifier_type")).toBe("phone");
    const identifier = form.get("identifier");
    identifiers.push(identifier);
    const success = identifier === "+447400123456";
    await route.fulfill({
      json: {
        view: "ForgotPasswordView",
        data: { ...data, success, error: success ? "" : "phone_invalid" },
      },
    });
  });
  await page.goto("/sso/forgot-password");
  const methods = page.getByRole("group", { name: "恢复方式" });
  await methods.getByRole("button", { name: "手机号" }).click();
  const phone = page.getByRole("textbox", { name: /手机号/ });
  const send = page.getByRole("button", { name: "发送恢复通知" });
  await phone.fill("+442079460958");
  await send.click();
  await expect(phone).toHaveAttribute("aria-invalid", "true");
  expect(identifiers).toEqual([]);
  await phone.fill("+86 138 0000 0000");
  await send.click();
  await expect.poll(() => identifiers).toEqual(["+8613800000000"]);
  const invalidPhone = page.getByText("请输入有效的手机号", { exact: true });
  await expect(invalidPhone).toBeVisible();
  await methods.getByRole("button", { name: "邮箱" }).click();
  await expect(invalidPhone).toBeHidden();
  await methods.getByRole("button", { name: "手机号" }).click();
  await expect(phone).toHaveValue("+86 138 0000 0000");
  await expect(invalidPhone).toBeHidden();
  await phone.fill("+447400123456");
  await send.click();
  const success = page.getByText("如果账户可恢复，你将收到重置密码的通知。", {
    exact: true,
  });
  await expect(success).toBeVisible();
  expect(identifiers).toEqual(["+8613800000000", "+447400123456"]);
  await methods.getByRole("button", { name: "邮箱" }).click();
  await expect(success).toBeHidden();
});

test("consent errors from a previous action do not duplicate the next form error", async ({
  page,
}) => {
  await mock(page, {
    "/sso/consent": {
      view: "ConsentView",
      data: {
        csrf_token: "csrf-test",
        request_token: "request-test",
        first_login: true,
        app_name: "团队笔记",
        client_name: "示例应用",
        user_name: "lin",
        scopes: ["openid", "tenant.manage"],
      },
    },
  });
  await page.route("**/sso/consent", async (route) => {
    if (route.request().method() !== "POST") return route.fallback();
    return route.abort("failed");
  });
  await page.goto("/sso/consent");
  await expect(page.getByText(/开通「团队笔记」/)).toBeVisible();
  await expect(page.getByText("代表你管理组织和成员")).toBeVisible();
  await page.getByRole("button", { name: "拒绝授权" }).click();
  const errors = page.getByRole("alert").filter({ hasText: "网络连接失败" });
  await expect(errors).toHaveCount(1);
  await page.getByRole("button", { name: "开通并同意" }).click();
  await expect(page.locator("form").getByRole("alert")).toHaveCount(1);
  await expect(errors).toHaveCount(1);
});
