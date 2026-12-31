import { expect, test } from "@playwright/test";
import { execFileSync } from "node:child_process";
import { join } from "node:path";

// Vite's development module graph does not exercise the production chunk groups.
test("cold page loads only fetch the expected production features", async ({
  page,
}, info) => {
  const dist = info.outputPath("dist");
  execFileSync("pnpm", ["exec", "vite", "build", "--outDir", dist], {
    env: { ...process.env, NODE_ENV: "production" },
  });
  const account = {
    layout: {
      user_name: "Operator",
      can_access_dashboard: true,
      admin_access: {
        super_admin: true,
        revision: 1,
        app_grants: {},
        global_permissions: [],
      },
    },
    csrf_token: "test",
    page: 1,
    total_pages: 1,
  };
  const views: Record<string, unknown> = {
    "/": { view: "HomeView", data: { layout: null } },
    "/account/login": {
      view: "AccountLoginView",
      data: { providers: [], csrf_token: "test", error: "" },
    },
    "/dashboard/groups": {
      view: "AccessGroupsView",
      data: { ...account, rows: [] },
    },
    "/dashboard/tenants": {
      view: "TenantAdminView",
      data: {
        ...account,
        tenants: { rows: [], q: "", status: "active", page: 1, total_pages: 1 },
        pending_requests: [],
        pending_total_pages: 0,
      },
    },
    "/dashboard/users/target": {
      view: "UserDetailView",
      data: {
        ...account,
        user: { id: "target", username: "Alice", status: "active" },
        access_list: [],
        identities: [],
        all_apps: [],
      },
    },
  };
  const scripts = new Set<string>();
  const logins: URLSearchParams[] = [];
  const errors: string[] = [];
  page.on("pageerror", (error) => errors.push(error.message));
  await page.route("**/*", (route) => {
    const request = route.request();
    const path = new URL(request.url()).pathname;
    if (request.isNavigationRequest())
      return route.fulfill({ path: join(dist, "index.html") });
    if (path.startsWith("/static/")) {
      if (path.endsWith(".js")) scripts.add(path);
      return route.fulfill({ path: join(dist, path.slice("/static/".length)) });
    }
    if (path === "/account/login" && request.method() === "POST")
      logins.push(new URLSearchParams(request.postData()!));
    return route.fulfill({ json: views[path] });
  });
  async function load(path: string, heading: RegExp) {
    scripts.clear();
    await page.goto(path);
    await expect(page.getByRole("heading", { name: heading })).toBeVisible();
    expect(errors).toEqual([]);
    const chunks = [...scripts].join(" ");
    expect(chunks).toContain("/assets/index-");
    expect(chunks).not.toMatch(
      /\/(en|pickers|phone-number|getCountryCallingCode|security-center)-/,
    );
    return chunks;
  }
  const home = await load("/", /用户中心/);
  expect(home).not.toMatch(/\/(forms|auth|lists|layout|workspace)-/);
  const login = await load("/account/login", /欢迎回来/);
  expect(login).not.toMatch(/\/(home|lists|layout|workspace)-/);
  // Slow validation code must not hide the page or block typing.
  const { promise: waiting, resolve: release } = Promise.withResolvers<void>();
  await page.route("**/assets/phone-number-*.js", async (route) => {
    await waiting;
    await route.fallback();
  });
  const requested = page.waitForRequest("**/assets/phone-number-*.js");
  await page.getByRole("button", { name: "手机号" }).click();
  await requested;
  const phone = page.getByRole("textbox", { name: "手机号" });
  await expect(phone).toBeEditable();
  await expect(page.getByRole("heading", { name: "欢迎回来" })).toBeVisible();
  await expect(page.getByRole("progressbar")).toHaveCount(0);
  await phone.press("Enter");
  await expect(phone).toHaveAccessibleDescription("此字段为必填项");
  await expect(phone).toBeEditable();
  await page.locator('[name="password"]').fill("Test123!");
  await phone.fill("+86 138-0000-0000");
  await phone.press("Enter");
  await expect(phone).toBeDisabled();
  expect(logins).toHaveLength(0);
  release();
  await expect(phone).toBeEnabled();
  expect(logins).toHaveLength(1);
  expect(logins[0].get("identifier")).toBe("+8613800000000");
  expect([...scripts].join(" ")).not.toMatch(
    /\/(pickers|workspace|dial-code-picker)-/,
  );
  const groups = await load("/dashboard/groups", /^用户组$/);
  expect(groups).not.toMatch(/\/(group-detail|invitations|invitation-fields)-/);
  const tenants = await load("/dashboard/tenants", /^租户管理$/);
  expect(tenants).not.toMatch(
    /\/(tenant-detail|tenant-admin-detail|members|invitation-fields)-/,
  );
  const user = await load("/dashboard/users/target", /^Alice$/);
  expect(user).not.toMatch(
    /\/(app-detail|provider-detail|invitations|invitation-fields)-/,
  );
  await page.getByRole("button", { name: "修改账户状态" }).click();
  await expect(page.getByRole("dialog")).toBeVisible();
  expect(errors).toEqual([]);
});
