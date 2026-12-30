import { appFields, enrollmentFields } from "./view-fixtures";
import { waitForPost } from "./requests";
import { test, expect, type Page } from "@playwright/test";

for (const kind of ["apps", "providers"] as const) {
  test(`editing ${kind} preserves required read-only fields in the request`, async ({
    page,
  }) => {
    const path = `/dashboard/${kind}/item-1/edit`;
    const form =
      kind === "apps"
        ? {
            code: "alpha",
            name: "Original",
            ...appFields,
          }
        : {
            code: "oidc",
            name: "Original",
            kind: "oidc",
            issuer: "https://issuer.example.test",
            end_session_endpoint: "https://issuer.example.test/logout",
            authorization_endpoint: "https://issuer.example.test/authorize",
            token_endpoint: "https://issuer.example.test/token",
            jwks_uri: "https://issuer.example.test/keys",
            client_id: "client-1",
            userinfo_endpoint: "https://issuer.example.test/userinfo",
          };
    await mock(page, {
      [path]: {
        view: kind === "apps" ? "AppFormView" : "ProviderFormView",
        data: { ...base, mode: "edit", form },
      },
    });
    await page.goto(path);
    await expect(
      page.getByRole("textbox", {
        name: kind === "apps" ? "应用标识" : "提供方标识",
        exact: true,
      }),
    ).toBeDisabled();
    await page
      .getByRole("textbox", {
        name: kind === "apps" ? "应用名称" : "显示名称",
        exact: true,
      })
      .fill("Renamed");
    const submitted = waitForPost(page, path);
    await page.getByRole("button", { name: "保存更改", exact: true }).click();
    const values = (await submitted).postDataJSON();
    expect(values).toMatchObject({
      ...Object.fromEntries(
        Object.entries(form).map(([k, v]) => [k, String(v)]),
      ),
      name: "Renamed",
      csrf_token: "csrf-test",
    });
  });
}

const layout = {
  user_name: "成员",
  user_username: "member",
  inbox_scope: "member",
  has_visible_apps: true,
  can_access_dashboard: true,
  admin_access: {
    super_admin: true,
    revision: 0,
    global_permissions: [],
    app_grants: {},
  },
};
const base = { layout, csrf_token: "csrf-test" };

test("organization and member searches reset only their own pagination", async ({
  page,
}) => {
  const tenant = {
    id: "team",
    name: "北方组织",
    members: 8,
    max_members: 100,
    status: "active",
  };
  await mock(page, {
    "/dashboard/tenants": {
      view: "TenantAdminView",
      data: {
        ...base,
        tenants: {
          rows: [tenant],
          q: "",
          status: "active",
          page: 1,
          total_pages: 2,
        },
        pending_requests: [],
        pending_page: 1,
        pending_total_pages: 0,
      },
    },
    "/dashboard/tenants/team": {
      view: "TenantAdminDetailView",
      data: {
        ...base,
        tenant,
        members: { rows: [], total: 0, page: 1, total_pages: 1, q: "" },
        apps: [],
      },
    },
  });
  await page.goto("/dashboard/tenants?page=2&status=active");
  const organizations = page.getByLabel("搜索组织（回车）");
  await organizations.fill("team");
  await organizations.press("Enter");
  await expect(page).toHaveURL("/dashboard/tenants?status=active&q=team");

  await page.goto("/dashboard/tenants/team?member_page=2&page=3");
  const members = page.getByLabel("搜索成员（回车）");
  await members.fill("alice");
  await members.press("Enter");
  await expect(page).toHaveURL("/dashboard/tenants/team?page=3&member_q=alice");
});

for (const action of ["批准", "开通", "撤销"]) {
  test(`organization admission confirmation: ${action}`, async ({ page }) => {
    const path = "/dashboard/tenants/team";
    await mock(page, {
      [path]: {
        view: "TenantAdminDetailView",
        data: {
          ...base,
          tenant: {
            id: "team",
            name: "北方组织",
            members: 8,
            max_members: 100,
            status: "active",
          },
          members: { rows: [], total: 0, page: 1, total_pages: 0, q: "" },
          apps: [
            {
              id: "a",
              name: "财务系统",
              code: "finance",
              status: "active",
              organization_access: "restricted",
              granted: action === "撤销",
              request_status: action === "批准" ? "pending" : null,
              request_id: "r",
              clients: 3,
              sessions: action === "撤销" ? 17 : 0,
            },
          ],
        },
      },
    });
    await page.goto(path);
    await page
      .getByRole("button", {
        name: action,
        exact: true,
      })
      .click();
    const dialog = page.getByRole("dialog");
    await expect(dialog).toContainText("北方组织");
    await expect(dialog).toContainText("财务系统");
    await expect(dialog).toContainText("3 个客户端");
    if (action === "撤销")
      await expect(dialog).toContainText("17 个客户端会话");
    await page.keyboard.press("Escape");
    await expect(dialog).toBeHidden();
  });
}

test("editing a user's phone separates the saved number and submits the updated local number", async ({
  page,
}) => {
  const path = "/dashboard/users/member/edit";
  await mock(page, {
    [path]: {
      view: "UserFormView",
      data: { ...base, mode: "edit", form: { phone: "+8613800000000" } },
    },
  });
  await page.goto(path);
  const dialCode = page.getByRole("combobox", { name: "区号" });
  const phone = page.getByRole("textbox", { name: "手机号" });
  await expect(dialCode).toHaveValue("+86");
  await expect(phone).toHaveValue("13800000000");
  await dialCode.fill("英国 +44");
  await dialCode.press("Enter");
  await expect(phone).toHaveValue("13800000000");
  await phone.fill("07400123456");
  const submitted = waitForPost(page, path);
  await page.getByRole("button", { name: "保存更改" }).click();
  expect(new URLSearchParams((await submitted).postData()!).get("phone")).toBe(
    "+447400123456",
  );
});

test("provider creation offers only supported protocols and local provider details have no edit entry", async ({
  page,
}) => {
  await mock(page, {
    "/dashboard/providers/new": {
      view: "ProviderFormView",
      data: { ...base, mode: "create", form: {} },
    },
    "/dashboard/providers/local": {
      view: "ProviderDetailView",
      data: {
        ...base,
        provider: {
          id: "local",
          name: "本地账户",
          code: "local",
          kind: "local",
          enabled: true,
        },
        keys: [],
      },
    },
  });
  await page.goto("/dashboard/providers/new");
  await page.getByRole("combobox", { name: "协议类型" }).click();
  await expect(page.getByRole("option")).toHaveCount(3);
  await expect(page.getByRole("option", { name: "本地账号" })).toHaveCount(0);
  await page.keyboard.press("Escape");
  await page.goto("/dashboard/providers/local");
  await expect(
    page.getByRole("link", { name: "编辑", exact: true }),
  ).toHaveCount(0);
  await expect(
    page.getByRole("button", { name: "添加密钥", exact: true }),
  ).toBeVisible();
});

test("registration completion and flow reset cannot run together", async ({
  page,
}) => {
  const enrollment = {
    view: "EnrollmentView",
    data: {
      ...enrollmentFields,
      csrf_token: "csrf-test",
      mode: "self_service",
      status: "ready",
      social: false,
      email: "member@example.test",
    },
  };
  let { promise: pending, resolve: release } = Promise.withResolvers<void>();
  await page.route("**/*", async (route) => {
    if (!route.request().headers().accept?.includes("application/json"))
      return route.continue();
    if (route.request().method() === "POST") {
      await pending;
      return route.fulfill({ json: { error: "invalid_credentials" } });
    }
    return route.fulfill({ json: enrollment });
  });
  await page.goto("/sso/register");
  const finalize = page.getByRole("button", { name: "创建账号" });
  const reset = page.getByRole("button", { name: "退出本次注册流程" });
  await page
    .getByRole("textbox", { name: "用户名", exact: true })
    .fill("member");
  await page.getByLabel(/^密码\s*\*?$/).fill("ValidPass123!");
  await finalize.click();
  await expect(reset).toBeDisabled();
  release();
  await expect(finalize).toBeEnabled();
  ({ promise: pending, resolve: release } = Promise.withResolvers<void>());
  await reset.click();
  await expect(finalize).toBeDisabled();
  await expect(
    page.getByRole("textbox", { name: "用户名", exact: true }),
  ).toBeDisabled();
  release();
  await expect(finalize).toBeEnabled();
});

test("registration translates field guidance and existing errors without clearing the form", async ({
  page,
}) => {
  const requests: string[] = [];
  await page.route("**/sso/register", async (route) => {
    const request = route.request();
    if (!request.headers().accept?.includes("application/json"))
      return route.continue();
    if (request.method() === "POST") {
      requests.push(request.headers()["accept-language"]);
      return route.fulfill({
        status: 400,
        json: {
          error:
            requests.length === 1
              ? "username can only contain letters, digits, underscore, and hyphen"
              : "password must be at least 12 characters",
        },
      });
    }
    return route.fulfill({
      json: {
        view: "EnrollmentView",
        data: {
          ...enrollmentFields,
          mode: "self_service",
          status: "ready",
          email: "member@example.test",
          flow: "register-flow",
          csrf_token: "csrf-test",
          password_policy: {
            min_length: 12,
            max_length: 64,
            require_uppercase: true,
            require_lowercase: false,
            require_digit: false,
            require_special: true,
          },
        },
      },
    });
  });
  await page.goto("/sso/register");
  const username = page.locator('[name="username"]');
  const password = page.locator('[name="password"]');
  await expect(password).toHaveAccessibleDescription(
    "密码长度为 12–64 个字符。 密码需包含大写字母和特殊字符。",
  );
  await username.fill("中文名");
  await password.fill("short");
  await page.getByRole("button", { name: "创建账号" }).click();
  const characterError = "用户名只能包含英文字母、数字、下划线和连字符";
  await expect(username).toHaveAccessibleDescription(characterError);
  expect(requests).toEqual([]);
  await username.fill("valid_name");
  await page.getByRole("button", { name: "创建账号" }).click();
  await expect(page.getByRole("alert").getByText(characterError)).toBeVisible();

  await page.getByRole("button", { name: "切换语言" }).click();
  await page.getByRole("menuitem", { name: /English/ }).click();
  await expect(
    page
      .getByRole("alert")
      .getByText(
        "Use only English letters, digits, underscores, and hyphens in your username",
      ),
  ).toBeVisible();
  await expect(password).toHaveAccessibleDescription(
    "Use 12–64 characters. Include an uppercase letter and a special character.",
  );
  await expect(username).toHaveValue("valid_name");
  await expect(password).toHaveValue("short");
  await page.getByRole("button", { name: "Create account" }).click();
  await expect(
    page
      .getByRole("alert")
      .getByText("Password must be at least 12 characters"),
  ).toBeVisible();
  expect(requests).toEqual(["zh-CN", "en"]);
  await page.getByRole("button", { name: "Change language" }).click();
  await page.getByRole("menuitem", { name: /简体中文/ }).click();
  await expect(
    page.getByRole("alert").getByText("密码长度至少 12 个字符"),
  ).toBeVisible();
});

test("phone registration localizes verification, approval, and an unknown resend error", async ({
  page,
}) => {
  let data = {
    ...enrollmentFields,
    csrf_token: "csrf-test",
    flow: "phone-flow",
    mode: "self_service",
    phone: "",
    status: "",
    can_act: false,
    can_resend: true,
    allowed_methods: ["phone"],
  };
  await page.route("**/sso/register", async (route) => {
    const request = route.request();
    if (!request.headers().accept?.includes("application/json"))
      return route.continue();
    if (request.method() === "POST") {
      const values = new URLSearchParams(request.postData()!);
      if (values.get("action") === "resend") {
        return route.fulfill({
          status: 400,
          json: { error: "unexpected_internal_result" },
        });
      }
      data = {
        ...data,
        phone: values.get("phone")!,
        status: "pending_verification",
      };
    }
    return route.fulfill({ json: { view: "EnrollmentView", data } });
  });
  await page.goto("/sso/register");
  await page.getByRole("button", { name: "切换语言" }).click();
  await page.getByRole("menuitem", { name: /English/ }).click();
  await expect(
    page.getByText("Verify your phone number to complete registration."),
  ).toBeVisible();
  const phone = page.locator('[name="phone"]');
  const send = page.getByRole("button", { name: "Send verification SMS" });
  await phone.fill("13800000000");
  await send.click();
  await expect(phone).toHaveAccessibleDescription("Choose a dial code first");
  await phone.clear();
  const dialCode = page.getByRole("combobox", { name: "Dial code" });
  await dialCode.fill("Barbados +1");
  await dialCode.press("Enter");
  await expect(dialCode).toHaveValue("+1");
  await phone.pressSequentially("2462501234");
  await dialCode.fill("+44");
  await expect(
    page.getByRole("option", { name: "United Kingdom +44" }),
  ).toBeVisible();
  await dialCode.press("Escape");
  await expect(page.getByRole("listbox")).not.toBeVisible();
  await expect(dialCode).toHaveValue("+1");
  await expect(phone).toHaveValue("2462501234");
  await send.click();
  await expect(
    page.getByText(
      "The verification text has been queued. Open the link in the text to continue.",
    ),
  ).toBeVisible();
  expect(data.phone).toBe("+12462501234");
  await page.getByRole("button", { name: "Resend the link" }).click();
  await expect(
    page.getByText("Unable to complete the request. Please try again."),
  ).toBeVisible();

  data = { ...data, status: "pending_approval" };
  await page.reload();
  await expect(page.getByText(/Your phone number is verified/)).toContainText(
    "you’ll receive the result by text message",
  );
  await expect(
    page.getByRole("button", { name: "Change language" }),
  ).toBeVisible();
});

test("stale manual invitations direct the user to the administrator", async ({
  page,
}) => {
  await mock(page, {
    "/sso/register": {
      view: "EnrollmentView",
      data: {
        ...enrollmentFields,
        csrf_token: "csrf-test",
        flow: "invite-flow",
        mode: "invite_only",
        status: "pending_verification",
        email: "invited@example.test",
        manual_delivery: true,
        can_act: false,
      },
    },
  });
  await page.goto("/sso/register");
  const notice = page.getByRole("alert");
  await expect(notice).toHaveText(
    "请联系发出邀请的管理员，获取最新的邀请链接。",
  );
  await page.getByRole("button", { name: "切换语言" }).click();
  await page.getByRole("menuitem", { name: /English/ }).click();
  await expect(notice).toHaveText(
    "Contact the administrator who invited you for the latest invitation link.",
  );
});

test("social registration localizes callback failures and requires email for verification", async ({
  page,
}) => {
  await mock(page, {
    "/sso/register": {
      view: "EnrollmentView",
      data: {
        ...enrollmentFields,
        mode: "self_service",
        social: true,
        status: "",
        error: "userinfo_failed",
        allowed_methods: ["email", "phone"],
        flow: "social-flow",
        csrf_token: "csrf-test",
      },
    },
  });
  await page.goto("/sso/register?error=userinfo_failed");
  await expect(page.getByRole("alert")).toHaveText(
    "无法获取第三方账户信息，请重试或选择其他登录方式。",
  );
  await page.getByRole("button", { name: "切换语言" }).click();
  await page.getByRole("menuitem", { name: /English/ }).click();
  await expect(page.getByRole("alert")).toHaveText(
    "Could not retrieve your account details from the provider. Try again or choose another sign-in method.",
  );
  await expect(
    page.getByText(
      "Enter your email address and open the verification link to continue signing up with your provider.",
    ),
  ).toBeVisible();
  await expect(
    page.getByRole("button", { name: "Send verification email" }),
  ).toBeVisible();
  await expect(
    page.getByRole("button", { name: "Sign up with phone" }),
  ).toHaveCount(0);
});

test("the invitation registration form submits optional contact details", async ({
  page,
}) => {
  await mock(page, {
    "/sso/register": {
      view: "EnrollmentView",
      data: {
        ...enrollmentFields,
        csrf_token: "csrf-test",
        flow: "invite-flow",
        mode: "invite_only",
        status: "ready",
        account_invitation: true,
      },
    },
  });
  await page.goto("/sso/register");
  await page.getByLabel("用户名", { exact: false }).fill("invited_user");
  await page.getByLabel(/^密码\s*\*?$/).fill("ValidPass123!");
  const email = page.getByRole("textbox", { name: "邮箱", exact: true });
  const phone = page.getByRole("textbox", { name: /手机号/ });
  await expect(email).not.toHaveAttribute("required");
  await expect(phone).not.toHaveAttribute("required");
  await email.fill("invitee@example.test");
  const create = page.getByRole("button", { name: "创建账号" });
  const posts: string[] = [];
  page.on("request", (request) => {
    if (request.method() === "POST") posts.push(request.postData() ?? "");
  });
  await phone.fill("13");
  await create.click();
  await expect(phone).toHaveAccessibleDescription("请先选择区号");
  const dialCode = page.getByRole("combobox", { name: "区号" });
  await dialCode.fill("中国 +86");
  await dialCode.press("Enter");
  await phone.fill("13800000000");
  const submitted = waitForPost(page);
  await create.click();
  expect((await submitted).postDataJSON()).toMatchObject({
    action: "finalize",
    email: "invitee@example.test",
    phone: "+8613800000000",
  });
  expect(posts).toHaveLength(1);
});

test("invitation registration can skip the phone after selecting a dial code", async ({
  page,
}) => {
  await mock(page, {
    "/sso/register": {
      view: "EnrollmentView",
      data: {
        ...enrollmentFields,
        csrf_token: "csrf-test",
        flow: "invite-flow",
        mode: "invite_only",
        status: "ready",
        account_invitation: true,
      },
    },
  });
  await page.goto("/sso/register");
  await page.getByLabel("用户名", { exact: false }).fill("invited_user");
  await page.getByLabel(/^密码\s*\*?$/).fill("ValidPass123!");
  const phone = page.getByRole("textbox", { name: "手机号" });
  await expect(phone).toBeEnabled();
  const dialCode = page.getByRole("combobox", { name: "区号" });
  await dialCode.fill("中国 +86");
  await dialCode.press("Enter");
  const create = page.getByRole("button", { name: "创建账号" });
  await phone.fill("+86 13800000000");
  await create.click();
  await expect(phone).toHaveAccessibleDescription(
    "选择区号，右侧只填本地手机号。",
  );
  await phone.clear();
  const submitted = waitForPost(page);
  await create.click();
  expect((await submitted).postDataJSON()).toMatchObject({
    action: "finalize",
    phone: "",
  });
});

test("self-service registration explains when no verification channel is available", async ({
  page,
}) => {
  await mock(page, {
    "/sso/register": {
      view: "EnrollmentView",
      data: {
        ...enrollmentFields,
        csrf_token: "csrf-test",
        mode: "self_service",
        status: "",
        allowed_methods: [],
        providers: [],
      },
    },
  });

  await page.goto("/sso/register");
  await expect(page.getByRole("alert")).toContainText(
    "当前没有可用的邮箱或短信验证渠道，暂时无法自助注册。请联系管理员。",
  );
  await expect(page.getByRole("textbox")).toHaveCount(0);
  await expect(page.getByRole("link", { name: "返回登录" })).toBeVisible();
});

test("login from registration receives the scoped cookie and submits the flow", async ({
  page,
  context,
}) => {
  const flow = "registration-flow";
  await mock(page, {
    "/sso/register": {
      view: "EnrollmentView",
      data: {
        ...enrollmentFields,
        csrf_token: "enrollment-csrf",
        mode: "self_service",
        status: "ready",
        existing_account: true,
        flow,
      },
    },
    "/sso/register/login": {
      view: "AccountLoginView",
      data: {
        csrf_token: "login-csrf",
        redirect: "/sso/register",
        flow,
        providers: [],
      },
    },
  });
  await page.goto("/sso/register");
  await context.addCookies([
    {
      name: "pero_enrollment",
      value: "current",
      domain: new URL(page.url()).hostname,
      path: "/sso",
    },
  ]);
  await page.getByRole("link", { name: "登录已有账户" }).click();
  await expect(page).toHaveURL(/\/sso\/register\/login\?/);
  await page.reload();
  await page.locator('[name="identifier"]').fill("member");
  await page.locator('[name="password"]').fill("Password123!");
  const submitted = waitForPost(page);
  await page.getByRole("button", { name: "登录", exact: true }).click();
  const request = await submitted;
  expect(new URL(request.url()).pathname).toBe("/sso/register/login");
  expect(await request.headerValue("cookie")).toContain(
    "pero_enrollment=current",
  );
  expect(new URLSearchParams(request.postData()!).get("flow")).toBe(flow);
});

const progress = {
  rows: [
    {
      id: "request-1",
      app_id: "app-1",
      app_name: "内部应用",
      email: "member@example.test",
      invitation: false,
      status: "pending_approval",
      reason: "",
      created_at: "2026-10-28T08:00:00Z",
      expires_at: "2026-10-29T08:00:00Z",
    },
  ],
  page: 1,
  total_pages: 6,
  pending_count: 105,
};

test("a closed application registration can exit the current flow", async ({
  page,
}) => {
  let activeFlow = true;
  await page.route("**/*", async (route) => {
    const request = route.request();
    if (!request.headers().accept?.includes("application/json"))
      return route.continue();
    if (request.method() === "POST") {
      expect(request.postDataJSON()).toEqual({
        action: "reset",
        csrf_token: "csrf-test",
        flow: "closed-application-flow",
      });
      activeFlow = false;
      return route.fulfill({ json: { redirect: "/account/applications" } });
    }
    return route.fulfill({
      json: {
        view: "EnrollmentView",
        data: {
          ...enrollmentFields,
          csrf_token: "csrf-test",
          mode: activeFlow ? "closed" : "self_service",
          status: activeFlow ? "ready" : "",
          flow: "closed-application-flow",
        },
      },
    });
  });
  await page.goto("/sso/register");
  await expect(page.getByText("注册已关闭", { exact: true })).toBeVisible();
  await page.getByRole("button", { name: "退出本次注册流程" }).click();
  await expect(page).toHaveURL(/\/account\/applications$/);
});

async function mock(page: Page, responses: Record<string, unknown>) {
  await page.route("**/*", (route) => {
    const r = route.request(),
      u = new URL(r.url());
    if (!r.headers().accept?.includes("application/json"))
      return route.continue();
    return route.fulfill({
      json: r.method() === "POST" ? { code: 0 } : responses[u.pathname],
    });
  });
}

test("scoped dashboard approval counts refresh and link to the unified review queue", async ({
  page,
}) => {
  let polls = 0;
  page.on("request", (req) => {
    if (new URL(req.url()).pathname === "/dashboard/pending-approvals") polls++;
  });
  const approvals = {
    registrations: 1,
    apps: {} as Record<string, number>,
    tenants: 1,
  };
  const approval_apps = [{ id: "app-1", name: "内部应用" }];
  const members = {
    ...base,
    app_id: "app-1",
    app_name: "内部应用",
    app_status: "active",
    system: false,
    page: 1,
    total_pages: 1,
    rows: [],
    requests_page: 1,
    more_requests: false,
    requests: [{ id: "request-1", username: "applicant" }],
  };
  await mock(page, {
    "/dashboard/approvals": {
      view: "ApprovalQueueView",
      data: {
        ...base,
        approvals,
        approval_apps,
        review: { page: 1, more: false, items: [] },
      },
    },
    "/dashboard/pending-approvals": {
      code: 0,
      data: { approvals, approval_apps, approval_scope: "member:true:0" },
    },
    "/dashboard/apps": {
      view: "AppListView",
      data: {
        ...base,
        page: 1,
        total_pages: 1,
        apps: [
          { id: "app-1", name: "内部应用", code: "test", status: "active" },
        ],
      },
    },
    "/dashboard/apps/app-1/members": { view: "AppMembersView", data: members },
  });
  await page.route("**/dashboard/apps/app-1/members", (route) => {
    if (route.request().method() !== "POST") return route.fallback();
    delete approvals.apps["app-1"];
    members.requests = [];
    return route.fulfill({ json: { code: 0 } });
  });
  await page.clock.install();
  await page.goto("/dashboard/apps");
  const approvalLink = (n: number) =>
    page.getByRole("link", { name: "访问审批 · 待审批 " + n + " 项" });
  await expect(approvalLink(2)).toBeVisible();
  approvals.apps["app-1"] = 1;
  await page.clock.fastForward(30_000);
  await expect(approvalLink(3)).toBeVisible();
  await page.getByRole("button", { name: "待办应用" }).click();
  await expect(page).toHaveURL(/pending=true/);
  await approvalLink(3).click();
  await expect(page).toHaveURL(/dashboard\/approvals$/);
  await expect(
    page.getByRole("heading", { name: "访问审批", exact: true }),
  ).toBeVisible();
  // The filter reuses the same poll, and the approval page returns its own
  // summary on focus. Neither needs another standalone queue request.
  expect(polls).toBe(2);
  approvals.registrations = 3;
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  await expect(approvalLink(5)).toBeVisible();
  expect(polls).toBe(2);
  approvals.registrations = 1;
  approvals.apps["app-2"] = 1;
  approval_apps.push({ id: "app-2", name: "新待审应用" });
  await page.clock.fastForward(30_000);
  await expect.poll(() => polls).toBe(3);
  await expect(approvalLink(4)).toBeVisible();
  delete approvals.apps["app-2"];
  approval_apps.pop();
  await page.goto("/dashboard/apps/app-1/members#pending-approvals");
  await expect(page).toHaveURL(/\/members#pending-approvals$/);
  await expect(page.getByText("待审访问申请")).toBeInViewport();
  await page.getByRole("button", { name: "批准", exact: true }).click();
  await expect(page.getByRole("dialog")).toContainText(
    "允许 applicant 访问「内部应用」",
  );
  await page.getByRole("dialog").getByRole("button", { name: "确认" }).click();
  await expect(approvalLink(2)).toBeVisible();

  // A second tab changed the signed-in administrator while this page was open.
  await page.route(
    "**/dashboard/pending-approvals",
    (route) =>
      route.fulfill({
        json: {
          code: 0,
          data: { approvals, approval_apps, approval_scope: "other:true:0" },
        },
      }),
    { times: 1 },
  );
  await page.clock.fastForward(30_000);
  await expect(
    page.getByRole("link", { name: "访问审批", exact: true }),
  ).toBeVisible();
  await page.reload();
  await expect(approvalLink(2)).toBeVisible();

  let loginRequests = 0;
  await page.route("**/account/login", (route) => {
    loginRequests++;
    return route.fulfill({ json: { view: "AccountLoginView" } });
  });
  await page.route("**/dashboard/pending-approvals", (route) =>
    route.fulfill({ json: { redirect: "/account/login" } }),
  );
  await page.clock.fastForward(30_000);
  await expect(
    page.getByRole("link", { name: "访问审批", exact: true }),
  ).toBeVisible();
  expect(loginRequests).toBe(0);
});

test("invitation delivery controls whether the email is shown and submitted", async ({
  page,
}) => {
  const path = "/dashboard/users/new";
  const link =
    "https://sso.example.test/sso/register?entry=enrollment#token=invitation";
  await mock(page, {
    [path]: {
      view: "UserFormView",
      data: {
        ...base,
        mode: "create",
        form: {},
        user_id: "",
        invitation_domains: ["example.test"],
      },
    },
  });
  await page.route(`**${path}`, (route) =>
    route.request().method() === "POST"
      ? route.fulfill({
          json: {
            code: 0,
            data: { secret: link, purpose: "invitation_activation" },
          },
        })
      : route.fallback(),
  );
  await page.goto(path);
  const delivery = page.getByRole("combobox", { name: "交付方式" });
  const email = page.getByRole("textbox", { name: "邀请邮箱" });
  const exception = page.getByRole("checkbox", {
    name: "允许此邀请超出域名限制",
  });
  const exceptionReason = page.getByRole("textbox", { name: "域名例外理由" });
  const note = page.getByRole("textbox", { name: "邀请说明" });
  await expect(email).toHaveAttribute("required", "");
  await note.fill("欢迎加入");
  await delivery.click();
  await page.getByRole("option", { name: "手动分享链接（指定邮箱）" }).click();
  await expect(email).toHaveAttribute("required", "");
  await email.fill("invitee@example.test");
  await expect(exception).toHaveCount(0);
  await expect(note).toHaveValue("欢迎加入");
  await email.fill("invitee@external.test");
  await exception.check();
  await exceptionReason.fill("仅供管理员查看");
  await email.fill("another@example.test");
  await expect(exceptionReason).toHaveCount(0);
  await expect(note).toHaveValue("欢迎加入");
  await email.fill("invitee@external.test");
  await expect(exceptionReason).toHaveValue("");
  await exception.check();
  await delivery.click();
  await page.getByRole("option", { name: "手动分享开户链接" }).click();
  await expect(email).toHaveCount(0);
  await expect(exception).not.toBeChecked();
  await page.getByRole("button", { name: "创建邀请" }).click();
  await expect(exception).toHaveAccessibleDescription(
    "请勾选域名例外后再创建邀请。",
  );
  await exception.check();
  await exceptionReason.fill("临时开户");
  const submitted = waitForPost(page);
  await page.getByRole("button", { name: "创建邀请" }).click();
  const values = (await submitted).postDataJSON();
  expect(values).toEqual({
    delivery: "account_link",
    domain_exception: "true",
    reason: "临时开户",
    csrf_token: "csrf-test",
  });
  const dialog = page.getByRole("dialog", { name: "邀请激活链接" });
  await expect(dialog.getByRole("textbox", { name: "激活链接" })).toHaveValue(
    link,
  );
  await expect(dialog.getByRole("button", { name: "复制" })).toBeVisible();
});

test("app details issue account links scoped to the application", async ({
  page,
}) => {
  const path = "/dashboard/apps/app-1";
  const link =
    "https://sso.example.test/sso/register?entry=enrollment#token=account-link";
  await mock(page, {
    [path]: {
      view: "AppDetailView",
      data: {
        ...base,
        app: {
          id: "app-1",
          code: "app",
          name: "App",
          status: "active",
          tenant_mode: "personal",
        },
        clients: [],
        invitation_domains: ["example.test"],
      },
    },
  });
  await page.route("**/dashboard/invitations", (route) =>
    route.fulfill({
      json: {
        code: 0,
        data: { secret: link, purpose: "invitation_activation" },
      },
    }),
  );
  await page.goto(path);
  await page.getByRole("button", { name: "邀请开户" }).click();
  const editor = page.getByRole("dialog", { name: "邀请开户 · App" });
  await editor
    .getByRole("checkbox", { name: "允许此邀请超出域名限制" })
    .check();
  await editor.getByRole("textbox", { name: "域名例外理由" }).fill("临时开户");
  const submitted = waitForPost(page);
  await editor.getByRole("button", { name: "保存更改" }).click();
  const values = new URLSearchParams((await submitted).postData()!);
  expect(Object.fromEntries(values)).toEqual({
    app: "app-1",
    delivery: "account_link",
    domain_exception: "true",
    reason: "临时开户",
    csrf_token: "csrf-test",
  });
  await expect(page.getByRole("textbox", { name: "激活链接" })).toHaveValue(
    link,
  );
});

test("approval filtering, rejection reasons and owner progress use the expected requests", async ({
  page,
}) => {
  await mock(page, {
    "/dashboard/registration": {
      view: "EnrollmentAdminView",
      data: {
        ...base,
        ...progress,
        app_name: "内部应用",
        policy: {
          id: "app-1",
          app_id: "app-1",
          mode: "self_service",
          domains: [],
          approval_required: true,
          emergency_stop: false,
          version: 1,
        },
        inherited: false,
        can_invite: true,
      },
    },
    "/account/requests": {
      view: "AccountRequestsView",
      data: {
        ...base,
        progress,
        applications: [
          {
            app_id: "app-1",
            app_name: "内部应用",
            app_code: "internal",
            tenant_id: "tenant-1",
            tenant_name: "研发组织",
            status: "rejected",
            reason: null,
            updated_at: "2026-12-03T12:00:00Z",
          },
        ],
        invitations: [
          {
            id: "invite-1",
            tenant_name: "设计组织",
            role: "member",
            status: "pending",
            expires_at: "2026-12-10T12:00:00Z",
          },
        ],
      },
    },
  });
  await page.goto("/dashboard/registration?app=app-1&page=3");
  await expect(page.getByText("待审批 105 项")).toBeVisible();
  await page.setViewportSize({ width: 768, height: 900 });
  const requests = page.getByRole("table", { name: "最近申请与邀请" });
  await expect(
    requests
      .getByRole("cell", { name: "待审批", exact: true })
      .getByText("状态"),
  ).toBeVisible();
  expect(
    await requests.evaluate((table) => {
      const container = table.parentElement!;
      return container.scrollWidth - container.clientWidth;
    }),
  ).toBe(0);
  await page.getByLabel("搜索邮箱、手机号、应用或用户组").fill("member");
  await page.getByRole("button", { name: "查询", exact: true }).click();
  await expect(page).toHaveURL(/app=app-1&q=member/);
  expect(new URL(page.url()).searchParams.has("page")).toBeFalsy();
  await page.getByRole("button", { name: "拒绝", exact: true }).click();
  await page.getByRole("textbox", { name: "拒绝原因" }).fill("资料需要补充");
  const rejected = waitForPost(page);
  await page
    .getByRole("dialog")
    .getByRole("button", { name: "保存更改", exact: true })
    .click();
  expect(new URLSearchParams((await rejected).postData()!).get("reason")).toBe(
    "资料需要补充",
  );
  await page.goto("/account/requests");
  const access = page.getByRole("table", { name: "应用访问申请" });
  await expect(access.getByText("已拒绝")).toBeVisible();
  await expect(access.getByRole("link", { name: "研发组织" })).toHaveAttribute(
    "href",
    "/account/tenants/tenant-1",
  );
  await expect(
    page.getByRole("table", { name: "组织邀请" }).getByText("待接受"),
  ).toBeVisible();
  await page.getByRole("button", { name: "接受邀请" }).click();
  await expect(page.getByRole("dialog")).toContainText(
    "确认以成员身份加入「设计组织」",
  );
  const accepted = waitForPost(page);
  await page.getByRole("dialog").getByRole("button", { name: "确认" }).click();
  expect((await accepted).url()).toContain(
    "/account/invitations/invite-1/accept",
  );
  const continued = waitForPost(page);
  await page.getByRole("button", { name: "继续办理", exact: true }).click();
  expect((await continued).url()).toContain("/account/enrollments/request-1");
});
test("enrollment dialogs update their labels and instructions when another tab changes language", async ({
  page,
  context,
}) => {
  await mock(page, {
    "/dashboard/registration": {
      view: "EnrollmentAdminView",
      data: {
        ...base,
        ...progress,
        app_name: null,
        rows: [
          ...progress.rows,
          {
            ...progress.rows[0],
            id: "invite-1",
            invitation: true,
            status: "ready",
          },
        ],
        policy: {
          app_id: null,
          mode: "self_service",
          domains: [],
          approval_required: true,
          emergency_stop: false,
          version: 1,
        },
        inherited: false,
        can_invite: true,
      },
    },
  });
  await page.goto("/dashboard/registration");
  await expect(page.getByRole("heading", { level: 1 })).toHaveText(
    "平台注册与邀请",
  );
  await page.getByRole("button", { name: "切换语言" }).click();
  await page.getByRole("menuitem", { name: /English/ }).click();
  await page.getByRole("button", { name: "Get activation link" }).click();

  const otherTab = await context.newPage();
  await mock(otherTab, { "/": { view: "HomeView", data: {} } });
  await otherTab.goto("/");
  await otherTab.getByRole("button", { name: "Change language" }).click();
  await otherTab.getByRole("menuitem", { name: /简体中文/ }).click();
  const dialog = page.getByRole("dialog");
  await expect(
    dialog.getByRole("heading", { name: "获取激活链接" }),
  ).toBeVisible();
  await expect(
    dialog.getByText("将签发新链接，旧链接会立即失效。"),
  ).toBeVisible();
  await dialog.getByRole("button", { name: "取消" }).click();

  await page.getByRole("button", { name: "拒绝", exact: true }).click();
  await dialog.getByRole("textbox", { name: "拒绝原因" }).fill("资料需要补充");
  await otherTab.getByRole("button", { name: "切换语言" }).click();
  await otherTab.getByRole("menuitem", { name: /English/ }).click();
  await expect(
    dialog.getByRole("heading", { name: "Reason for rejection" }),
  ).toBeVisible();
  await expect(
    dialog.getByRole("textbox", { name: "Reason for rejection" }),
  ).toHaveValue("资料需要补充");
  await otherTab.close();
});

test("members, audit details and account selection render their actions", async ({
  page,
}) => {
  const membersPath = "/dashboard/apps/app-1/members";
  let accessRevoked = false;
  await mock(page, {
    "/dashboard/audit/event-1": {
      view: "AuditDetailView",
      data: {
        ...base,
        event: {
          id: "event-1",
          actor_id: "admin",
          actor_username: "admin",
          action: "/dashboard/apps/{id}/edit",
          target: "/dashboard/apps/app-1/edit",
          outcome: "success",
          http_status: 200,
          created_at: "2026-10-28T08:00:00Z",
          details: { name: { before: "旧名称", after: "新名称" } },
        },
      },
    },
    "/sso/select-account": {
      view: "SelectAccountView",
      data: {
        csrf_token: "csrf-test",
        username: "member",
        token: "signed-choice",
        redirect: "/account/profile",
      },
    },
  });
  await page.route(`**${membersPath}*`, (route) => {
    const request = route.request();
    if (!request.headers().accept?.includes("application/json"))
      return route.fallback();
    if (request.method() === "POST") {
      const values = new URLSearchParams(request.postData()!);
      if (values.get("action") === "revoke") accessRevoked = true;
      return route.fulfill({ json: { code: 0 } });
    }
    const params = new URL(request.url()).searchParams;
    const pageNumber = Number(params.get("page") || 1);
    const member =
      params.get("status") === "none"
        ? {
            user_id: "user-3",
            username: "expired-member",
            status: "disabled",
            access: { origin: "none", groups: [], revision: 2 },
          }
        : pageNumber === 1
          ? { user_id: "user-2", username: "other-member", status: "active" }
          : {
              user_id: "user-1",
              username: "member",
              nickname: "成员",
              status: "active",
              access: { origin: "explicit", groups: [], revision: 3 },
            };
    return route.fulfill({
      json: {
        view: "AppMembersView",
        data: {
          ...base,
          app_id: "app-1",
          app_name: "内部应用",
          app_status: "active",
          system: false,
          page: pageNumber,
          requests_page: 1,
          more_requests: false,
          requests: [],
          total_pages: accessRevoked ? 1 : 2,
          rows: accessRevoked && pageNumber > 1 ? [] : [member],
        },
      },
    });
  });
  await page.goto(`${membersPath}?status=active&page=2`);
  const members = page.getByRole("table", { name: "应用成员" });
  await expect(
    members.getByRole("columnheader", { name: "状态" }),
  ).toBeVisible();
  await page.getByLabel("完整用户名").fill("another");
  const expiry = page.locator('input[name="expires_at"]');
  await expiry.focus();
  await page.keyboard.type("12");
  await page.getByRole("button", { name: "授予访问资格", exact: true }).click();
  await expect(expiry).toHaveAccessibleDescription(
    "请填写完整有效的日期和时间。",
  );
  await expiry.fill("2035-01-01T10:00");
  const granted = waitForPost(page);
  await page.getByRole("button", { name: "授予访问资格", exact: true }).click();
  const grant = new URLSearchParams((await granted).postData()!);
  expect(grant.get("username")).toBe("another");
  expect(grant.get("expires_at")).toBe(
    await page.evaluate(() => new Date("2035-01-01T10:00").toISOString()),
  );
  await page.setViewportSize({ width: 375, height: 812 });
  await expect(
    members
      .getByRole("cell", { name: "可访问", exact: true })
      .getByText("状态"),
  ).toBeVisible();
  expect(
    await members.evaluate((table) => table.scrollWidth),
  ).toBeLessThanOrEqual(await members.evaluate((table) => table.clientWidth));
  await members.getByRole("button", { name: "撤销", exact: true }).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog.getByText("用户名 · member")).toBeVisible();
  const revoked = waitForPost(page);
  await dialog.getByRole("button", { name: "确认" }).click();
  const revocation = new URLSearchParams((await revoked).postData()!);
  expect(revocation.get("user_id")).toBe("user-1");
  expect(revocation.get("access_revision")).toBe("3");
  expect(revocation.get("username")).toBeNull();
  await expect(page).toHaveURL(/\/members\?status=active&page=1$/);
  await expect(
    members.getByRole("rowheader", { name: "other-member" }),
  ).toBeVisible();
  await page.goto(`${membersPath}?status=none`);
  await expect(members.getByRole("button", { name: "重新授予" })).toBeVisible();
  await expect(members.getByRole("button", { name: "禁止访问" })).toBeVisible();
  await expect(members.getByRole("button", { name: "恢复访问" })).toHaveCount(
    0,
  );
  await page.goto("/dashboard/audit/event-1");
  await expect(page.getByText('"旧名称"')).toBeVisible();
  await expect(page.getByText('"新名称"')).toBeVisible();
  await page.goto("/sso/select-account?token=signed-choice");
  await expect(
    page.getByRole("button", { name: "继续使用 member" }),
  ).toBeVisible();
  const switched = waitForPost(page);
  await page.getByRole("button", { name: "登录其他账号" }).click();
  const values = new URLSearchParams((await switched).postData()!);
  expect(values.get("action")).toBe("other");
  expect(values.get("token")).toBe("signed-choice");
  expect(values.get("csrf_token")).toBe("csrf-test");
});

test("administrator recovery and integration diagnostics expose the intended actions", async ({
  page,
}) => {
  const security = {
    view: "UserSecurityView",
    data: {
      ...base,
      user: { id: "user-1", username: "member" },
      mfa_enabled: true,
      can_recover: true,
      login_lock: {
        locked: true,
        failed_attempts: 5,
        retry_after_seconds: 600,
      },
      rows: [
        {
          id: "session-1",
          user_agent: "Test browser",
          ip: "127.0.0.1",
          current: false,
          app_sessions: [],
          authentication_pending: false,
          created_at: "2026-10-28T08:00:00Z",
          last_seen_at: "2026-10-28T08:00:00Z",
          expires_at: "2026-10-29T08:00:00Z",
        },
      ],
      page: 1,
      total_pages: 1,
    },
  };
  const integration = {
    view: "IntegrationView",
    data: {
      ...base,
      app: { id: "app-1", name: "Test app" },
      clients: [
        {
          id: "client-1",
          identifier: "test-client",
          type: "public",
          redirect_uris: ["https://client.example/callback"],
          scopes: ["openid"],
          grant_types: ["authorization_code"],
          status: "active",
        },
        {
          id: "client-2",
          identifier: "server-client",
          type: "confidential",
          redirect_uris: ["https://server.example/callback"],
          scopes: ["openid"],
          grant_types: ["authorization_code"],
          status: "active",
        },
      ],
      selected_client: "client-1",
      diagnostic_tenants: [
        { id: "personal", name: "Personal", kind: "personal", role: "owner" },
      ],
      grant_checks: { verification_uri: "https://issuer.example/device" },
      token_activity: null,
      active_sessions: null,
      issuer: "https://issuer.example",
      callback_uri: "https://issuer.example/oauth2/diagnostic/callback",
      checks: [{ code: "test_callback", passed: false }],
      test: "",
      test_ready: false,
      test_success: false,
      error: "",
    },
  };
  await page.route("**/*", (route) => {
    const req = route.request(),
      u = new URL(req.url());
    if (!req.headers().accept?.includes("application/json"))
      return route.continue();
    if (req.method() === "POST")
      return route.fulfill({
        json: {
          code: 0,
          data: { secret: "one-time-recovery", purpose: "mfa_recovery" },
        },
      });
    return route.fulfill({
      json: u.pathname.endsWith("/security")
        ? security
        : u.searchParams.get("test") === "expired"
          ? {
              ...integration,
              data: { ...integration.data, error: "integration_test_expired" },
            }
          : {
              ...integration,
              data: {
                ...integration.data,
                selected_client: u.searchParams.get("client") || "client-1",
              },
            },
    });
  });
  await page.goto("/dashboard/users/user-1/security");
  await expect(
    page.getByText("密码登录已临时锁定，剩余 600 秒。", { exact: false }),
  ).toBeVisible();
  await page
    .getByRole("button", { name: "生成临时恢复码并退出全部会话", exact: true })
    .click();
  await page
    .getByRole("textbox", { name: "处理原因（勿填写密码或恢复码）" })
    .fill("ticket 123");
  const saving = waitForPost(page);
  await page
    .getByRole("dialog")
    .getByRole("button", { name: "保存更改", exact: true })
    .click();
  const values = new URLSearchParams((await saving).postData()!);
  expect(values.get("action")).toBe("recover_mfa");
  expect(values.get("reason")).toBe("ticket 123");
  await expect(
    page.getByRole("textbox", { name: "临时恢复码", exact: true }),
  ).toHaveValue("one-time-recovery");
  await expect(page.getByRole("dialog")).toContainText("15 分钟");
  await page.getByRole("button", { name: "已保存，关闭" }).click();
  await page.goto("/dashboard/apps/app-1/integration");
  await expect(
    page
      .getByRole("alert")
      .filter({ hasText: "检查未通过：已登记诊断回调地址" }),
  ).toBeVisible();
  await expect(
    page.getByText(/"token_endpoint_auth_method": "none"/),
  ).toBeVisible();
  await page
    .getByRole("combobox", { name: "OAuth 客户端", exact: true })
    .click();
  await page
    .getByRole("option", { name: "server-client", exact: true })
    .click();
  await expect(page).toHaveURL(/client=client-2/);
  await expect(page.getByText(/"client_id": "server-client"/)).toBeVisible();
  const currentUrl = page.url();
  const refreshed = page.waitForResponse(
    (r) =>
      r.request().method() === "GET" &&
      r.request().headers().accept?.includes("application/json") === true &&
      new URL(r.url()).pathname.endsWith("/integration"),
  );
  await page.getByText("刷新客户端列表", { exact: true }).click();
  expect(new URL((await refreshed).url()).searchParams.get("client")).toBe(
    "client-2",
  );
  await expect(page).toHaveURL(currentUrl);
  await expect(
    page.getByRole("combobox", { name: "OAuth 客户端", exact: true }),
  ).toHaveText("server-client");
  await page.getByRole("button", { name: "使用推荐配置创建客户端" }).click();
  await expect(page.getByRole("dialog")).toContainText("新建 OAuth 客户端");
  await expect(page.getByRole("dialog").getByLabel("权限范围")).toHaveValue(
    "openid,profile,email",
  );
  await page.goto("/dashboard/apps/app-1/integration?test=expired");
  await page.getByRole("link", { name: "重新开始诊断", exact: true }).click();
  await expect(page).toHaveURL(/\/integration$/);
  await expect(
    page.getByRole("button", { name: "开始测试登录", exact: true }),
  ).toBeVisible();
});

test("applications search on the server, open by guarded POST and edit MFA from detail", async ({
  page,
}) => {
  const path = "/account/applications";
  const app = {
    id: "a",
    name: "设计协作",
    code: "design",
    status: "active",
    has_space: true,
    entry_host: "design.example.test",
    spaces: [],
    require_mfa: false,
  };
  const finance = {
    id: "b",
    name: "财务",
    code: "finance",
    status: null,
    spaces: [],
  };
  await mock(page, {});
  await page.route(/\/account\/applications(?:\?|$)/, (route) => {
    const req = route.request();
    if (!req.headers().accept?.includes("application/json"))
      return route.continue();
    const p = new URL(req.url()).searchParams;
    expect(p.has("portal_version")).toBe(false);
    const q = (p.get("q") || "").toLowerCase();
    return route.fulfill({
      json: {
        view: "AdmissionView",
        data: {
          ...base,
          mfa_enabled: true,
          observed_at: new Date().toISOString(),
          page: 1,
          has_next: false,
          categories: [],
          selected_app: p.get("app") === "a" ? app : null,
          rows: [app, finance].filter((item) => item.code.includes(q)),
        },
      },
    });
  });
  await page.goto(path);
  const open = page.getByRole("button", { name: "打开应用", exact: true });
  await expect(open).toHaveCount(1);
  const form = page.locator('form[action="/account/applications/a/open"]');
  await expect(form).toHaveAttribute("method", "post");
  await expect(form).toHaveAttribute("rel", "noopener noreferrer");
  await expect(form.locator('input[name="csrf_token"]')).toHaveValue(
    "csrf-test",
  );
  await page.getByLabel("搜索应用").fill("finance");
  await expect(open).toHaveCount(0);
  await expect(page.getByText("财务", { exact: true })).toBeVisible();
  await page.getByLabel("搜索应用").fill("DESIGN");
  await expect(open).toHaveCount(1);
  await page.getByRole("button", { name: "应用详情", exact: true }).click();
  const submitted = waitForPost(page, "/account/applications/a/mfa");
  await page
    .getByRole("button", { name: "开启此应用的 MFA", exact: true })
    .click();
  expect(
    Object.fromEntries(new URLSearchParams((await submitted).postData()!)),
  ).toMatchObject({ action: "enable_mfa", csrf_token: "csrf-test" });
});

test("permission assignment checks dependencies and submits explicit application grants", async ({
  page,
}) => {
  await page.setViewportSize({ width: 375, height: 812 });
  const appName = "ApplicationWithALongName".repeat(4);
  let revision = 2;
  const views = {
    "/dashboard/admins": {
      view: "AdminRolesView",
      data: {
        ...base,
        rows: [
          {
            user_id: "admin-1",
            username: "operator",
            role: "admin",
            grants: { revision: 2, global_permissions: [], app_grants: {} },
          },
        ],
        apps: [
          ["app-1", "alpha", appName],
          ["app-2", "beta", "应用 B"],
          ["app-3", "gamma", "应用 C"],
        ],
        catalog: [
          {
            code: "apps.read",
            scope: "app",
            name: "应用查询",
            dependencies: [],
            risk: "",
          },
          {
            code: "clients.read",
            scope: "app",
            name: "客户端查询",
            dependencies: ["apps.read"],
            risk: "",
          },
          {
            code: "clients.manage",
            scope: "app",
            name: "客户端管理",
            dependencies: ["clients.read"],
            risk: "高影响",
          },
        ],
      },
    },
  };
  await mock(page, views);
  await page.route("**/dashboard/admins", (route) =>
    !route.request().headers().accept?.includes("application/json")
      ? route.fallback()
      : route.fulfill({
          json: {
            ...views["/dashboard/admins"],
            data: {
              ...views["/dashboard/admins"].data,
              rows: [
                {
                  ...views["/dashboard/admins"].data.rows[0],
                  grants: { revision, global_permissions: [], app_grants: {} },
                },
              ],
            },
          },
        }),
  );
  const { promise: pending, resolve: release } = Promise.withResolvers<void>();
  await page.route("**/dashboard/admins/admin-1/permissions", async (route) => {
    await pending;
    await route.fulfill({ json: { code: 0 } });
  });
  await page.goto("/dashboard/admins");
  const assignment = page.getByRole("button", { name: "分配权限 · operator" });
  const cancel = page.getByRole("button", { name: "取消", exact: true });
  await assignment.press("Enter");
  await expect(cancel).toBeFocused();
  await page.keyboard.press("Enter");
  await expect(assignment).toBeFocused();
  await page.keyboard.press("Enter");
  const appPicker = page.getByRole("combobox", {
    name: "选择应用",
    exact: true,
  });
  const emptyWidth = await appPicker.evaluate((element) => element.clientWidth);
  expect(emptyWidth).toBeGreaterThan(200);
  await appPicker.click();
  await page.getByRole("option", { name: appName }).click();
  await expect(page.getByRole("listbox")).toBeHidden();
  await expect(appPicker).toHaveText(appName);
  expect(
    await appPicker.evaluate((element) => [
      element.clientWidth,
      element.scrollWidth,
    ]),
  ).toEqual([emptyWidth, emptyWidth]);
  await page
    .getByRole("checkbox", { name: "客户端管理 (clients.manage)", exact: true })
    .check();
  await expect(
    page.getByRole("checkbox", { name: "应用查询 (apps.read)", exact: true }),
  ).toBeChecked();
  await expect(
    page.getByRole("checkbox", {
      name: "客户端查询 (clients.read)",
      exact: true,
    }),
  ).toBeChecked();
  const targetPicker = page.getByRole("combobox", { name: "目标应用" });
  expect(await targetPicker.evaluate((element) => element.clientWidth)).toBe(
    emptyWidth,
  );
  await targetPicker.click();
  await page.getByRole("option", { name: "应用 B" }).click();
  await page.keyboard.press("Escape");
  await expect(targetPicker).toHaveText("应用 B");
  await page.getByRole("button", { name: "全选其他应用" }).click();
  await expect(targetPicker).toHaveText("已选 2 个应用");
  await page.getByRole("button", { name: "复制勾选到已选应用" }).click();
  // Refreshing while editing must not submit an old draft with a new revision.
  revision = 3;
  const refreshed = page.waitForResponse(
    (r) => new URL(r.url()).pathname === "/dashboard/admins",
  );
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  await refreshed;
  await page.getByRole("button", { name: "预览权限变更" }).click();
  const submitted = waitForPost(page, "/dashboard/admins/admin-1/permissions");
  await page.getByRole("button", { name: "确认保存" }).click();
  await expect(
    page.getByRole("checkbox", {
      name: "客户端管理 (clients.manage)",
      exact: true,
    }),
  ).toBeDisabled();
  await expect(
    page.getByRole("combobox", { name: "选择应用", exact: true }),
  ).toBeDisabled();
  await expect(assignment).toBeDisabled();
  release();
  expect((await submitted).postDataJSON()).toEqual({
    revision: 2,
    csrf_token: "csrf-test",
    global_permissions: [],
    app_grants: [
      {
        app_id: "app-1",
        permissions: ["apps.read", "clients.manage", "clients.read"],
      },
      {
        app_id: "app-2",
        permissions: ["apps.read", "clients.manage", "clients.read"],
      },
      {
        app_id: "app-3",
        permissions: ["apps.read", "clients.manage", "clients.read"],
      },
    ],
  });
  await expect(assignment).toBeFocused();
});

test("organization invitations require a selection and submit only the user ID and role", async ({
  page,
}) => {
  const path = "/account/tenants/org";
  await mock(page, {
    [path]: {
      view: "TenantDetailView",
      data: {
        email_invitations: [],
        email_page: 1,
        email_total_pages: 0,
        ...base,
        tenant: {
          id: "org",
          name: "设计组织",
          kind: "organization",
          role: "owner",
          status: "active",
          max_members: 20,
        },
        members: { rows: [], page: 1, total_pages: 1, q: "" },
        member_count: 1,
        apps: [],
        invitations: [],
        can_invite: true,
      },
    },
  });
  await page.route("**/org/invitees", (route) => {
    const params = new URLSearchParams(route.request().postData()!);
    expect(params.get("csrf_token")).toBe("csrf-test");
    const users =
      params.get("q") === "ali" ? [{ id: "u1", username: "alice" }] : [];
    return route.fulfill({ json: { code: 0, data: { users } } });
  });
  await page.goto(path);
  await page.getByRole("button", { name: "邀请成员" }).click();
  const dialog = page.getByRole("dialog");
  const search = dialog.getByRole("combobox", { name: "搜索并选择用户" });
  const submit = dialog.getByRole("button", { name: "确认发送邀请" });
  await search.fill("ali");
  await expect(submit).toBeDisabled();
  await page.getByRole("option", { name: "alice" }).click();
  await expect(submit).toBeEnabled();
  await search.fill("alice@example.test");
  await expect(submit).toBeDisabled();
  await search.fill("ali");
  await page.getByRole("option", { name: "alice" }).click();
  const sent = page.waitForRequest((r) => r.url().endsWith("/org/invitations"));
  await submit.click();
  expect((await sent).postDataJSON()).toEqual({
    user_id: "u1",
    role: "member",
    csrf_token: "csrf-test",
  });
});

test("closing a user picker cancels queued searches and reopening uses the current input", async ({
  page,
}) => {
  await page.clock.install();
  await mock(page, {
    "/dashboard/admins": {
      view: "AdminRolesView",
      data: {
        ...base,
        current_user_id: "admin",
        rows: [],
        apps: [],
        catalog: [],
        page: 1,
        total_pages: 1,
      },
    },
  });
  const queries: string[] = [];
  await page.route("**/dashboard/admins/users?q=*", (route) => {
    queries.push(new URL(route.request().url()).searchParams.get("q")!);
    return route.fulfill({
      json: { users: [{ id: "member", username: "alice" }] },
    });
  });
  await page.goto("/dashboard/admins");
  const picker = page.getByRole("combobox", { name: "搜索并选择用户" });
  await picker.fill("discard");
  await picker.press("Escape");
  await expect(picker).toHaveAttribute("aria-expanded", "false");
  await page.clock.fastForward(500);
  await picker.fill("ali");
  await page.clock.fastForward(500);
  await expect(page.getByRole("option", { name: "alice" })).toBeVisible();
  expect(queries).toEqual(["ali"]);
});

test("administrator roles require a searched user and expose removal as an action", async ({
  page,
}) => {
  await mock(page, {
    "/dashboard/admins": {
      view: "AdminRolesView",
      data: {
        ...base,
        current_user_id: "admin-1",
        page: 1,
        total_pages: 1,
        apps: [],
        catalog: [],
        rows: [
          {
            user_id: "admin-1",
            username: "operator",
            role: "super_admin",
            grants: null,
          },
        ],
      },
    },
  });
  await page.route("**/dashboard/admins/users?q=*", async (route) => {
    expect(await route.request().headerValue("accept-language")).toBe("zh-CN");
    return route.fulfill({
      json: {
        users: [
          { id: "admin-1", username: "operator" },
          { id: "user-2", username: "alice" },
        ],
      },
    });
  });
  await page.goto("/dashboard/admins");
  await expect(
    page.getByRole("button", { name: "移除管理员", exact: true }),
  ).toBeDisabled();
  await expect(
    page.getByRole("button", { name: "保存更改", exact: true }),
  ).toBeDisabled();
  await page.getByRole("combobox", { name: "搜索并选择用户" }).fill("ali");
  await expect(
    page.getByRole("option", { name: "operator", exact: true }),
  ).toHaveAttribute("aria-disabled", "true");
  await page.getByRole("option", { name: "alice", exact: true }).click();
  await page
    .getByRole("combobox", { name: "角色", exact: true })
    .last()
    .click();
  await expect(page.getByRole("option", { name: "移除管理员" })).toHaveCount(0);
  await page.getByRole("option", { name: "普通管理员", exact: true }).click();
  const submitted = waitForPost(page, "/dashboard/admins");
  await page.getByRole("button", { name: "保存更改", exact: true }).click();
  expect((await submitted).postDataJSON()).toEqual({
    user_id: "user-2",
    role: "admin",
    csrf_token: "csrf-test",
  });
  await expect(
    page.getByRole("combobox", { name: "搜索并选择用户" }),
  ).toHaveValue("");
  await page
    .getByRole("textbox", { name: "搜索用户名", exact: true })
    .fill("operator");
  await page
    .getByRole("textbox", { name: "搜索用户名", exact: true })
    .press("Enter");
  await expect(page).toHaveURL(/q=operator/);
  await page
    .getByRole("combobox", { name: "角色", exact: true })
    .first()
    .click();
  await page.getByRole("option", { name: "超级管理员", exact: true }).click();
  await expect(page).toHaveURL(/role=super_admin/);
});

test("provider presets remain editable and switching clears protocol settings while preserving credentials", async ({
  page,
}) => {
  await mock(page, {
    "/dashboard/providers/new": {
      view: "ProviderFormView",
      data: { ...base, mode: "create", form: {} },
    },
  });
  await page.goto("/dashboard/providers/new");
  const clientId = page.getByRole("textbox", {
    name: "Client ID",
    exact: true,
  });
  const issuer = page.getByRole("textbox", { name: "Issuer", exact: true });
  const choose = async (name: string) => {
    await page
      .getByRole("combobox", { name: "服务商预设", exact: true })
      .click();
    await page.getByRole("option", { name, exact: true }).click();
  };
  await choose("Google");
  await expect(issuer).not.toBeVisible();
  await clientId.fill("client-from-console");
  await choose("Microsoft Entra ID");
  await page.getByRole("textbox", { name: "目录（租户）ID" }).fill("common");
  await page.getByRole("button", { name: "保存更改" }).click();
  await expect(page.getByRole("alert")).toContainText("格式为 GUID");
  await choose("Google");
  await expect(clientId).toHaveAccessibleDescription(/服务商应用控制台/);
  await expect(
    page.getByRole("checkbox", { name: "启用此身份提供方" }),
  ).toHaveAccessibleDescription(/草稿/);
  await page
    .getByRole("button", { name: "可选与高级配置", exact: true })
    .click();
  await expect(issuer).toHaveValue("https://accounts.google.com");
  await clientId.fill("client-from-console");
  await page
    .getByLabel("Client Secret", { exact: true })
    .fill("secret-from-console");
  await page.getByRole("checkbox", { name: "启用此身份提供方" }).uncheck();
  await choose("Microsoft Entra ID");
  const tenant = page.getByRole("textbox", {
    name: "目录（租户）ID",
    exact: true,
  });
  await tenant.fill("common");
  expect(
    await tenant.evaluate((element: HTMLInputElement) =>
      element.checkValidity(),
    ),
  ).toBe(false);
  await expect(issuer).toHaveValue("");
  const tenantId = "11111111-2222-3333-4444-555555555555";
  await tenant.fill(tenantId);
  await expect(issuer).toHaveValue(
    `https://login.microsoftonline.com/${tenantId}/v2.0`,
  );
  await expect(page.getByLabel("令牌端点", { exact: true })).toHaveValue(
    `https://login.microsoftonline.com/${tenantId}/oauth2/v2.0/token`,
  );
  await expect(page.getByLabel("UserInfo 端点", { exact: true })).toHaveValue(
    "https://graph.microsoft.com/oidc/userinfo",
  );
  await expect(page.getByLabel("退出端点", { exact: true })).toHaveCount(0);
  await choose("GitHub");
  await expect(tenant).toHaveCount(0);
  await expect(page.getByLabel("退出端点", { exact: true })).toHaveCount(0);
  await expect(issuer).toHaveCount(0);
  await expect(page.getByLabel("JWKS URI", { exact: true })).toHaveCount(0);
  await expect(page.getByLabel("扩展配置 JSON", { exact: true })).toHaveValue(
    /api.github.com\/user\/emails/,
  );
  await choose("微信开放平台（网站扫码登录）");
  await expect(page.getByLabel("权限范围", { exact: true })).toHaveValue(
    "snsapi_login",
  );
  await expect(page.getByLabel("扩展配置 JSON", { exact: true })).toHaveCount(
    0,
  );
  await choose("GitLab.com");
  await expect(clientId).toHaveValue("client-from-console");
  await expect(page.getByLabel("Client Secret", { exact: true })).toHaveValue(
    "secret-from-console",
  );
  await expect(
    page.getByRole("checkbox", { name: "启用此身份提供方" }),
  ).not.toBeChecked();
  await page
    .getByRole("textbox", { name: "显示名称", exact: true })
    .fill("公司 GitLab");
  await page
    .getByLabel("授权端点", { exact: true })
    .fill("https://gitlab.example.test/oauth/authorize");
  const submitted = waitForPost(page, "/dashboard/providers/new");
  await page.getByRole("button", { name: "保存更改", exact: true }).click();
  expect((await submitted).postDataJSON()).toMatchObject({
    code: "gitlab",
    kind: "oidc",
    name: "公司 GitLab",
    issuer: "https://gitlab.com",
    authorization_endpoint: "https://gitlab.example.test/oauth/authorize",
    client_id: "client-from-console",
    client_secret: "secret-from-console",
    enabled: "false",
    scopes: "openid,profile,email",
    settings: "{}",
  });
});

test("group invitations use the shared delivery form and explain automatic membership", async ({
  page,
}) => {
  const path = "/dashboard/groups/engineering";
  const link =
    "https://sso.example.test/sso/register?entry=enrollment#token=group";
  await mock(page, {
    [path]: {
      view: "AccessGroupDetailView",
      data: {
        ...base,
        id: "engineering",
        name: "研发组",
        status: "active",
        invitation_domains: ["example.test"],
        rows: [],
        page: 1,
        total_pages: 1,
      },
    },
    "/sso/register": {
      view: "EnrollmentView",
      data: {
        ...enrollmentFields,
        ...base,
        mode: "invite_only",
        status: "ready",
        group_invitation: true,
        email: "new@example.test",
        flow: "registration",
      },
    },
  });
  await page.route("**/dashboard/invitations", (route) =>
    route.fulfill({
      json: {
        code: 0,
        data: { secret: link, purpose: "invitation_activation" },
      },
    }),
  );
  await page.goto(path);
  await page.getByRole("button", { name: "创建邀请" }).click();
  const dialog = page.getByRole("dialog", { name: "创建邀请 · 研发组" });
  await dialog.getByRole("combobox", { name: "交付方式" }).click();
  await page.getByRole("option", { name: "手动分享链接（指定邮箱）" }).click();
  await dialog.getByLabel("邀请邮箱").fill("new@example.test");
  const submitted = waitForPost(page, "/dashboard/invitations");
  await dialog.getByRole("button", { name: "创建邀请" }).click();
  expect((await submitted).postDataJSON()).toEqual({
    group: "engineering",
    delivery: "manual",
    email: "new@example.test",
    reason: "",
    csrf_token: base.csrf_token,
  });
  await expect(page.getByLabel("激活链接", { exact: true })).toHaveValue(link);
  await page.goto("/sso/register");
  await expect(
    page.getByText("创建账号后，你将自动加入受邀用户组。"),
  ).toBeVisible();
  await expect(page.getByRole("button", { name: "创建账号" })).toBeVisible();
  await expect(page.getByRole("link", { name: "登录已有账户" })).toHaveCount(0);
});

test("group membership changes preview the remaining access before committing", async ({
  page,
}) => {
  const path = "/dashboard/groups/engineering";
  let revision = 1;
  let reason = "转岗";
  let incomplete = true;
  await mock(page, {});
  await page.route("**" + path, async (route) => {
    const request = route.request();
    if (!request.headers().accept?.includes("application/json"))
      return route.continue();
    if (request.method() === "GET") {
      return route.fulfill({
        json: {
          view: "AccessGroupDetailView",
          data: {
            ...base,
            id: "engineering",
            name: "研发组",
            code: "dev",
            status: "active",
            page: 1,
            total_pages: 1,
            revision,
            rows:
              revision === 1
                ? [{ id: "u", name: "alice", expires_at: null }]
                : [],
          },
        },
      });
    }
    const body = new URLSearchParams(request.postData()!);
    expect(body.get("csrf_token")).toBe(base.csrf_token);
    const change = JSON.parse(body.get("change")!);
    if (change.action === "disable") {
      return route.fulfill({
        json: {
          code: 0,
          data: {
            preview_digest: "disable",
            revoked_invitations: 2,
            before: [],
            after: [],
          },
        },
      });
    }
    expect(change).toMatchObject({
      action: "remove_member",
      ids: ["u"],
      revision: 1,
      reason,
    });
    if (!change.preview_digest) {
      const before = [{ username: "alice", app: "Wiki", origin: "explicit" }];
      return route.fulfill({
        json: {
          code: 0,
          data: incomplete
            ? { preview_digest: "incomplete" }
            : {
                preview_digest: "preview",
                before,
                after: before,
                revoked_invitations: 0,
              },
        },
      });
    }
    expect(change.preview_digest).toBe("preview");
    revision++;
    return route.fulfill({ json: { code: 0 } });
  });
  await page.goto(path);
  const remove = page.getByRole("button", { name: "移除", exact: true });
  const preview = page.getByRole("button", { name: "预览变更" });
  await remove.click();
  await page.getByLabel("备注（选填）").fill(reason);
  await preview.click();
  await expect(page.getByRole("alert")).toContainText("服务响应异常");
  await expect(page.getByRole("button", { name: "确认变更" })).toHaveCount(0);
  incomplete = false;
  await preview.click();
  await expect(page.getByText("备注 · 转岗")).toBeVisible();
  await page.getByRole("button", { name: "取消" }).click();
  reason = "";
  await remove.click();
  await preview.click();
  await expect(page.getByText("alice · Wiki")).toBeVisible();
  await expect(page.getByText(/^备注/)).toHaveCount(0);
  await page.getByRole("button", { name: "确认变更" }).click();
  await expect(page.getByText("alice", { exact: true })).toHaveCount(0);
  expect(revision).toBe(2);
  await page.getByRole("button", { name: "停用", exact: true }).click();
  await preview.click();
  await expect(page.getByText(/将撤销 2 份未完成的邀请/)).toBeVisible();
});

test("closing a group change cancels the pending preview including redirects", async ({
  page,
}) => {
  const path = "/dashboard/groups/team";
  await mock(page, {
    [path]: {
      view: "AccessGroupDetailView",
      data: {
        ...base,
        id: "team",
        name: "Team",
        status: "active",
        rows: [],
        page: 1,
        total_pages: 1,
        revision: 1,
      },
    },
  });
  const blocked = Promise.withResolvers<void>();
  await page.route("**" + path, async (route) => {
    if (route.request().method() !== "POST") return route.fallback();
    await blocked.promise;
    await route.fulfill({ json: { redirect: "/account/login" } });
  });
  await page.goto(path);
  await page.getByRole("button", { name: "停用", exact: true }).click();
  const started = waitForPost(page, path);
  await page.getByRole("button", { name: "预览变更" }).click();
  const preview = await started;
  try {
    await page.getByRole("button", { name: "取消" }).click();
    await expect(page.getByRole("dialog")).toHaveCount(0);
    await expect.poll(() => preview.failure()).toBeTruthy();
  } finally {
    blocked.resolve();
  }
  await expect(page).toHaveURL(path);
});

test("group candidates are queried only for an open picker and a current term", async ({
  page,
}) => {
  const path = "/dashboard/groups/team";
  await mock(page, {
    [path]: {
      view: "AccessGroupDetailView",
      data: {
        ...base,
        id: "team",
        name: "Team",
        status: "active",
        rows: [],
        page: 1,
        total_pages: 1,
        revision: 1,
      },
    },
  });
  const queries: string[] = [];
  const pending = Promise.withResolvers<void>();
  await page.route("**" + path + "/candidates?*", async (route) => {
    const q = new URL(route.request().url()).searchParams.get("q")!;
    queries.push(q);
    if (q === "older") await pending.promise;
    await route.fulfill({
      json: { code: 0, data: { options: [{ id: q, name: q }] } },
    });
  });
  await page.clock.install();
  await page.goto(path);
  await page.getByRole("button", { name: "添加成员" }).click();
  const picker = page.getByRole("combobox", { name: "选择成员" });
  await expect(picker).toBeVisible();
  await page.clock.fastForward(500);
  expect(queries).toEqual([]);
  await picker.fill("older");
  await page.clock.fastForward(300);
  await expect.poll(() => queries).toEqual(["older"]);
  try {
    await picker.fill("ne");
    await picker.fill("newest");
    await page.clock.fastForward(300);
    await expect(page.getByRole("option", { name: "newest" })).toBeVisible();
  } finally {
    pending.resolve();
  }
  await page.getByRole("option", { name: "newest" }).click();
  await page.clock.fastForward(500);
  await expect(page.getByRole("button", { name: "预览变更" })).toBeEnabled();
  expect(queries).toEqual(["older", "newest"]);
});
