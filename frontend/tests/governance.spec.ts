import { expect, test, type Page } from "@playwright/test";

const layout = {
  user_username: "operator",
  user_name: "Operator",
  can_access_dashboard: true,
  admin_access: {
    super_admin: true,
    revision: 1,
    app_grants: {},
    global_permissions: [],
  },
};
const base = { csrf_token: "test-csrf", layout };
const app = {
  id: "app",
  code: "studio",
  spaces: [],
  name: "Studio",
  system: false,
  status: "active",
};
const client = {
  id: "client",
  identifier: "test-bff",
  type: "confidential",
  credential_owner: "Team",
  credential_revision: 4,
  secret_ttl_days: 30,
  redirect_uris: [],
  grant_types: ["authorization_code"],
  scopes: ["openid"],
  status: "active",
};
const team = {
  id: "team",
  name: "Engineering",
  status: "active",
  kind: "organization",
  role: "owner",
};
const approvals = { registrations: 0, tenants: 1, apps: {} };

async function fixture(
  page: Page,
  get: (url: URL) => unknown,
  post?: (url: URL, values: Record<string, string>) => unknown,
) {
  const writes: { path: string; values: Record<string, string> }[] = [];
  await page.route("**/*", async (route) => {
    const r = route.request();
    if (!r.headers().accept?.includes("application/json"))
      return route.continue();
    const u = new URL(r.url());
    if (r.method() === "POST") {
      const values = Object.fromEntries(
        new URLSearchParams(r.postData() ?? ""),
      );
      writes.push({ path: u.pathname, values });
      return route.fulfill({ json: post?.(u, values) ?? { code: 0 } });
    }
    if (u.pathname === "/account/messages/summary")
      return route.fulfill({ json: { code: 0, data: { unread_count: 0 } } });
    if (u.pathname === "/dashboard/pending-approvals")
      return route.fulfill({
        json: { code: 0, data: { approvals, approval_apps: [] } },
      });
    await route.fulfill({ json: get(u) });
  });
  return writes;
}
async function fit(page: Page) {
  expect(
    await page.evaluate(
      () => document.documentElement.scrollWidth - innerWidth,
    ),
  ).toBeLessThanOrEqual(0);
}
for (const [width, locale] of [
  [390, "zh-CN"],
  [1440, "en"],
] as const) {
  test(`invitation first sign-in is explicit and bound to one space ${width}`, async ({
    page,
  }) => {
    await page.clock.install({ time: new Date("2030-01-01T00:00:00Z") });
    let expired = false;
    await page.setViewportSize({ width, height: 900 });
    await page.addInitScript(
      (lang) => localStorage.setItem("pero.lang", lang),
      locale,
    );
    const selected_app = {
      ...app,
      enforce_mfa: true,
      status: null,
      organization_only: true,
      uses_client: false,
      has_space: false,
      invited: {
        id: "invite",
        tenant_id: team.id,
        name: team.name,
        host: "studio.test",
        expires_at: "2030-01-01T00:01:00Z",
      },
      guidance: [{ ...team, next: "login" }],
    };
    const writes = await fixture(page, () => ({
      view: "AdmissionView",
      data: {
        ...base,
        rows: [],
        categories: [],
        page: 1,
        observed_at: "2030-01-01T00:00:00Z",
        selected_app: expired
          ? { ...selected_app, invited: undefined }
          : selected_app,
      },
    }));
    await page.goto(
      "/account/applications?app=app&space=team&invitation=invite",
    );
    const modal = page.getByRole("dialog");
    await expect(modal.getByText(team.name)).toBeVisible();
    const setup = await modal
      .locator('a[href^="/account/security?"]')
      .getAttribute("href");
    expect(new URL(setup!, page.url()).searchParams.get("redirect")).toBe(
      "/account/applications?app=app&space=team&invitation=invite",
    );
    const open = modal.getByRole("button", { name: /studio.test/ });
    await expect(open).toBeVisible();
    expect(
      await open.evaluate((node) =>
        Object.fromEntries(new FormData(node.closest("form")!)),
      ),
    ).toEqual({
      csrf_token: "test-csrf",
      tenant_id: "team",
      invitation_id: "invite",
    });
    expired = true;
    await page.clock.fastForward(61_000);
    await expect(open).toHaveCount(0);
    await expect(modal).toBeVisible();
    expect(writes).toEqual([]);
    await fit(page);
  });

  test(`offboarding requires typed confirmation and the preview token ${width}`, async ({
    page,
  }) => {
    await page.setViewportSize({ width, height: 900 });
    await page.addInitScript(
      (lang) => localStorage.setItem("pero.lang", lang),
      locale,
    );
    const current = {
      id: "target",
      username: "target",
      status: "active",
      pending: 0,
      sessions: 2,
      admin: null,
      groups: [],
      organizations: [{ ...team, role: "member" }],
      apps: [],
    };
    const writes = await fixture(
      page,
      (u) =>
        u.pathname.endsWith("lifecycle")
          ? {
              view: "UserLifecycleView",
              data: { ...base, current, groups: [], q: "" },
            }
          : {
              view: "UserDetailView",
              data: {
                ...base,
                user: current,
                access_list: [],
                all_apps: [],
                identities: [],
              },
            },
      () => ({
        code: 0,
        data: {
          baseline: current,
          proposed: {
            ...current,
            status: "disabled",
            sessions: 0,
            organizations: [],
          },
          preview_digest: "bound",
        },
      }),
    );
    await page.goto("/dashboard/users/target/lifecycle");
    await page
      .getByRole("checkbox", { name: /离职并收回|Offboard and revoke/ })
      .check();
    await page.getByLabel(/变更原因|Reason or ticket/).fill("HR-12");
    await page.getByRole("button", { name: /预览影响|Preview impact/ }).click();
    const confirm = page.getByRole("button", {
      name: /确认离职|Confirm offboarding/,
    });
    await expect(confirm).toBeDisabled();
    expect(writes).toHaveLength(1);
    await fit(page);
    await page.getByLabel(/输入用户名|Enter username/).fill("target");
    await confirm.click();
    await expect(page).toHaveURL(/users\/target$/);
    expect(JSON.parse(writes[1].values.change)).toMatchObject({
      offboard: true,
      confirmation: "target",
      preview_digest: "bound",
      reason: "HR-12",
    });
  });
}

test("group search preserves a transfer draft only for its operator and target", async ({
  page,
}) => {
  let operator = "first";
  const group = { id: "new", name: "Engineering", code: "eng" };
  const current = {
    id: "target",
    username: "target",
    status: "active",
    pending: 0,
    sessions: 1,
    groups: [{ id: "old", name: "Support", code: "support", enabled: true }],
    organizations: [],
    apps: [],
  };
  const writes = await fixture(
    page,
    (url) => ({
      view: "UserLifecycleView",
      data: {
        ...base,
        layout: { ...layout, inbox_scope: operator },
        current,
        q: url.searchParams.get("q") ?? "",
        groups: url.searchParams.get("q") === "eng" ? [group] : [],
      },
    }),
    () => ({
      code: 0,
      data: {
        baseline: current,
        proposed: { ...current, groups: [group] },
        preview_digest: "bound",
      },
    }),
  );
  await page.goto("/dashboard/users/target/lifecycle");
  const remove = page.getByRole("checkbox", { name: /Support/ });
  const reason = page.getByLabel("变更原因或工单号");
  const search = page.getByLabel("按名称或标识搜索用户组");
  await remove.check();
  await reason.fill("HR-428");
  await search.fill("eng");
  await search.press("Enter");
  await expect(page).toHaveURL(/lifecycle\?q=eng$/);
  await expect(remove).toBeChecked();
  await expect(reason).toHaveValue("HR-428");
  await page.getByRole("combobox", { name: "加入用户组" }).click();
  await page.getByRole("option", { name: /Engineering/ }).click();
  await page.getByRole("button", { name: "预览影响" }).click();
  await expect(page.getByRole("button", { name: "确认变更" })).toBeVisible();
  expect(JSON.parse(writes[0].values.change)).toMatchObject({
    add_group: "new",
    remove_groups: ["old"],
    reason: "HR-428",
  });
  operator = "second";
  await page.goBack();
  await expect(page).toHaveURL(/\/target\/lifecycle$/);
  await expect(remove).not.toBeChecked();
  await expect(reason).toHaveValue("");
  expect(writes).toHaveLength(1);
});

test("approved individual application takes the personal space over the default organization", async ({
  page,
}) => {
  const selected_app = {
    ...app,
    request_status: "approved",
    uses_client: true,
    has_space: true,
    entry_host: "app.test",
    spaces: [team, { id: "mine", kind: "personal", name: "Private" }],
    default_tenant_id: "team",
  };
  await fixture(page, (u) =>
    u.pathname === "/account/requests"
      ? {
          view: "AccountRequestsView",
          data: {
            ...base,
            target_id: "review",
            applications: [
              {
                id: "review",
                app_id: app.id,
                app_name: app.name,
                status: "approved",
              },
            ],
            invitations: [],
          },
        }
      : {
          view: "AdmissionView",
          data: {
            ...base,
            rows: [],
            page: 1,
            categories: [],
            selected_app,
          },
        },
  );
  await page.goto("/account/requests?request=review");
  await page.getByRole("link", { name: "前往应用" }).click();
  await expect(page.getByRole("dialog").getByRole("combobox")).toContainText(
    "个人空间",
  );
  await expect(page.locator('input[name="tenant_id"]')).toHaveValue("mine");
});

test("one desk filters by kind and binds decisions to the exact request", async ({
  page,
}) => {
  await page.setViewportSize({ width: 375, height: 812 });
  const row = {
    request_id: "review",
    event_id: "review",
    kind: "organization",
    tenant_id: team.id,
    tenant_name: team.name,
    app_id: "app",
    app_name: "Studio",
    applicant: "owner",
    urgent: true,
    can_approve: true,
    note: "need seats",
    status: "pending",
  };
  const writes = await fixture(page, (u) => ({
    view: "ApprovalQueueView",
    data: {
      ...base,
      approvals,
      approval_apps: [],
      review: {
        page: 1,
        more: false,
        items: [
          u.searchParams.get("status") === "history"
            ? { ...row, status: "rejected", reason: "try later", urgent: false }
            : row,
        ],
      },
    },
  }));
  await page.goto("/dashboard/approvals");
  await expect(page.getByText("优先处理")).toBeVisible();
  await fit(page);
  await page.getByRole("button", { name: "拒绝", exact: true }).click();
  const modal = page.getByRole("dialog");
  await modal.getByLabel("拒绝原因").fill("try later");
  await modal.locator("button[type=submit]").click();
  await expect(modal).toBeHidden();
  expect(writes[0]).toEqual({
    path: "/dashboard/tenants/team/applications/app",
    values: {
      csrf_token: "test-csrf",
      action: "reject",
      reason: "try later",
      request_id: "review",
    },
  });
  await page.getByRole("combobox", { name: "审批状态" }).click();
  await page.getByRole("option", { name: "审批历史" }).click();
  await page.getByRole("button", { name: "查询", exact: true }).click();
  await expect(page.getByText("try later")).toBeVisible();
  await expect(
    page.getByRole("button", { name: "拒绝", exact: true }),
  ).toHaveCount(0);
});

test("app policy and secret lifetime changes include explicit targets and revisions", async ({
  page,
}) => {
  const writes = await fixture(page, () => ({
    view: "AppDetailView",
    data: { ...base, app: { ...app, enforce_mfa: false }, clients: [client] },
  }));
  await page.goto("/dashboard/apps/app");
  await page.getByRole("button", { name: "强制双重验证" }).click();
  const modal = page.getByRole("dialog");
  await modal.getByRole("button", { name: "确认" }).click();
  await expect(modal).toBeHidden();
  expect(writes[0].values.enabled).toBe("true");
  await page.getByRole("button", { name: "更多操作" }).click();
  await page.getByRole("menuitem", { name: "凭据策略" }).click();
  await modal.getByLabel("密钥有效天数").fill("60");
  await modal.locator("button[type=submit]").click();
  await expect(modal).toBeHidden();
  expect(writes[1]).toMatchObject({
    path: "/dashboard/clients/client/credentials",
    values: { days: "60", revision: "4", owner: "Team" },
  });
});

test("delegated operator only sees app-scoped delivery history and no retry control", async ({
  page,
}) => {
  const reads: string[] = [];
  page.on("request", (request) => {
    const { pathname } = new URL(request.url());
    if (pathname.includes("/deliveries/")) reads.push(pathname);
  });
  const restricted = {
    ...layout,
    admin_access: {
      ...layout.admin_access,
      super_admin: false,
      app_grants: {
        app: [
          "apps.read",
          "clients.read",
          "clients.diagnose",
          "deliveries.read",
        ],
      },
    },
  };
  await fixture(page, (u) =>
    u.pathname.includes("/deliveries/")
      ? {
          rows: [
            {
              id: "delivery",
              identifier: "only-this-client",
              status: "retrying",
              attempts: 2,
              can_retry: true,
            },
          ],
          next: null,
          summary: null,
        }
      : {
          view: "AppDetailView",
          data: { ...base, layout: restricted, app, clients: [client] },
        },
  );
  await page.goto("/dashboard/apps/app");
  await expect(
    page.getByRole("link", { name: "接入向导与诊断" }),
  ).toBeVisible();
  expect(reads).toEqual([]);
  await page.getByRole("button", { name: "应用投递记录" }).click();
  await expect(page.getByText("only-this-client")).toHaveCount(2);
  expect(reads.sort()).toEqual([
    "/dashboard/apps/app/deliveries/account-sync",
    "/dashboard/apps/app/deliveries/logout",
  ]);
  await expect(page.getByText("立即重试")).toHaveCount(0);
  await expect(page.getByText("强制双重验证")).toHaveCount(0);
});

test("organization email invitations are a separate explicit flow", async ({
  page,
}) => {
  const writes = await fixture(page, () => ({
    view: "TenantDetailView",
    data: {
      email_invitations: [],
      email_page: 1,
      email_total_pages: 0,
      ...base,
      tenant: team,
      member_count: 1,
      members: { rows: [], total: 1, total_pages: 1, page: 1, q: "" },
      apps: [],
      can_invite: true,
      email_enabled: true,
      invitations: [],
    },
  }));
  await page.goto("/account/tenants/team");
  await page.getByRole("button", { name: "邀请成员", exact: true }).click();
  await page.getByRole("button", { name: "通过邮箱邀请" }).click();
  const emails = page.getByLabel("受邀邮箱");
  await emails.fill(
    Array.from({ length: 11 }, (_, n) => `user${n}@example.test`).join("\n"),
  );
  await expect(
    page.getByRole("button", { name: "确认发送邀请" }),
  ).toBeDisabled();
  await emails.fill("a@example.test\nb@example.test， A@EXAMPLE.test");
  await page.getByRole("button", { name: "确认发送邀请" }).click();
  await expect(page.getByRole("dialog")).toBeHidden();
  expect(writes[0]).toMatchObject({
    path: "/account/tenants/team/email-invitations",
    values: { role: "member", emails: "a@example.test\nb@example.test" },
  });
});

test("an administrator can replace the authenticator without first disabling it", async ({
  page,
}) => {
  await page.setViewportSize({ width: 390, height: 844 });
  const security = {
    view: "SecurityView",
    data: {
      ...base,
      enabled: true,
      required: true,
      pending: false,
      recovery: false,
      can_replace_authenticator: true,
      single_super_admin: true,
      providers: [],
      codes: [],
      redirect: "/account/security",
      readiness: { recovery_codes_remaining: 1, password_recovery: true },
      passkeys: [],
    },
  };
  const writes = await fixture(
    page,
    () => security,
    (_, v) =>
      v.action === "replace"
        ? {
            ...security,
            data: { ...security.data, secret: "test-secret", qr: "" },
          }
        : { ...security, data: { ...security.data, codes: ["test-recovery"] } },
  );
  await page.goto("/account/security");
  await expect(page.getByText(/当前只有一名/)).toBeVisible();
  await expect(page.getByText(/恢复码即将用完/)).toBeVisible();
  await page.getByRole("button", { name: "管理验证器" }).click();
  await expect(page.getByRole("button", { name: "关闭双重验证" })).toHaveCount(
    0,
  );
  await page.getByLabel("原验证器验证码").fill("123456");
  await page.getByRole("button", { name: "更换验证器" }).click();
  const confirm = page.getByRole("button", { name: "确认更换" });
  await page
    .locator("form")
    .filter({ has: confirm })
    .getByRole("textbox")
    .fill("789123");
  await confirm.click();
  await expect(page.getByText("保存恢复码")).toBeVisible();
  expect(writes.map((w) => [w.values.action, w.values.code])).toEqual([
    ["replace", "123456"],
    ["enable", "789123"],
  ]);
  await fit(page);
});

test("group onboarding stops on a rejected address and keeps only the unprocessed input", async ({
  page,
}) => {
  const writes = await fixture(
    page,
    () => ({
      view: "AccessGroupDetailView",
      data: {
        ...base,
        id: "group",
        name: "Ops",
        status: "active",
        invitation_domains: [],
        rows: [],
        page: 1,
        total_pages: 0,
      },
    }),
    (_, v) =>
      v.email === "second@example.test"
        ? { error: "invalid_email" }
        : { code: 0 },
  );
  await page.goto("/dashboard/groups/group");
  await page.getByRole("button", { name: "批量入职" }).click();
  const dialog = page.getByRole("dialog");
  await dialog
    .getByLabel("受邀邮箱")
    .fill(
      "first@example.test,First@Example.test\nsecond@example.test\nthird@example.test",
    );
  await dialog.getByRole("button", { name: "发送邀请", exact: true }).click();
  await expect(dialog.getByText(/已有 1 份邀请入队/)).toBeVisible();
  await expect(dialog.getByLabel("受邀邮箱")).toHaveValue(
    "second@example.test\nthird@example.test",
  );
  expect(writes.map((w) => [w.values.email, w.values.group])).toEqual([
    ["first@example.test", "group"],
    ["second@example.test", "group"],
  ]);
});
