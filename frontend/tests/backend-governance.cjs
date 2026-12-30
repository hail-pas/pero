// Only fixed stage labels may reach CI. Cookies and invitation links are test-only.
const { chromium, expect } = require("@playwright/test");
const assert = require("node:assert/strict");
const {
  PERO_BROWSER_URL: base,
  MEMBER_ID: member,
  APP_ID: app,
  TEAM_ID: team,
} = process.env;
let stage = "setup";

(async () => {
  assert.match(base, /^http:\/\/127\.0\.0\.1:\d+$/);
  const browser = await chromium.launch();
  async function open(session, width) {
    const page = await browser.newPage({
      locale: "zh-CN",
      viewport: { width, height: 900 },
    });
    page.setDefaultTimeout(9000);
    await page
      .context()
      .addCookies([
        { url: base, name: "pero_sso", value: session, httpOnly: true },
      ]);
    return page;
  }
  const button = (page, name) =>
    page.getByRole("button", { name, exact: true });
  const submit = (page) =>
    page.getByRole("dialog").last().locator("button[type=submit]").click();
  try {
    const applicant = await open(process.env.MEMBER_SESSION, 390);
    const admin = await open(process.env.ADMIN_SESSION, 1440);
    stage = "email-invite";
    const invitation = new URL(process.env.INVITE);
    assert.equal(invitation.origin, base);
    assert.ok(invitation.hash.startsWith("#token="));
    await applicant.goto(invitation.href);
    await applicant.waitForURL(base + "/sso/register");
    await button(applicant, "确认邮箱并继续").click();
    await button(applicant, "加入组织").click();
    await applicant.waitForURL(base + "/account/tenants/" + team);
    stage = "request";
    await applicant.goto(base + "/account/applications?app=" + app);
    await button(applicant, "申请访问").click();
    await applicant.getByLabel("申请说明").fill("review-demo");
    await submit(applicant);
    await applicant.getByText("申请待审批", { exact: true }).last().waitFor();
    stage = "approve";
    await admin.goto(base + "/dashboard/approvals?kind=join");
    await admin.getByText("review-demo", { exact: true }).waitFor();
    await button(admin, "批准").click();
    await admin.getByLabel("审批意见").fill("granted-demo");
    await submit(admin);
    await admin.getByText("没有匹配的申请").waitFor();
    stage = "return-to-app";
    await applicant.goto(base + "/account/requests");
    await applicant.getByText("granted-demo").waitFor();
    await applicant.getByRole("link", { name: "前往应用" }).click();
    await applicant.waitForURL(
      base + "/account/applications?app=" + app + "&space=personal",
    );
    await expect(applicant.getByRole("dialog")).toContainText("已开通");
    stage = "offboard";
    await admin.goto(base + "/dashboard/users/" + member + "/lifecycle");
    await admin.getByRole("checkbox", { name: "离职并收回全部权限" }).check();
    await admin.getByLabel("变更原因或工单号").fill("HR-test");
    await button(admin, "预览影响").click();
    await admin.getByLabel("输入用户名确认").fill("workflow_user");
    await button(admin, "确认离职并收权").click();
    await admin.waitForURL(base + "/dashboard/users/" + member);
    stage = "revoked";
    await applicant.goto(base + "/account/applications");
    await applicant.waitForURL((url) => url.pathname === "/account/login");
  } finally {
    await browser.close();
  }
})().catch(() => {
  console.log(stage);
  process.exitCode = 1;
});
