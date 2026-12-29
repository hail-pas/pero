const { chromium, expect } = require("@playwright/test");
let stage = "setup";
(async () => {
  const base = process.env.PERO_BROWSER_URL;
  if (!/^http:\/\/127\.0\.0\.1:\d+$/.test(base))
    throw Error("local fixture only");
  const browser = await chromium.launch();
  try {
    const context = await browser.newContext({ locale: "zh-CN" });
    await context.addCookies([
      {
        name: "pero_sso",
        value: process.env.DIAG_TEST_BROWSER,
        url: base,
        httpOnly: true,
      },
    ]);
    const page = await context.newPage();
    page.setDefaultTimeout(10000);
    stage = "navigation";
    await page.goto(`${base}/dashboard`);
    await page.getByRole("link", { name: "访问诊断", exact: true }).click();
    async function select(name, text) {
      await page.getByRole("combobox", { name }).fill(text);
      await page.getByRole("option", { name: new RegExp(text) }).click();
    }
    stage = "personal access";
    await select("诊断应用", "diag-lib");
    await select("诊断用户", "diag_reader");
    await page.getByRole("button", { name: "开始诊断" }).click();
    await expect(page.getByText("当前可进入", { exact: true })).toBeVisible();
    stage = "organization access";
    await select("诊断组织", "Library North");
    await page.getByRole("button", { name: "切换语言" }).first().click();
    await page.getByRole("menuitem", { name: /English/ }).click();
    await page.getByRole("button", { name: "Check access" }).click();
    await expect(
      page.getByText("Access denied now", { exact: true }),
    ).toBeVisible();
    await expect(page.getByText(/Session status unknown/)).toBeVisible();
    stage = "members link";
    await page
      .getByRole("link", { name: "Application members", exact: true })
      .click();
    stage = "member row link";
    await page
      .getByRole("row")
      .filter({ hasText: "diag_reader" })
      .getByRole("link", { name: "Access diagnostics", exact: true })
      .click();
    stage = "personal verdict from member row";
    await expect(
      page.getByText("Access available now", { exact: true }),
    ).toBeVisible();
  } finally {
    await browser.close();
  }
})().catch((error) => {
  console.log(
    stage,
    error.name,
    error.stack?.match(/backend-access-diagnostics.cjs:\d+/)?.[0],
  );
  process.exitCode = 1;
});
