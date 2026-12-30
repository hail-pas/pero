const { chromium, expect } = require("@playwright/test");
const assert = require("node:assert/strict");
let stage = "browser setup";
(async () => {
  const base = process.env.PERO_BROWSER_URL;
  assert.equal(new URL(base).hostname, "localhost");
  const browser = await chromium.launch();
  const context = await browser.newContext({ locale: "zh-CN" });
  const page = await context.newPage();
  page.setDefaultTimeout(9000);
  const session = await context.newCDPSession(page);
  await session.send("WebAuthn.enable");
  await session.send("WebAuthn.addVirtualAuthenticator", {
    options: {
      protocol: "ctap2",
      transport: "internal",
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation: true,
    },
  });
  const button = (name) => page.getByRole("button", { name, exact: true });
  const get = async (path) =>
    (
      await context.request.get(base + path, {
        headers: { Accept: "application/json" },
      })
    ).json();
  try {
    stage = "passkey enrollment";
    await page.goto(base + "/account/login?redirect=%2Faccount%2Fsecurity");
    await page.locator("[name=identifier]").fill("portal_tester");
    await page.locator("[name=password]").fill("BrowserTest123!");
    await page.locator("form button[type=submit]").click();
    await button("添加通行密钥").click();
    await expect(
      page.getByRole("dialog", { name: "通行密钥添加成功" }),
    ).toBeVisible();
    await button("重命名").click();
    await expect(page.getByLabel("密钥名称")).toHaveValue(/Chrome/);
    await page.getByLabel("密钥名称").fill("Test passkey");
    await button("保存更改").click();
    await expect(page.getByText("Test passkey", { exact: true })).toBeVisible();
    await context.clearCookies();
    stage = "passkey login and replay rejection";
    await page.goto(base + "/account/login");
    await button("使用通行密钥登录").waitFor();
    const replayContext = await browser.newContext({
      storageState: await context.storageState(),
    });
    const assertion = page.waitForRequest((r) =>
      r.url().endsWith("/sso/passkey/finish"),
    );
    await button("使用通行密钥登录").click();
    await page.waitForURL(base + "/account/applications");
    const replay = await replayContext.request.post(
      base + "/sso/passkey/finish",
      {
        form: Object.fromEntries(
          new URLSearchParams((await assertion).postData()),
        ),
        headers: { Accept: "application/json" },
      },
    );
    assert.equal((await replay.json()).error, "passkey_expired");
    await replayContext.close();
    stage = "portal favorites";
    await button("收藏应用").click();
    await expect(button("取消收藏")).toBeVisible();
    await button("取消收藏").click();
    await expect(button("收藏应用")).toBeVisible();
    await button("收藏应用").click();
    await expect(button("取消收藏")).toBeVisible();
    await page.reload();
    await button("我的收藏").click();
    await expect(button("取消收藏")).toBeVisible();
    const destination = new URL("/health?app=notes&source=portal", base);
    destination.hostname = "127.0.0.1";
    stage = "portal details";
    await button("应用详情").click();
    await expect(page.getByRole("dialog")).toContainText(
      "个人资格将在 24 小时内结束",
    );
    await page.keyboard.press("Escape");
    await expect(button("应用详情")).toBeFocused();
    await expect(button("我的收藏")).toHaveAttribute("aria-pressed", "true");
    stage = "portal launch and history";
    await expect(page.getByRole("dialog")).toHaveCount(0);
    const opened = context.waitForEvent("page");
    await button("打开应用").click();
    stage = "portal destination";
    const notes = await opened;
    await expect(notes).toHaveURL(destination.href);
    assert.equal(
      await notes.evaluate(
        () => window.opener === null && document.referrer === "",
      ),
      true,
    );
    await notes.close();
    stage = "portal history persisted";
    await expect
      .poll(
        async () =>
          (await get("/account/applications")).data.rows[0].last_opened_at,
      )
      .toBeTruthy();
    stage = "portal history after removing favorite";
    await button("取消收藏").click();
    await expect(button("取消收藏")).toHaveCount(0);
    await button("最近打开").click();
    await expect(button("收藏应用")).toBeVisible();
    stage = "inbox";
    await page.goto(base + "/account/messages");
    await expect(
      page.getByText("已添加通行密钥", { exact: false }),
    ).toBeVisible();
    await button("全部标为已读").click();
    await expect
      .poll(
        async () => (await get("/account/messages/summary")).data.unread_count,
      )
      .toBe(0);
    await button("归档").first().click();
    await expect(button("归档")).toHaveCount(1);
    await page.getByRole("link", { name: "已归档", exact: true }).click();
    await expect(button("移回收件箱")).toHaveCount(1);
    await context.clearCookies();
    stage = "authorization";
    const parameters = new URLSearchParams({
      client_id: "portal-client",
      redirect_uri: "https://notes.example.org/callback",
      response_type: "code",
      scope: "openid",
      state: "portal-state",
      nonce: "portal-nonce",
      code_challenge_method: "S256",
      code_challenge: "A".repeat(43),
    });
    await page.goto(base + "/oauth2/authorize?" + parameters);
    await button("使用通行密钥登录").click();
    await page.waitForURL(base + "/sso/consent");
    stage = "passkey removal";
    await page.goto(base + "/account/security");
    await button("管理Test passkey").click();
    await page.getByRole("menuitem", { name: "移除" }).click();
    await page.getByRole("dialog").getByRole("button").last().click();
    await page.waitForURL(base + "/account/login");
    const rejected = page.waitForResponse((r) =>
      r.url().endsWith("/sso/passkey/finish"),
    );
    await button("使用通行密钥登录").click();
    const failure = await rejected;
    assert.equal((await failure.json()).error, "invalid_credentials");

    stage = "password reset link, refresh and cross-tab binding";
    const [first, second] = JSON.parse(process.env.PERO_RESET_LINKS);
    const next = await context.newPage();
    const resetPath = "/sso/reset-password";
    const form = (tab) => tab.locator('[name="new_password"]');
    const submit = async (tab) => {
      await form(tab).fill("RecoveryPass123!");
      await tab.locator('[name="confirm_password"]').fill("RecoveryPass123!");
      await tab.getByRole("button", { name: "保存新密码" }).click();
    };
    for (const [tab, link] of [
      [page, first],
      [next, second],
    ]) {
      const url = new URL(link);
      assert.equal(url.origin, base);
      assert.equal(url.search, "");
      assert.ok(url.hash.startsWith("#token="));
      await tab.goto(link);
      await form(tab).waitFor();
      assert.equal(tab.url(), base + resetPath);
    }
    const resetCookie = async () =>
      (await context.cookies()).find((c) => c.name === "pero_password_reset");
    assert.equal((await resetCookie()).path, resetPath);
    assert.equal((await resetCookie()).httpOnly, true);
    await next.reload();
    await form(next).waitFor();
    await submit(page);
    await page.getByText("重置链接无效或已过期").waitFor();
    await page.reload();
    await page.getByRole("link", { name: "重新申请重置链接" }).waitFor();
    assert.equal(await form(page).count(), 0);
    const invalid = await context.newPage();
    await invalid.goto(base + resetPath + "#token=invalid");
    await invalid.getByRole("link", { name: "重新申请重置链接" }).waitFor();
    assert.ok(await resetCookie(), "An invalid link cleared an active reset");
    await invalid.close();
    await submit(next);
    await next.getByText("密码已更新，请返回登录。").waitFor();
    assert.equal(await resetCookie(), undefined);
    await next.goto(second);
    await next.getByRole("link", { name: "重新申请重置链接" }).waitFor();
  } finally {
    await browser.close();
  }
})().catch((error) => {
  console.error(
    `Account browser failure: ${stage}`,
    error.name,
    error.stack?.match(/backend-account.cjs:\d+/)?.[0],
  );
  process.exitCode = 1;
});
