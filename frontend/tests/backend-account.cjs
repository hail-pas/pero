const { chromium, expect } = require("@playwright/test");
const assert = require("node:assert/strict");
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
    await button("收藏应用").click();
    await expect(button("取消收藏")).toBeVisible();
    await button("取消收藏").click();
    await expect(button("收藏应用")).toBeVisible();
    await button("收藏应用").click();
    await expect(button("取消收藏")).toBeVisible();
    await page.reload();
    await button("我的收藏").click();
    await expect(button("取消收藏")).toBeVisible();
    await context.route("https://notes.example.org/**", (route) =>
      route.fulfill({ body: "Notes" }),
    );
    await page.getByRole("link", { name: "打开应用" }).click();
    await expect
      .poll(
        async () =>
          (await get("/account/applications")).data.rows[0].last_opened_at,
      )
      .toBeTruthy();
    await button("取消收藏").click();
    await button("最近打开").click();
    await expect(button("收藏应用")).toBeVisible();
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
  } catch (e) {
    console.error(await page.locator("body").innerText());
    throw e;
  } finally {
    await browser.close();
  }
})().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
