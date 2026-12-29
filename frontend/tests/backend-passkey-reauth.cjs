const { chromium, expect } = require("@playwright/test");
const assert = require("node:assert/strict");
const { createInterface } = require("node:readline");

const input = createInterface({ input: process.stdin });
const replies = input[Symbol.asyncIterator]();
let step = "startup";
async function fixture(name) {
  step = name;
  process.stdout.write(name + "\n");
  return (await replies.next()).value;
}

(async () => {
  const base = process.env.PERO_BROWSER_URL;
  assert.equal(new URL(base).hostname, "localhost");
  const browser = await chromium.launch();
  const context = await browser.newContext({ locale: "zh-CN" });
  const page = await context.newPage();
  page.setDefaultTimeout(9000);
  const cdp = await context.newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  const { authenticatorId } = await cdp.send(
    "WebAuthn.addVirtualAuthenticator",
    {
      options: {
        protocol: "ctap2",
        transport: "internal",
        hasResidentKey: true,
        hasUserVerification: true,
        isUserVerified: true,
        automaticPresenceSimulation: true,
      },
    },
  );
  const button = (name) => page.getByRole("button", { name, exact: true });
  const verify = button("使用通行密钥验证");
  const start = "/account/reauth/passkey/start";
  const finish = "/account/reauth/passkey/finish";
  const headers = { Accept: "application/json" };
  const get = async (path, ctx = context) =>
    (await (await ctx.request.get(base + path, { headers })).json()).data;
  const post = (path, form, ctx = context, target) =>
    ctx.request.post(base + path, {
      headers: target ? { ...headers, "X-Pero-Return-To": target } : headers,
      form,
      maxRedirects: 0,
    });
  const login = async (p, name) => {
    await p.goto(base + "/account/login?redirect=%2Faccount%2Fsecurity");
    await p.locator("[name=identifier]").fill(name);
    await p.locator("[name=password]").fill("BrowserTest123!");
    await p.locator("form button[type=submit]").click();
    await p.waitForURL(base + "/account/security");
  };
  const times = { serverStart: [], serverFinish: [], authenticator: [] };
  page.on("response", (response) => {
    for (const [path, name] of [
      [start, "serverStart"],
      [finish, "serverFinish"],
    ]) {
      if (response.url().endsWith(path))
        times[name].push(Number(response.headers()["x-process-time-ms"]));
    }
  });
  await page.exposeFunction("recordWait", (ms) => times.authenticator.push(ms));
  await page.addInitScript(() => {
    const get = navigator.credentials.get.bind(navigator.credentials);
    navigator.credentials.get = async (options) => {
      const before = performance.now();
      const credential = await get(options);
      await window.recordWait(performance.now() - before);
      return credential;
    };
  });
  async function assertion() {
    const { csrf_token, redirect, mfa_verification } = await get(
      "/account/reauth?redirect=%2Faccount%2Fsecurity",
    );
    const response = await post(start, {
      csrf_token,
      redirect,
      ...(mfa_verification && { mfa_challenge: mfa_verification.token }),
    });
    assert.equal(response.status(), 200);
    const { ceremony_id, publicKey } = (await response.json()).data;
    assert.equal(publicKey.userVerification, "required");
    assert.equal(publicKey.allowCredentials.length, 1);
    const credential = await page.evaluate(
      async (options) =>
        JSON.stringify(
          await navigator.credentials.get({
            publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(options),
          }),
        ),
      publicKey,
    );
    return { csrf_token, ceremony_id, credential };
  }
  async function gated(path, form, target) {
    const response = await post(path, form, context, target);
    const redirect =
      response.headers().location || (await response.json()).redirect;
    assert.equal(new URL(redirect, base).pathname, "/account/reauth");
    await page.goto(base + redirect);
    await verify.waitFor();
  }
  try {
    await login(page, "key_owner");
    await button("添加通行密钥").click();
    await page.getByRole("dialog", { name: "通行密钥添加成功" }).waitFor();
    await button("完成").click();
    const security = await get("/account/security");
    const rename = {
      csrf_token: security.csrf_token,
      action: "rename",
      id: security.passkeys[0].id,
      name: "Confirmed",
    };
    await fixture("stale");
    const closure = await post("/account/close", {
      csrf_token: security.csrf_token,
    });
    const target = new URL((await closure.json()).redirect, base);
    assert.equal(target.pathname, "/account/reauth");
    assert.equal(target.searchParams.get("redirect"), "/account/security");
    await fixture("key-store-off");
    const fallback = await get("/account/reauth");
    assert.ok(fallback.has_password && fallback.passkey_reauth === null);
    await fixture("key-store-on");
    await gated("/account/passkeys", rename, "/account/security");
    await cdp.send("WebAuthn.setAutomaticPresenceSimulation", {
      authenticatorId,
      enabled: false,
    });
    const started = page.waitForResponse((r) => r.url().endsWith(start));
    await verify.click();
    assert.equal((await started).status(), 200);
    await button("取消验证").click();
    await expect(page.locator("input[name=password]")).toBeEnabled();
    await cdp.send("WebAuthn.setAutomaticPresenceSimulation", {
      authenticatorId,
      enabled: true,
    });
    for (const name of ["key_other", "key_owner"]) {
      step = "different session";
      const other = await browser.newContext();
      await login(await other.newPage(), name);
      const proof = await assertion();
      const { csrf_token } = await get("/account/security", other);
      const rejected = await post(finish, { ...proof, csrf_token }, other);
      assert.ok([400, 401].includes(rejected.status()));
      await other.close();
      if (name === "key_owner") {
        await fixture("short-session");
        assert.equal((await post(finish, proof)).status(), 401);
        await fixture("restore-session");
      }
    }
    await fixture("audit-off");
    const failed = await assertion();
    assert.equal((await post(finish, failed)).status(), 503);
    assert.equal(
      (await (await post(finish, failed)).json()).error,
      "passkey_expired",
    );
    await fixture("audit-on");
    await fixture("recovery");
    assert.equal(
      (await post(start, { csrf_token: rename.csrf_token })).status(),
      401,
    );
    await fixture("resume");
    const previous = await browser.newContext({
      storageState: await context.storageState(),
    });
    const staleTab = await context.newPage();
    await staleTab.goto(page.url());
    const staleVerify = staleTab.getByRole("button", {
      name: "使用通行密钥验证",
    });
    await staleVerify.waitFor();
    await page.bringToFront();
    const sent = page.waitForRequest((r) => r.url().endsWith(finish));
    await verify.click();
    await page.waitForURL(base + "/account/security");
    await staleTab.bringToFront();
    await staleVerify.click();
    const restart = staleTab.getByRole("button", { name: "重新发起验证" });
    await expect(restart).toBeFocused();
    await restart.click();
    await staleTab.waitForURL(base + "/account/security");
    await staleTab.close();
    await page.bringToFront();
    const replay = Object.fromEntries(
      new URLSearchParams((await sent).postData()),
    );
    assert.equal((await post(finish, replay, previous)).status(), 401);
    await previous.close();
    const refreshed = await get("/account/security");
    assert.notEqual(refreshed.passkeys[0].name, rename.name);
    assert.equal(
      (
        await post("/account/passkeys", {
          ...rename,
          csrf_token: refreshed.csrf_token,
        })
      ).status(),
      200,
    );
    assert.equal(
      (await get("/account/security")).passkeys[0].name,
      rename.name,
    );
    await fixture("personal-ok");
    const only = await get("/account/reauth");
    assert.ok(only.mfa_verification.mfa_only && !only.passkey_reauth);
    await fixture("both");
    const toggle = `/dashboard/apps/${process.env.PERO_BROWSER_APP}/set-enabled`;
    await gated(
      toggle,
      { csrf_token: only.csrf_token, enabled: false },
      "/dashboard/apps",
    );
    const otp = page.locator("input[name=passkey_code]");
    await otp.fill("12345");
    await verify.click();
    await page.getByText(/验证码无效或已使用/).waitFor();
    await fixture("wrong-code");
    const expired = await assertion();
    await fixture("slow-mfa");
    assert.equal(
      (
        await (
          await post(finish, { ...expired, code: await fixture("otp") })
        ).json()
      ).error,
      "mfa_challenge_expired",
    );
    await fixture("restore-mfa");
    await page.reload();
    await otp.fill(await fixture("otp"));
    await verify.click();
    await page.waitForURL(base + "/dashboard/apps");
    await fixture("admin-ok");
    const admin = await get("/account/security");
    assert.equal(
      (
        await post(toggle, { csrf_token: admin.csrf_token, enabled: false })
      ).status(),
      200,
    );
    // The pending proof starts valid but expires while the audit insert waits.
    await fixture("expiring-oidc");
    const oidc = await post("/account/reauth", {
      csrf_token: admin.csrf_token,
      action: "reauth",
      redirect: "/account/security",
    });
    const rejected = (await oidc.json()).data;
    assert.equal(rejected.error, "reauth_required");
    assert.equal(rejected.oidc_reauth_ready, false);
    await fixture("pending");
    assert.equal(
      (await post(start, { csrf_token: admin.csrf_token })).status(),
      401,
    );
    await fixture("fresh-mfa");
    const removed = await assertion();
    await fixture("remove");
    assert.equal((await post(finish, removed)).status(), 400);
    await fixture("restore");
    const reset = await assertion();
    assert.equal(
      (await post(start, { csrf_token: reset.csrf_token })).status(),
      429,
    );
    await fixture("reset");
    assert.equal((await post(finish, reset)).status(), 401);
    for (const [metric, values] of Object.entries(times)) {
      assert.ok(values.length >= 2 && values.every(Number.isFinite));
      values.sort((a, b) => a - b);
      console.error(
        `reauth ${metric} n=${values.length} p95_ms=${values[Math.ceil(values.length * 0.95) - 1].toFixed(2)}`,
      );
    }
  } finally {
    await browser.close();
    input.close();
  }
})().catch((error) => {
  // Playwright diagnostics may include request bodies or OTP values.
  console.error(
    `Reauthentication failed at ${step}: ${error.name} ${error.stack?.match(/backend-passkey-reauth.cjs:\d+/)?.[0] || ""}`,
  );
  process.exitCode = 1;
  input.close();
});
