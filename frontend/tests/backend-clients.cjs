const assert = require("node:assert/strict");
const { spawn } = require("node:child_process");
const { once } = require("node:events");
const { createInterface } = require("node:readline");
const { join } = require("node:path");
const { chromium, expect } = require("@playwright/test");

// Do not print browser exceptions, one-time values or subprocess output.
let stage = "setup";
const base = process.env.PERO_BROWSER_URL;
const app = process.env.EXAMPLE_APP;
const wizard = `/dashboard/apps/${app}/integration`;
async function example(kind, config, secret, interact) {
  const child = spawn(
    "python3",
    [join(__dirname, "../../examples/oauth-clients", kind + ".py"), "-"],
    {
      env: {
        PATH: process.env.PATH,
        PERO_CLIENT_SECRET: secret || "",
        PYTHONDONTWRITEBYTECODE: "1",
      },
      timeout: 27000,
    },
  );
  const done = once(child, "close");
  const lines = createInterface({ input: child.stdout })[
    Symbol.asyncIterator
  ]();
  let error = "";
  child.stderr.on("data", (chunk) => {
    error += chunk;
  });
  child.stdin.end(JSON.stringify(config));
  try {
    if (interact) {
      const [uri, code] = (await lines.next()).value.split(" ");
      assert.equal(uri, base + "/device");
      assert.match(code, /^[A-Z]{4}-[A-Z]{4}$/);
      await interact(uri, code);
    }
    const [exit] = await done;
    if (exit !== 0) {
      assert.equal(error.trim(), "access_denied");
      return false;
    }
    assert.equal(
      (await lines.next()).value,
      kind === "device"
        ? "device: refreshed, revoked"
        : "service: active, revoked, inactive",
    );
    return true;
  } finally {
    child.kill();
  }
}

(async () => {
  assert.match(base, /^http:\/\/127\.0\.0\.1:\d+$/);
  const browser = await chromium.launch();
  try {
    const page = await browser.newPage({ locale: "zh-CN" });
    page.setDefaultTimeout(7500);
    const button = (name) => page.getByRole("button", { name, exact: true });
    const select = async (label, name) => {
      await page.getByRole("combobox", { name: label }).click();
      await page.getByRole("option", { name }).click();
    };
    stage = "login";
    await page.goto(
      base + "/account/login?redirect=" + encodeURIComponent(wizard),
    );
    await page.locator("[name=identifier]").fill(process.env.EXAMPLE_USER);
    await page.locator("[name=password]").fill(process.env.EXAMPLE_PASSWORD);
    await page.locator("form button[type=submit]").click();
    const otp = page.locator("input[name=code][autocomplete=one-time-code]");
    await otp.waitFor();
    const reply = once(process.stdin, "data", {
      signal: AbortSignal.timeout(15000),
    });
    process.stdout.write("otp");
    const [code] = await reply;
    process.stdin.pause();
    await otp.fill(code.toString());
    await button("验证并继续").click();
    await page.waitForURL(base + wizard);
    for (const kind of ["service", "device"]) {
      stage = kind + " template";
      const machine = kind === "service";
      const identifier = kind + "-" + app.slice(-12);
      await select(/应用运行方式/, machine ? /服务调用/ : /设备授权/);
      await button("使用推荐配置创建客户端").click();
      const dialog = page.getByRole("dialog");
      await dialog.locator("[name=identifier]").fill(identifier);
      await expect(dialog.locator("[name=redirect_uris]")).toHaveCount(0);
      if (machine)
        await dialog
          .locator("[name=scopes]")
          .fill("svc.jobs.read,svc.jobs.write");
      stage = kind + " creation";
      await dialog.locator("button[type=submit]").click();
      let secret;
      if (machine) {
        secret = await dialog.getByLabel("客户端密钥").inputValue();
        assert.ok(secret);
        await button("已保存，关闭").click();
      }
      await dialog.waitFor({ state: "hidden" });
      stage = kind + " diagnostics";
      await page.goto(base + wizard);
      await select(/OAuth 客户端/, identifier);
      const code = page.locator("code").filter({ hasText: identifier });
      const config = JSON.parse(await code.innerText());
      assert.equal(config.client_id, identifier);
      assert.equal(config.issuer, base);
      assert.equal(config.redirect_uris, undefined);
      assert.equal(config.client_secret, undefined);
      if (secret) assert.ok(!JSON.stringify(config).includes(secret));
      await expect(
        page.locator("code").filter({ hasText: kind + ".py" }),
      ).toHaveCount(2);
      if (machine) {
        stage = "service self-check";
        assert.equal(await example(kind, config, secret), true);
        continue;
      }
      for (const allow of [true, false]) {
        stage = allow ? "device start" : "device restart";
        const result = await example(kind, config, null, async (uri, code) => {
          stage = "lookup";
          await page.goto(uri);
          await page.locator("[name=user_code]").fill(code);
          await button("核对设备").click();
          await page.getByText(identifier, { exact: false }).waitFor();
          if (allow) {
            stage = "space choice";
            await select(/选择空间/, "Client Lab");
            stage = "waiting for pending poll";
            const pending = once(process.stdin, "data", {
              signal: AbortSignal.timeout(15000),
            });
            process.stdin.resume();
            const [signal] = await pending;
            assert.equal(signal.toString(), "pending");
            stage = "device approval";
            await button("允许设备登录").click();
            await page.getByText("已同意，请回到原设备完成登录。").waitFor();
          } else {
            await button("拒绝登录").click();
            await page.getByText("已拒绝设备登录。").waitFor();
          }
          stage = allow ? "device redemption" : "device denial";
        });
        assert.equal(result, allow);
      }
    }
  } finally {
    await browser.close();
  }
})().catch(() => {
  console.error("Client example failed at " + stage);
  process.exitCode = 1;
});
