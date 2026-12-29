import { expect, test, type Page } from "@playwright/test";

test("reauthentication requires an explicit capability and keeps password fallback after cancellation", async ({
  page,
}) => {
  let enabled = false;
  let session = "first";
  let attempts = 0;
  await page.addInitScript(() => {
    navigator.credentials.get = async () => {
      throw new DOMException("", "NotAllowedError");
    };
  });
  await page.route("**/account/**", async (route) => {
    const request = route.request();
    if (!request.headers().accept?.includes("application/json"))
      return route.continue();
    if (request.url().endsWith("/account/reauth/passkey/start")) {
      attempts++;
      const values = new URLSearchParams(request.postData()!);
      expect(values.has("password")).toBeFalsy();
      expect(values.get("redirect")).toBe("/account/security");
      return route.fulfill({
        json: {
          code: 0,
          data: {
            ceremony_id: String(attempts),
            publicKey: { challenge: "AQID" },
          },
        },
      });
    }
    if (!request.url().endsWith("/account/reauth"))
      return route.fulfill({ json: { code: 0, data: { unread_count: 0 } } });
    return route.fulfill({
      json: {
        view: "SecurityView",
        data: {
          layout: { user_username: "lin", user_name: "林知远" },
          csrf_token: session,
          has_password: true,
          passkey_enabled: true,
          passkey_reauth: enabled || undefined,
          providers: [],
          codes: [],
          redirect: "/account/security",
          error: "",
        },
      },
    });
  });
  const button = page.getByRole("button", { name: "使用通行密钥验证" });
  const password = page.locator("[name=password]");
  await page.goto("/account/reauth");
  await expect(password).toBeVisible();
  await expect(button).toHaveCount(0);
  enabled = true;
  await page.reload();
  await password.fill("not-sent");
  for (const n of [1, 2]) {
    await button.click();
    await expect(page.getByText(/已取消或超时/)).toBeVisible();
    await expect(password).toBeEnabled();
    await expect(password).toHaveValue("not-sent");
    expect(attempts).toBe(n);
  }
  // A replacement session must discard the previous password and ceremony state.
  session = "replacement";
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  await expect(password).toHaveValue("");
  await expect(page.getByText(/已取消或超时/)).toHaveCount(0);
  await page.addInitScript(() =>
    Object.defineProperty(window, "PublicKeyCredential", { value: undefined }),
  );
  await page.reload();
  await expect(password).toBeEnabled();
  await expect(button).toHaveCount(0);
});

test("passkey-only reauthentication offers optional recovery and focuses restart on expired MFA", async ({
  page,
}) => {
  await page.route("**/account/**", (route) => {
    const request = route.request();
    if (!request.headers().accept?.includes("application/json"))
      return route.continue();
    if (request.url().endsWith("/account/reauth/passkey/start")) {
      return route.fulfill({
        status: 400,
        json: { error: "mfa_challenge_expired" },
      });
    }
    if (!request.url().endsWith("/account/reauth"))
      return route.fulfill({ json: { code: 0, data: { unread_count: 0 } } });
    return route.fulfill({
      json: {
        view: "SecurityView",
        data: {
          layout: { user_username: "lin", user_name: "林知远" },
          csrf_token: "csrf",
          passkey_reauth: true,
          has_password: false,
          providers: [],
          codes: [],
          reauth_mfa_required: true,
          mfa_verification: { token: "expired", mfa_only: false },
          redirect: "/account/security",
          error: "",
        },
      },
    });
  });
  await page.goto("/account/reauth");
  await expect(page.getByText(/无法使用通行密钥时/)).toBeVisible();
  await page.locator("[name=passkey_code]").fill("123456");
  await page.getByRole("button", { name: "使用通行密钥验证" }).click();
  await expect(
    page.getByRole("button", { name: "重新发起验证" }),
  ).toBeFocused();
});
async function security(page: Page, names: string[] = [], hasPassword = true) {
  const keys = names.map((name, id) => ({ name, id: String(id) }));
  const actions: string[] = [];
  const starts: string[] = [];
  await page.route("**/account/**", async (route) => {
    const req = route.request();
    if (!req.headers().accept?.includes("application/json"))
      return route.continue();
    if (req.url().endsWith("/account/security")) {
      return route.fulfill({
        json: {
          view: "SecurityView",
          data: {
            layout: { user_username: "lin", user_name: "林知远" },
            codes: [],
            csrf_token: "csrf",
            readiness: { oidc: false },
            has_password: hasPassword,
            passkey_enabled: true,
            passkeys: keys,
          },
        },
      });
    }
    if (!req.url().endsWith("/account/passkeys"))
      return route.fulfill({ json: { unread_count: 0 } });
    const fields = new URLSearchParams(req.postData()!);
    expect(fields.get("csrf_token")).toBe("csrf");
    const action = fields.get("action")!;
    actions.push(action);
    if (action === "start") {
      starts.push(fields.get("name")!);
      return route.fulfill({
        json: {
          code: 0,
          data: {
            ceremony_id: String(starts.length),
            publicKey: {
              challenge: "AQID",
              rp: { name: "Pero" },
              user: { id: "AQID", name: "lin", displayName: "Lin" },
              pubKeyCredParams: [{ type: "public-key", alg: -7 }],
            },
          },
        },
      });
    }
    expect(action).toBe("finish");
    expect(fields.get("ceremony_id")).toBe(String(starts.length));
    keys.unshift({ name: starts.at(-1)!, id: String(keys.length) });
    return route.fulfill({ json: { code: 0 } });
  });
  await page.goto("/account/security");
  return { actions, starts };
}

test("one click starts setup and cancel aborts the prompt without saving", async ({
  page,
}) => {
  await page.addInitScript(() => {
    navigator.credentials.create = ({ signal } = {}) =>
      new Promise((_, reject) => {
        signal!.addEventListener("abort", () => {
          document.body.dataset.aborted = "true";
          reject(signal!.reason);
        });
      });
  });
  const { actions } = await security(page);
  const add = page.getByRole("button", { name: "添加通行密钥" });
  await expect(page.getByLabel("密钥名称")).toHaveCount(0);
  await page.getByRole("button", { name: "了解更多" }).click();
  await expect(page.getByText(/双重验证要求保持不变/)).toBeVisible();
  await add.click();
  await expect(page.getByText("等待设备验证")).toBeVisible();
  await page.getByRole("button", { name: "取消", exact: true }).click();
  await expect(page.locator("body")).toHaveAttribute("data-aborted", "true");
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expect(add).toBeFocused();
  expect(actions).toEqual(["start"]);
});

test("retry uses a fresh challenge and a distinct name after cancellation and a duplicate", async ({
  page,
}) => {
  await page.addInitScript(() => {
    Object.defineProperty(navigator, "userAgent", {
      value: "Mozilla/5.0 (Linux; Android 14) Chrome/120",
    });
    const failures = ["NotAllowedError", "InvalidStateError"];
    navigator.credentials.create = async () => {
      const failure = failures.shift();
      if (failure) throw new DOMException("", failure);
      return { id: "test" } as Credential;
    };
  });
  const { actions, starts } = await security(page, [
    "Chrome · Android",
    "Chrome · Android (2)",
  ]);
  const dialog = page.getByRole("dialog");
  const retry = dialog.getByRole("button", { name: "重新添加" });
  await page.getByRole("button", { name: "添加通行密钥" }).click();
  await expect(dialog.getByText(/已取消或超时/)).toBeVisible();
  await retry.click();
  await expect(dialog.getByText(/其他设备或密码管理器/)).toBeVisible();
  await retry.click();
  await expect(dialog.getByText("通行密钥添加成功")).toBeVisible();
  expect(actions).toEqual(["start", "start", "start", "finish"]);
  expect(starts).toEqual(Array(3).fill("Chrome · Android (3)"));
  await dialog.getByRole("button", { name: "完成" }).click();
  await expect(page.getByText("Chrome · Android (3)")).toBeVisible();
  await expect(
    page.getByRole("button", { name: "添加通行密钥" }),
  ).toBeFocused();
});

test("first registration restores focus when the trigger moves to the panel header", async ({
  page,
}) => {
  await page.addInitScript(() => {
    localStorage.setItem("pero.lang", "en");
    navigator.credentials.create = async () => ({ id: "test" }) as Credential;
  });
  await security(page);
  const add = page.getByRole("button", { name: "Add passkey" });
  await add.click();
  await page
    .getByRole("dialog", { name: "Passkey added" })
    .getByRole("button", { name: "Done" })
    .click();
  await expect(add).toBeEnabled();
  await expect(page.getByText("Passkeys", { exact: true })).toBeFocused();
});
test("the tenth registration still shows confirmation and disables further additions", async ({
  page,
}) => {
  await page.setViewportSize({ width: 320, height: 740 });
  await page.addInitScript(() => {
    localStorage.setItem("pero.lang", "en");
    navigator.credentials.create = async () => ({ id: "test" }) as Credential;
  });
  await security(
    page,
    Array.from({ length: 9 }, (_, i) => "Key " + i),
  );
  const add = page.getByRole("button", { name: "Add passkey" });
  await add.click();
  await expect(
    page.getByRole("dialog", { name: "Passkey added" }),
  ).toBeVisible();
  await page.getByRole("button", { name: "Done" }).click();
  await expect(add).toHaveCount(0);
  await expect(page.getByText(/up to 10 passkeys/)).toBeVisible();
  await expect(page.getByText("Passkeys", { exact: true })).toBeFocused();
  expect(
    await page.evaluate(() => document.documentElement.scrollWidth),
  ).toBeLessThanOrEqual(320);
});

test("registration waits for server acknowledgement and reports a rejected finish", async ({
  page,
}) => {
  await page.addInitScript(() => {
    Object.defineProperty(navigator, "userAgent", {
      value: "Unrecognized-agent",
    });
    navigator.credentials.create = async () => ({ id: "test" }) as Credential;
  });
  const { starts } = await security(page);
  let respond!: () => void;
  const pending = new Promise<void>((resolve) => {
    respond = resolve;
  });
  await page.route("**/account/passkeys", async (route) => {
    if (!route.request().postData()?.includes("action=finish"))
      return route.fallback();
    await pending;
    await route.fulfill({ json: { error: "passkey_expired" } });
  });
  await page.getByRole("button", { name: "添加通行密钥" }).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog.getByText(/正在保存通行密钥/)).toBeVisible();
  expect(starts).toEqual(["通行密钥 1"]);
  await page.keyboard.press("Escape");
  await expect(dialog.getByRole("button", { name: "取消" })).toBeDisabled();
  respond();
  await expect(dialog.getByText(/通行密钥验证已过期/)).toBeVisible();
  await expect(dialog.getByText("通行密钥添加成功")).toHaveCount(0);
});

test("registration requirements keep recovery links and last-passkey protection", async ({
  page,
}) => {
  await security(page, ["First"], false);
  await expect(
    page.getByRole("link", { name: "设置本地密码" }),
  ).toHaveAttribute("href", "/account/change-password");
  await expect(page.getByRole("link", { name: "绑定账号" })).toHaveAttribute(
    "href",
    "/account/identities",
  );
  await expect(page.getByRole("button", { name: "添加通行密钥" })).toHaveCount(
    0,
  );
  await page.getByRole("button", { name: "管理First" }).click();
  await expect(page.getByRole("menuitem", { name: "移除" })).toHaveAttribute(
    "aria-disabled",
    "true",
  );
});
