import { test, expect } from "@playwright/test";

test("device approval requires confirmation after scanning the short code", async ({
  page,
}) => {
  const actions: string[] = [];
  await page.route("**/device*", async (route) => {
    const req = route.request();
    if (!req.headers().accept?.includes("application/json"))
      return route.continue();
    const fields = new URLSearchParams(req.postData() ?? "");
    const action = fields.get("action");
    if (action) actions.push(action);
    if (action === "lookup") expect(fields.get("user_code")).toBe("WDJB-MJHT");
    if (action === "allow") {
      expect(fields.get("tenant_id")).toBe("personal-id");
      expect(fields.get("token")).toBe("signed-ticket");
    }
    return route.fulfill({
      json: {
        view: "DeviceView",
        data: {
          csrf_token: "csrf",
          signed_in: true,
          username: "lin",
          ...(action === "lookup"
            ? {
                preview: {
                  code: "WDJB-MJHT",
                  app: "Console",
                  identifier: "tv",
                  scopes: ["openid", "tenant.manage"],
                  allows_refresh: true,
                  choices: [
                    {
                      id: "personal-id",
                      kind: "personal",
                      name: "Personal workspace",
                    },
                  ],
                  token: "signed-ticket",
                  first_login: true,
                  expires_at: Math.floor(Date.now() / 1000) + 600,
                },
              }
            : action
              ? { result: action }
              : {}),
        },
      },
    });
  });
  await page.goto("/device#user_code=WDJB-MJHT");
  await expect(page.getByLabel("设备上显示的代码")).toHaveValue("WDJB-MJHT");
  await expect(page).toHaveURL(/\/device$/);
  expect(actions).toEqual([]);
  await page.getByRole("button", { name: "核对设备" }).click();
  await expect(page.getByText("WDJB-MJHT")).toBeVisible();
  await expect(page.getByText("代表你管理组织和成员")).toBeVisible();
  await expect(page.getByText(/此设备可保持登录/)).toBeVisible();
  await expect(page.getByRole("combobox", { name: /选择空间/ })).toContainText(
    "个人空间",
  );
  expect(actions).toEqual(["lookup"]);
  await page.getByRole("button", { name: "允许设备登录" }).click();
  await expect(page.getByText("已同意，请回到原设备完成登录。")).toBeVisible();
  expect(actions).toEqual(["lookup", "allow"]);
});
