import { test, expect } from "@playwright/test";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";

type Api = typeof import("../src/api/client");
type Format = typeof import("../src/shared/format");

test.beforeEach(async ({ page }) => {
  await page.route("**/", (route) =>
    route.request().isNavigationRequest()
      ? route.continue()
      : route.fulfill({ json: { view: "HomeView", data: { layout: null } } }),
  );
  await page.goto("/");
});

test("form redirects cannot forward credentials to another origin", async ({
  page,
}) => {
  let received = false;
  const other = createServer((_req, res) => {
    received = true;
    res.end();
  });
  await new Promise<void>((resolve) => other.listen(0, "127.0.0.1", resolve));
  try {
    const port = (other.address() as AddressInfo).port;
    await page.route("**/account/login", (route) =>
      route.fulfill({
        status: 307,
        headers: { Location: "http://127.0.0.1:" + port + "/other" },
      }),
    );
    const result = await page.evaluate(async () => {
      const { request }: Api = await import(
        new URL("/src/api/client.ts", location.origin).href
      );
      return request("/account/login", { csrf_token: "test-only" }).catch(
        (error: Error & { code: string }) => error.code,
      );
    });
    expect(result).toBe("network_error");
    expect(received).toBe(false);
  } finally {
    await new Promise<void>((resolve) => other.close(() => resolve()));
  }
});

test("JSON navigation preserves OAuth callbacks and rejects ambiguous or non-navigation URLs", async ({
  page,
}) => {
  const allowed = [
    "/account/profile?redirect=https%3A%2F%2Fclient.example",
    "https://client.example/callback?code=test",
    "http://127.0.0.1:4051/callback",
    "com.example.app:/oauth2/callback?code=test",
  ];
  const denied = [
    "//other.example",
    "/path/..//other.example",
    "data:,text",
    "javascript:void(0)",
    "https://user@client.example",
    42,
  ];
  await page.route("**/callback-test/*", (route) => {
    const index = Number(
      new URL(route.request().url()).pathname.split("/").pop(),
    );
    return route.fulfill({
      json: { redirect: [...allowed, ...denied][index] },
    });
  });
  const results = await page.evaluate(async (count) => {
    const { request }: Api = await import(
      new URL("/src/api/client.ts", location.origin).href
    );
    return Promise.all(
      Array.from({ length: count }, (_, index) =>
        request("/callback-test/" + index)
          .then((result) => !result.view && result.redirect)
          .catch((error: Error & { code: string }) => error.code),
      ),
    );
  }, allowed.length + denied.length);
  expect(results).toEqual([
    ...allowed,
    ...denied.map(() => "invalid_response"),
  ]);
});

test("list dates keep local formatting when language or time zone changes", async ({
  page,
}) => {
  const session = await page.context().newCDPSession(page);
  for (const [locale, timezoneId] of [
    ["zh-CN", "Asia/Shanghai"],
    ["en", "Asia/Shanghai"],
    ["en", "America/New_York"],
  ]) {
    await session.send("Emulation.setTimezoneOverride", { timezoneId });
    await page.evaluate(
      (lang) =>
        window.dispatchEvent(
          new StorageEvent("storage", {
            key: "pero.lang",
            newValue: lang,
          }),
        ),
      locale,
    );
    await expect(page.locator("html")).toHaveAttribute("lang", locale);
    const values = await page.evaluate(async (lang) => {
      const { date }: Format = await import(
        new URL("/src/shared/format.ts", location.origin).href
      );
      const input = "2026-12-29T02:45:01Z";
      const instant = new Date(input);
      return {
        actual: [date(input), date(input, false), date(null), date("invalid")],
        expected: [
          instant.toLocaleString(lang, {
            dateStyle: "medium",
            timeStyle: "medium",
          }),
          instant.toLocaleString(lang, { dateStyle: "medium" }),
          "—",
          "—",
        ],
      };
    }, locale);
    expect(values.actual).toEqual(values.expected);
  }
});

test("dashboard lookups reject redirects without loading the destination", async ({
  page,
}) => {
  let followed = 0;
  await page.route("**/lookup-login", (route) => {
    followed++;
    return route.fulfill({ json: { users: [] } });
  });
  await page.route("**/dashboard/admins/users", (route) =>
    route.fulfill({ status: 302, headers: { Location: "/lookup-login" } }),
  );
  const error = await page.evaluate(async () => {
    const { getJsonObject }: Api = await import(
      new URL("/src/api/client.ts", location.origin).href
    );
    return getJsonObject(
      "/dashboard/admins/users",
      new AbortController().signal,
    ).catch((err: Error & { code: string }) => err.code);
  });
  expect(error).toBe("401");
  expect(followed).toBe(0);
});
