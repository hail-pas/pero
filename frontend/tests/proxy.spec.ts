import { test, expect } from "@playwright/test";
import { withProxy } from "./with-proxy";

// Exercise the actual proxy: mocked browser routes cannot catch protocol bypasses.
test("development proxy executes a social callback once and keeps protocol requests on the backend", async ({
  page,
}) => {
  let callbacks = 0;
  await withProxy(
    (req, res) => {
      if (req.url?.startsWith("/sso/social/google/callback")) {
        callbacks++;
        res.writeHead(303, { Location: "/sso/error?code=callback_complete" });
        res.end();
      } else {
        res.setHeader("Content-Type", "application/json");
        res.end(
          JSON.stringify({
            view: "ErrorView",
            data: { code: "callback_complete" },
          }),
        );
      }
    },
    async (origin) => {
      await page.goto(
        `${origin}/sso/social/google/callback?code=single-use&state=nonce`,
      );
      await expect(page).toHaveURL(
        `${origin}/sso/error?code=callback_complete`,
      );
      await expect(page.getByRole("alert")).toContainText("callback_complete");
      expect(callbacks).toBe(1);
      const inbox = await fetch(origin + "/account/messages?unread=true", {
        headers: { Accept: "text/html" },
      });
      expect(inbox.headers.get("content-type")).toContain("text/html");
      for (const pathname of [
        "/account/messages/summary",
        "/sso/social/google/login",
        "/api/providers",
        "/.well-known/openid-configuration",
        "/oauth2/authorize",
        "/callback",
      ]) {
        const response = await fetch(origin + pathname, {
          headers: { Accept: "text/html" },
        });
        expect(response.headers.get("content-type")).toContain(
          "application/json",
        );
      }
      const post = await fetch(`${origin}/account/profile`, {
        method: "POST",
        headers: { Accept: "text/html" },
      });
      expect(post.headers.get("content-type")).toContain("application/json");
    },
  );
});
