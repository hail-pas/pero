import { defineConfig } from "@playwright/test";

const port = 3040;
const baseURL = `http://127.0.0.1:${port}`;

export default defineConfig({
  testDir: "./tests",
  timeout: 60000,
  fullyParallel: true,
  use: { baseURL, headless: true, locale: "zh-CN" },
  webServer: {
    command: `pnpm dev --port ${port} --strictPort`,
    url: `${baseURL}/index.html`,
  },
  reporter: "list",
});
