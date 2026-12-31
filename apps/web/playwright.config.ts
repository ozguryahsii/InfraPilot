import { defineConfig } from "@playwright/test";

// Çalışan bir demo ortamına karşı koşar. Testler veri değiştirir; önce `make reset-demo` çalıştırın.
export default defineConfig({
  testDir: "e2e",
  workers: 1,
  timeout: 30_000,
  expect: { timeout: 8_000 },
  reporter: [["list"]],
  use: { baseURL: process.env.E2E_BASE_URL ?? "http://localhost:8080", locale: "tr-TR", timezoneId: "Europe/Istanbul", viewport: { width: 1440, height: 900 }, trace: "off" },
});
