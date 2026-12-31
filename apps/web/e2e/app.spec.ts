import AxeBuilder from "@axe-core/playwright";
import { expect, type Page, test } from "@playwright/test";
import { messages } from "../src/lib/messages";

const m = (k: string) => messages[k][0];
const btn = (p: Page, k: string) => p.getByRole("button", { name: m(k), exact: true });
const USERS = { analyst: "Demo Analist", raw: "Demo Kıdemli Analist", admin: "Demo Yönetici", viewer: "Demo İzleyici" };
const errors: string[] = [];

async function login(page: Page, who: keyof typeof USERS, path = "/soc") {
  await page.goto("/");
  await page.getByRole("button", { name: new RegExp(`^${USERS[who]}`) }).click();
  await expect(page.getByRole("heading", { level: 1, name: m("nav.overview") })).toBeVisible();
  if (path !== "/soc") await page.goto(path);
}
const toast = (page: Page, text: string) => expect(page.getByText(text).last()).toBeVisible();
const rows = (page: Page) => page.locator("tbody tr");
const total = async (page: Page) => Number((await page.locator("p[aria-live=polite]").first().textContent())!.match(/\d+/)![0]);

test.beforeEach(({ page }) => {
  errors.length = 0;
  page.on("pageerror", (e) => errors.push(e.message));
  page.on("console", (c) => { if (/Content Security Policy/i.test(c.text())) errors.push(c.text()); });
});
test.afterEach(() => expect(errors).toEqual([]));

test("giriş, dil, tema, menü, arama ve çıkış", async ({ page }) => {
  await login(page, "analyst");
  await page.getByRole("button", { name: m("prefs.switchLang") }).click();
  await expect(page.getByRole("heading", { level: 1, name: "Overview" })).toBeVisible();
  await page.getByRole("button", { name: messages["prefs.switchLang"][1] }).click();
  await btn(page, "prefs.toLight").click();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "light");
  await page.reload();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "light");
  await btn(page, "prefs.toDark").click();
  await btn(page, "nav.collapse").click();
  await btn(page, "nav.expand").click();
  await page.getByRole("searchbox", { name: m("search.label") }).fill("VK-00003");
  await page.keyboard.press("Enter");
  await expect(rows(page)).toHaveCount(1);
  await page.getByRole("button", { name: /Demo Analist/ }).click();
  await btn(page, "auth.logout").click();
  await expect(page.getByText(m("auth.demoIntro"))).toBeVisible();
  await page.goto("/soc/incidents");
  await expect(page.getByText(m("auth.demoIntro"))).toBeVisible();
});

test("başka sekmede yeniden giriş: aynı kişi sürer, farklı kişi ekrana yansır", async ({ page, context }) => {
  await login(page, "analyst", "/soc/incidents?verdict=pending&ai=likely_malicious");
  await rows(page).first().click();
  await btn(page, "aiPanel.preview").waitFor();
  const again = async (who: keyof typeof USERS) => {
    const other = await context.newPage();
    const { demo_users } = await (await other.request.get("/api/v1/auth/config")).json();
    const id = demo_users.find((u: { name: string }) => u.name === USERS[who]).id;
    expect((await other.request.post("/api/v1/auth/demo-login", { data: { user_id: id } })).ok()).toBe(true);
    await other.close();
  };
  await again("analyst");
  await page.getByRole("tab", { name: new RegExp(m("tab.notes")) }).click();
  await page.getByLabel(m("notes.label")).fill("İki sekme denemesi");
  await btn(page, "notes.add").click();
  await expect(page.locator("li", { hasText: "İki sekme denemesi" })).toHaveCount(1);

  await again("admin");
  await page.getByLabel(m("notes.label")).fill("Yönetici adına yazılmamalı");
  await btn(page, "notes.add").click();
  await toast(page, m("session.changed").replace("{name}", USERS.admin));
  await expect(page.getByRole("button", { name: /^Demo Yönetici/ })).toBeVisible();
  await expect(page.getByLabel(m("notes.label"))).toHaveCount(0);
  await expect(page.getByText("Yönetici adına yazılmamalı")).toHaveCount(0);
});

test("uygulama güncellenince açık sekme yenileme ister", async ({ page }) => {
  await login(page, "analyst");
  await expect(page.getByText(m("app.outdated"))).toHaveCount(0);
  await page.route("**/index.html", (r) => r.fulfill({ contentType: "text/html", body: '<script type="module" src="/assets/index-yeni.js"></script>' }));
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  await expect(page.getByText(m("app.outdated"))).toBeVisible();
  await btn(page, "app.reload").click();
  await expect(page.getByRole("heading", { level: 1, name: m("nav.overview") })).toBeVisible();
  await expect(page.getByText(m("app.outdated"))).toHaveCount(0);
});

test("genel bakış sayıları ve bağlantıları listeyle aynı", async ({ page }) => {
  await login(page, "analyst");
  await page.getByLabel(m("range.label")).selectOption("30d");
  await expect(page).toHaveURL(/range=30d/);
  await btn(page, "common.refresh").click();
  for (const k of ["kpi.total", "kpi.open", "kpi.awaiting"]) {
    const link = page.locator("dl > div", { hasText: m(k) }).first().getByRole("link");
    const n = Number(await link.textContent());
    await link.click();
    await expect.poll(() => total(page)).toBe(n);
    await page.goBack();
  }
  await btn(page, "chart.table").click();
  await expect(page.getByRole("columnheader", { name: m("chart.total") })).toBeVisible();
  await btn(page, "chart.chart").click();
  await page.getByRole("button", { name: /: [1-9]\d* vaka/ }).last().click();
  await expect(page).toHaveURL(/day=\d{4}/);
  await expect(rows(page).first()).toBeVisible();
  await page.goBack();
  await page.getByRole("button", { name: /Yanlış alarm/ }).click();
  await expect(page).toHaveURL(/verdict=false_positive/);
});

test("liste filtreleri URL'de kalır, sıralama ve sayfalama çalışır", async ({ page }) => {
  await login(page, "analyst", "/soc/incidents");
  const all = await total(page);
  expect(all).toBeGreaterThanOrEqual(20);
  await page.getByRole("button", { name: m("incidents.filter") }).click();
  const box = page.locator("#filters");
  const groups: [string, string[]][] = [["sev", ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL", "UNKNOWN"]], ["ai", ["likely_malicious", "suspicious", "needs_review", "likely_benign", "none"]], ["verdict", ["true_positive", "benign_true_positive", "false_positive", "inconclusive", "pending"]], ["workflow", ["open", "reviewing", "resolved"]]];
  for (const [g, vals] of groups) {
    let sum = 0;
    const seen = new Set<string>();
    for (const v of vals) {
      if (!messages[`${g}.${v}`]) continue;
      const cb = box.locator("fieldset").nth(groups.findIndex((x) => x[0] === g)).getByRole("checkbox", { name: m(`${g}.${v}`), exact: true });
      const done = page.waitForResponse((r) => r.url().includes("/soc/incidents?") && r.url().includes(`=${v}`));
      await cb.click();
      const body = await (await done).json();
      sum += body.total;
      body.items.forEach((x: { id: string }) => seen.add(x.id));
      await expect(cb).toBeChecked();
      await cb.click();
      await expect(cb).not.toBeChecked();
    }
    expect(sum, g).toBe(all); // her vaka her grupta tam bir değere düşer
  }
  for (const a of ["review", "update", "gaps"]) {
    await box.getByLabel(m("filter.attention")).selectOption(a);
    await expect(page).toHaveURL(new RegExp(`attention=${a}`));
    await expect.poll(() => total(page)).toBeLessThan(all);
  }
  await box.getByLabel(m("filter.attention")).selectOption("");
  await box.getByLabel(m("col.source")).selectOption({ index: 1 });
  await expect(page).toHaveURL(/source=/);
  await btn(page, "incidents.clear").click();
  await expect(page).toHaveURL(/incidents$/);

  await page.getByRole("searchbox", { name: m("search.placeholder") }).fill("yok-böyle-bir-vaka");
  await expect(page.getByText(m("incidents.empty"))).toBeVisible();
  await btn(page, "incidents.clear").click();

  await page.getByLabel(m("incidents.sort")).selectOption("case_no");
  await btn(page, "incidents.desc").click();
  await expect(rows(page).first()).toContainText("VK-00001");
  await page.getByLabel(m("common.pageSize")).selectOption("10");
  await expect(rows(page)).toHaveCount(10);
  await btn(page, "common.next").click();
  await expect(rows(page).first()).toContainText("VK-00011");
  await page.reload();
  await expect(rows(page).first()).toContainText("VK-00011");
  await btn(page, "common.prev").click();
  await expect(rows(page).first()).toContainText("VK-00001");
  await page.getByLabel(m("range.label")).selectOption("24h");
  await expect(page).toHaveURL(/range=24h/);

  const dl = page.waitForEvent("download");
  await btn(page, "incidents.export").click();
  expect((await dl).suggestedFilename()).toBe("vakalar.csv");
});

test("vaka: kanıt atfı, sekmeler, karar, bilgi notu onayı", async ({ page, context }) => {
  await context.grantPermissions(["clipboard-read", "clipboard-write"]);
  await login(page, "analyst", "/soc/incidents?verdict=pending&ai=likely_malicious");
  await rows(page).first().click();
  await expect(page).toHaveURL(/incidents\/[0-9a-f-]{36}/);
  const url = page.url().split("?")[0];
  await expect(page.getByText(m("aiPanel.mock"))).toBeVisible();

  const cite = page.getByRole("button", { name: /^Kanıt E-\d+/ }).first();
  const ref = (await cite.textContent())!;
  await cite.click();
  await expect(page).toHaveURL(new RegExp(`tab=evidence&ref=${ref}`));
  await expect(page.locator(`[data-ref="${ref}"]`)).toBeFocused();
  await page.getByLabel(m("evidence.version")).selectOption("1");
  await expect(page.locator("[data-ref]").first()).toBeVisible();
  await expect(btn(page, "evidence.raw")).toHaveCount(0); // yetkisi olmayan analist ham içerik düğmesini görmez

  for (const id of ["overview", "ai", "similar", "audit"]) await page.getByRole("tab", { name: new RegExp(m(`tab.${id}`)) }).click();
  await page.getByRole("tab", { name: new RegExp(m("tab.notes")) }).click();
  await page.getByLabel(m("notes.label")).fill("Uçtan uca test notu, password=GizliDeneme99");
  await btn(page, "notes.add").click();
  await expect(page.getByText("Uçtan uca test notu, password=[SECRET]")).toBeVisible();

  await page.getByRole("button", { name: m("aiPanel.title"), exact: true }).click(); // başka sekmeden değerlendirmeye götürür
  await expect(page.locator("#ai")).toBeInViewport();
  await btn(page, "aiPanel.copyDraft").click();
  await toast(page, m("common.copied"));
  await btn(page, "aiPanel.preview").click();
  await expect(page.getByRole("dialog").locator("pre")).toContainText("case_id");
  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await btn(page, "aiPanel.reprocess").click();
  await toast(page, m("aiPanel.queued"));
  await expect(page.getByRole("tab", { name: new RegExp(m("tab.ai")) })).toContainText("2", { timeout: 15_000 });

  await expect(btn(page, "review.complete")).toBeDisabled();
  await btn(page, "review.start").click();
  await toast(page, m("review.started"));
  await page.getByRole("radio", { name: /^Gerçek tehdit/ }).check();
  await page.getByLabel(new RegExp(m("review.rationale"))).fill("E2E: sürücü yüklemesi yetkisiz bulundu.");
  await expect(btn(page, "review.save")).toBeDisabled();
  await page.locator("form").getByRole("checkbox").first().check();
  await btn(page, "review.save").click();
  await toast(page, m("review.savedSuggest"));
  await btn(page, "review.update").click();
  await btn(page, "common.cancel").click();
  await btn(page, "review.complete").click();
  await toast(page, m("review.completed"));
  await btn(page, "review.reopen").click();
  await toast(page, m("review.reopened"));

  await page.goto("/soc/learning?status=suggested");
  const note = page.locator("li", { hasText: "E2E: sürücü" }).last();
  await btn(page, "common.edit").first().waitFor();
  await note.getByRole("button", { name: m("common.edit") }).click();
  await page.getByLabel(m("learn.body")).fill("E2E: sürücü notu düzenlendi.");
  await btn(page, "common.save").click();
  await toast(page, m("common.saved"));
  await page.locator("li", { hasText: "E2E: sürücü notu" }).last().getByRole("button", { name: m("learn.approve") }).click();
  await toast(page, m("learn.approvedToast"));
  await page.getByRole("tab", { name: new RegExp(`^${m("learn.approved")}`) }).click();
  await page.getByLabel(m("learn.search")).fill("E2E: sürücü notu");
  await expect(page.locator("main li")).toHaveCount(1);
  await page.getByLabel(m("col.verdict")).selectOption("true_positive");
  await expect(page.locator("main li")).toHaveCount(1);
  await btn(page, "learn.revoke").click();
  await page.getByRole("dialog").getByRole("button", { name: m("learn.revoke") }).click();
  await toast(page, m("learn.revokedToast"));
  await page.goto(url);
  await expect(page.getByText("E2E: sürücü yüklemesi yetkisiz bulundu.").first()).toBeVisible();
});

test("engellenen AI gönderimi sonuç gibi gösterilmez", async ({ page }) => {
  await login(page, "analyst", "/soc/incidents?q=VK-00020");
  await rows(page).first().click();
  await expect(page.getByText(m("aiPanel.blocked"))).toBeVisible();
  await expect(page.getByText(m("aiPanel.what"))).toHaveCount(0);
});

test("ham içerik gerekçe ister ve denetime yazılır", async ({ page }) => {
  await login(page, "raw", "/soc/incidents?q=VK-00003");
  await rows(page).first().click();
  await page.getByRole("tab", { name: new RegExp(m("tab.evidence")) }).click();
  await btn(page, "evidence.raw").click();
  await expect(btn(page, "evidence.rawOpen")).toBeDisabled();
  await page.getByLabel(m("evidence.rawReason")).fill("Kullanıcıyı doğrulamak için gerekli");
  await btn(page, "evidence.rawOpen").click();
  await expect(page.getByRole("dialog").locator("pre")).toBeVisible();
  await page.keyboard.press("Escape");
  await page.getByRole("tab", { name: new RegExp(m("tab.audit")) }).click();
  await expect(page.getByText(m("action.raw.view")).first()).toBeVisible();
});

test("yönetici: bağlantı, AI, maskeleme, işler, kullanıcılar, denetim", async ({ page }) => {
  await login(page, "admin", "/settings/connections");
  const card = page.locator("section", { hasText: m("conn.mockIntro") }).last();
  await card.getByRole("button", { name: m("conn.test") }).click();
  await toast(page, m("conn.testResult"));
  await card.getByLabel(m("conn.interval")).selectOption("240");
  await toast(page, m("common.saved"));
  await expect(card.getByLabel(m("conn.interval"))).toHaveValue("240");
  await card.getByRole("checkbox", { name: m("conn.enabled") }).click();
  await expect(card.getByRole("button", { name: m("conn.sync") })).toBeDisabled();
  await card.getByRole("checkbox", { name: m("conn.enabled") }).click();
  await expect(card.getByRole("button", { name: m("conn.sync") })).toBeEnabled();

  await page.getByRole("tab", { name: m("set.ai") }).click();
  const anth = page.locator("li", { hasText: m("block.external_ai_disabled") }).first();
  await expect(anth.getByRole("button", { name: m("prov.activate") })).toBeDisabled();
  await anth.getByRole("button", { name: m("prov.configure") }).click();
  await anth.getByRole("checkbox").check();
  await expect(anth.getByRole("button", { name: m("common.save") })).toBeDisabled(); // onay notu zorunlu
  await anth.getByRole("button", { name: m("prov.configure") }).click();

  await page.getByRole("tab", { name: m("set.masking") }).click();
  await btn(page, "mask.run").click();
  await expect(page.getByText(m("mask.pass"))).toBeVisible();
  await expect(page.locator("div[aria-live=polite]").first()).not.toContainText("ayse.ornek");
  await page.getByRole("checkbox", { name: m("class.host") }).uncheck();
  await expect(btn(page, "mask.save")).toBeDisabled();
  await page.getByRole("checkbox", { name: m("class.host") }).check();
  const terms = page.getByRole("textbox", { name: new RegExp(m("mask.orgTerms")) });
  await terms.fill(`${await terms.inputValue()}\nE2E Deneme Kurumu`);
  await btn(page, "mask.save").click();
  await toast(page, "Politika sürümü 2");

  await page.getByRole("tab", { name: m("set.jobs") }).click();
  await expect(rows(page)).toHaveCount(3);
  await btn(page, "jobs.retry").first().click();
  await toast(page, m("jobs.retried"));
  await expect(rows(page)).toHaveCount(3, { timeout: 15_000 }); // aynı bozuk dosya yine tek kayıtla görünür
  await page.getByRole("checkbox", { name: m("jobs.problems") }).uncheck();
  await btn(page, "common.next").click();
  await expect(rows(page).first()).toBeVisible();

  await page.getByRole("tab", { name: m("set.users") }).click();
  const role = page.getByLabel(`${m("users.role")}: ${USERS.viewer}`);
  await role.selectOption("analyst");
  await toast(page, m("users.saved"));
  await role.selectOption("viewer");
  await expect(role).toHaveValue("viewer");
  await expect(role).toBeEnabled();
  await expect(page.getByLabel(`${m("users.role")}: ${USERS.admin}`)).toBeDisabled();
  const raw = page.getByLabel(`${m("users.raw")}: ${USERS.analyst}`);
  await raw.click();
  await expect(raw).toBeChecked();
  await expect(raw).toBeEnabled();
  await raw.click();
  await expect(raw).not.toBeChecked();

  await page.getByRole("tab", { name: m("set.audit") }).click();
  await page.getByLabel(m("audit.search")).fill("Demo Kıdemli");
  await expect(rows(page).first()).toContainText("Demo Kıdemli");
  await page.getByRole("tab", { name: m("set.prefs") }).click();
  await page.getByRole("radio", { name: m("prefs.light") }).check();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "light");
  await page.getByRole("radio", { name: m("prefs.dark") }).check();

  await page.goto("/soc/incidents?verdict=pending");
  await rows(page).first().click();
  await expect(page.getByText(m("review.readOnly"))).toBeVisible(); // yönetici karar veremez
});

test("izleyici yalnız okur", async ({ page }) => {
  await login(page, "viewer", "/soc/incidents?verdict=pending");
  await expect(btn(page, "incidents.export")).toHaveCount(0);
  await rows(page).first().click();
  await expect(page.getByText(m("review.readOnly"))).toBeVisible();
  await expect(btn(page, "aiPanel.reprocess")).toHaveCount(0);
  await expect(page.getByRole("tab", { name: m("tab.audit") })).toHaveCount(0);
  await page.goto("/settings/masking");
  await expect(page.getByText(m("common.noPermission"))).toBeVisible();
});

test("eşitleme yeni vaka ve güncelleme getirir", async ({ page }) => {
  await login(page, "analyst", "/soc/incidents");
  const before = await total(page);
  await btn(page, "fetch.button").click();
  await toast(page, m("fetch.found").replace("{n} ", ""));
  await expect(btn(page, "fetch.button")).toBeEnabled();
  await btn(page, "fetch.button").click();
  await toast(page, m("fetch.none"));
  await expect.poll(async () => { await page.reload(); await rows(page).first().waitFor(); return total(page); }, { timeout: 20_000 }).toBe(before + 1);
  await page.goto("/soc/incidents?attention=update");
  await expect(rows(page).getByText(m("incident.updated"), { exact: true }).first()).toBeVisible();
});

test("beş modül yalnız planlandı olarak görünür", async ({ page }) => {
  await login(page, "viewer");
  for (const k of ["patch", "infrastructure", "dr_bcm", "knowledge", "executive"]) {
    await page.getByRole("link", { name: new RegExp(m(`module.${k}`)) }).click();
    await expect(page.getByText(m("module.plannedBody"))).toBeVisible();
  }
  await page.getByRole("link", { name: m("module.backToSoc") }).click();
  await expect(page).toHaveURL(/\/soc$/);
});

for (const [w, h] of [[1440, 900], [1280, 800], [1024, 768], [768, 1024], [390, 844]]) {
  test(`taşma yok: ${w}px`, async ({ page }) => {
    await page.setViewportSize({ width: w, height: h });
    await login(page, "admin");
    for (const path of ["/soc", "/soc/incidents", "/soc/learning", "/settings/connections", "/settings/ai", "/settings/masking", "/settings/jobs"]) {
      await page.goto(path);
      await page.waitForLoadState("networkidle");
      expect(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth), path).toBeLessThanOrEqual(0);
    }
    if (w < 1024) {
      await btn(page, "nav.open").click();
      await page.getByRole("link", { name: m("nav.incidents") }).last().click();
      await expect(page).toHaveURL(/incidents/);
    }
  });
}

for (const theme of ["dark", "light"]) {
  test(`erişilebilirlik (axe, WCAG 2 A/AA): ${theme}`, async ({ page }) => {
    await page.addInitScript((t) => localStorage.setItem("infrapilot.theme", t), theme);
    await login(page, "analyst");
    for (const path of ["/soc", "/soc/incidents", "row", "/soc/learning", "/settings/connections", "/settings/ai", "/settings/jobs"]) {
      if (path === "row") await rows(page).first().click();
      else await page.goto(path);
      await page.waitForLoadState("networkidle");
      const r = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21aa"]).analyze();
      expect(r.violations.map((v) => `${path} ${v.id}: ${v.nodes.slice(0, 3).map((n) => `${n.target} ${n.any[0]?.message ?? ""}`).join(" | ")}`)).toEqual([]);
    }
  });
}
