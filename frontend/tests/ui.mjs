/** 仅使用离线构建产物和模拟读取响应，验证列表、通知与语言。 */
import { chromium, expect } from "@playwright/test";
import path from "node:path";
import assert from "node:assert/strict";

/** 模拟读取失败、恢复和刷新，禁止连接外部服务。 */
async function check(browser, locale, colorScheme, width, height) {
  const page = await browser.newPage({
    locale,
    colorScheme,
    viewport: { width, height },
  });
  page.setDefaultTimeout(3000);
  const errors = [];
  page.on("pageerror", (e) => errors.push(e.message));
  let packageFailed = true,
    failed = true,
    ruleRequests = 0,
    auditFailed = false;
  const row = {
    id: "demo",
    ruleId: "sample",
    ruleName: "Demo",
    protocol: "demo",
    status: "running",
    endpoints: [],
    createdAt: "2026-01-01",
    updatedAt: "2026-01-01",
  };
  const ui = (name) => page.locator('[data-ui="' + name + '"]');
  await page.route("**/*", (route) => {
    const url = new URL(route.request().url());
    if (
      url.origin !== "https://suite.invalid" ||
      route.request().method() !== "GET"
    )
      return route.abort();
    const uri = url.pathname;
    if (uri === "/" || uri.startsWith("/assets/"))
      return route.fulfill({
        path: path.join(
          import.meta.dirname,
          "../dist",
          uri === "/" ? "index.html" : uri,
        ),
      });
    const ok = (data) => route.fulfill({ json: { success: true, data } });
    const fail = () => route.fulfill({ status: 503, json: { success: false } });
    if (uri === "/api/instances") return failed ? fail() : ok([row]);
    if (uri === "/api/rules") {
      ruleRequests++;
      return ok([]);
    }
    if (uri === "/api/rule-package/current")
      return packageFailed ? fail() : ok(null);
    if (uri === "/api/capabilities") return ok([]);
    if (uri === "/api/instances/demo/audit-logs")
      return auditFailed
        ? fail()
        : ok({
            total: 1,
            records: [
              {
                id: "1",
                instanceId: "demo",
                eventType: "sample",
                summary: "Example entry",
                timestamp: "2026-01-01T00:00:00Z",
                metadata: {},
              },
            ],
          });
    return route.abort();
  });
  await page.goto("https://suite.invalid/");
  const en = locale === "en-US",
    table = ui("sim-deployments-table");
  await expect(page).toHaveTitle(
    en ? "Veydeck Protocol Simulation" : "Veydeck 协议仿真",
  );
  await expect(page.locator("html")).toHaveAttribute("data-theme", colorScheme);
  await expect(ui("retry-list")).toBeVisible();
  await expect(page.getByRole("alert").first()).toBeVisible();
  await expect(table).not.toContainText(
    /暂无数据|当前节点无运行实例|No data|No running instances/i,
  );
  failed = false;
  await ui("retry-list").click();
  const selection = table.getByRole("checkbox", { name: /demo/ });
  await expect(selection).toHaveCount(1);
  await selection.press("Space");
  await ui("refresh-list").click();
  await expect(ui("refresh-list")).toBeEnabled();
  await expect(selection).toBeChecked();
  failed = true;
  await ui("refresh-list").click();
  await expect(ui("refresh-list")).toHaveText(en ? "Retry" : "重试");
  await expect(selection).toBeChecked();
  const wrapper = table.locator(".vl-table-wrapper");
  assert.ok(
    await wrapper.evaluate((el) => el.scrollWidth <= el.clientWidth + 1),
  );
  if (en) {
    await table.getByRole("button", { name: "Actions" }).click();
    await page.getByText("Audit", { exact: true }).click();
    await expect(ui("instance-audit-table")).toContainText("Example entry");
    auditFailed = true;
    await ui("refresh-audit").click();
    await expect(ui("refresh-audit")).toHaveText("Retry");
    await expect(ui("instance-audit-table")).toContainText("Example entry");
    await page.keyboard.press("Escape");
  }
  await page.getByRole("tab").nth(1).click();
  await expect(ui("sim-rules-table")).toBeVisible();
  await expect(ui("refresh-list")).toBeEnabled();
  assert.equal(ruleRequests, 1);
  await expect(ui("retry-list")).toBeVisible();
  await expect(ui("rule-package-upload")).toBeDisabled();
  packageFailed = false;
  await ui("retry-list").click();
  await expect(ui("rule-package-upload")).toBeEnabled();
  assert.deepEqual(errors, []);
  await page.close();
}

(async () => {
  const browser = await chromium.launch();
  try {
    await check(browser, "en-US", "dark", 960, 610);
    await check(browser, "zh-CN", "light", 1200, 750);
    console.log(
      "PASS: 首次重试、刷新勾选、审计列表、请求去重、双主题和中英文布局",
    );
  } finally {
    await browser.close();
  }
})().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
