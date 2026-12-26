/** 仅使用离线构建产物和模拟 API 响应，验证列表、通知与语言。 */
import { chromium, expect } from "@playwright/test";
import path from "node:path";
import { readFile } from "node:fs/promises";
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
  const rules = [];
  const row = {
    id: "demo",
    ruleId: "sample",
    ruleName: "Demo",
    protocol: "demo",
    status: "running",
    pcapStatus: "idle",
    pcapDurationSeconds: 300,
    pcapSizeLimited: false,
    endpoints: [],
    createdAt: "2026-01-01",
    updatedAt: "2026-01-01",
  };
  const second = { ...row, id: "other", ruleName: "Other" };
  let includeSecond = false;
  const captureRequests = [];
  let downloadCount = 0;
  const ui = (name) => page.locator('[data-ui="' + name + '"]');
  await page.route("**/*", (route) => {
    const url = new URL(route.request().url());
    if (
      url.origin === "https://suite.invalid" &&
      url.pathname.startsWith("/api/instances/demo/pcap")
    ) {
      const request = route.request();
      if (request.method() === "POST" && url.pathname.endsWith("/download")) {
        assert.ok(request.isNavigationRequest());
        if (++downloadCount > 1) {
          return route.fulfill({ status: 404, json: { success: false } });
        }
        return route.fulfill({
          headers: {
            "content-type": "application/vnd.tcpdump.pcap",
            "content-disposition": 'attachment; filename="veydeck-80-1.pcap"',
          },
          body: Buffer.alloc(44, 42),
        });
      }
      if (request.method() === "POST" && url.pathname.endsWith("/start")) {
        const body = request.postDataJSON();
        captureRequests.push(body);
        Object.assign(row, {
          pcapStatus: "capturing",
          pcapStartTime: Math.floor(Date.now() / 1000),
          pcapDurationSeconds: body.durationSeconds,
        });
      } else if (
        request.method() === "POST" &&
        url.pathname.endsWith("/stop")
      ) {
        Object.assign(row, {
          pcapStatus: "ready",
          pcapStartTime: null,
          pcapArtifactId: "018f9fe4-ffac-765d-bc45-d019fffd4e4e",
          pcapFilePath: "pcap_demo.pcap",
        });
      } else if (request.method() === "DELETE") {
        Object.assign(row, {
          pcapStatus: "idle",
          pcapStartTime: null,
          pcapDurationSeconds: 300,
          pcapSizeLimited: false,
          pcapFilePath: null,
        });
      } else return route.abort();
      return route.fulfill({ json: { success: true, data: row } });
    }
    if (
      url.origin === "https://suite.invalid" &&
      url.pathname === "/api/rules" &&
      route.request().method() === "POST"
    ) {
      const { name, protocol, defaultPort, configJson } = route
        .request()
        .postDataJSON();
      const saved = {
        id: "rule-test-" + rules.length,
        name,
        protocol,
        defaultPort,
        configJson: JSON.stringify({ behavior: configJson }),
        createdAt: row.createdAt,
        updatedAt: row.updatedAt,
      };
      rules.push(saved);
      return route.fulfill({ json: { success: true, data: saved } });
    }
    if (
      url.origin !== "https://suite.invalid" ||
      route.request().method() !== "GET"
    )
      return route.abort();
    const uri = url.pathname;
    if (uri === "/desktop")
      return route.fulfill({
        contentType: "text/html",
        body: `<script>
          window.messages=[];
          window.addEventListener("message",({data})=>messages.push(data));
          </script><iframe src="/" style="width:96vw;height:96vh"></iframe>`,
      });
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
    if (uri === "/api/instances/pcap/status")
      return ok(includeSecond ? [row, second] : [row]);
    if (uri === "/api/instances")
      return failed ? fail() : ok(includeSecond ? [row, second] : [row]);
    if (uri === "/api/rules") {
      ruleRequests++;
      return ok(rules);
    }
    if (uri === "/api/rule-package/current")
      return packageFailed ? fail() : ok(null);
    if (uri === "/api/capabilities")
      return ok({
        schemaVersion: 1,
        protocols: [
          {
            protocol: "http",
            endpoints: [{ id: "main", defaultHostPort: 8080 }],
            fields: [
              { path: "server_header", labelKey: "serverHeader", kind: "text" },
              {
                path: "headers",
                labelKey: "responseHeaders",
                kind: "key_value",
              },
              {
                path: "credentials",
                labelKey: "credentials",
                kind: "credentials",
              },
            ],
            eventTypes: [],
          },
        ],
      });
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
  failed = false;
  includeSecond = true;
  await ui("refresh-list").click();
  await checkCapture(page, ui, row, captureRequests, en);
  await page.getByRole("tab").nth(1).click();
  await expect(ui("sim-rules-table")).toBeVisible();
  await expect(ui("refresh-list")).toBeEnabled();
  assert.equal(ruleRequests, 1);
  await expect(ui("retry-list")).toBeVisible();
  await expect(ui("rule-package-upload")).toBeDisabled();
  packageFailed = false;
  await ui("retry-list").click();
  await expect(ui("rule-package-upload")).toBeEnabled();
  await checkHttpHeaders(page, ui, rules, en);
  await checkAnalysis(page, row, en);
  await checkCapturePolling(page, ui, row, en);
  assert.deepEqual(errors, []);
  await page.close();
}

/** 用虚拟时钟跳过到期秒，验证十五个实例共用一次查询且终态停止轮询。 */
async function checkCapturePolling(page, ui, sample, en) {
  const start = Date.parse("2026-01-01T00:00:00Z");
  await page.clock.install({ time: new Date(start - 10000) });
  await page.clock.pauseAt(new Date(start));
  const rows = Array.from({ length: 15 }, (_, index) => ({
    ...sample,
    id: "poll-" + index,
    ruleName: "Test " + index,
    pcapStatus: "capturing",
    pcapStartTime: start / 1000 - 292,
    pcapSizeLimited: false,
    pcapFilePath: null,
    pcapArtifactId: null,
  }));
  let lists = 0,
    polls = 0;
  await page.route("**/api/instances", (route) => {
    lists++;
    return route.fulfill({ json: { success: true, data: rows } });
  });
  await page.route("**/api/instances/pcap/status", (route) => {
    polls++;
    if (polls === 5 || polls === 6)
      return route.fulfill({ status: 503, json: { success: false } });
    const data = rows.map(
      ({
        id,
        pcapStatus,
        pcapStartTime,
        pcapDurationSeconds,
        pcapFilePath,
        pcapSizeLimited,
      }) => ({
        id,
        pcapStatus,
        pcapStartTime,
        pcapDurationSeconds,
        pcapFilePath,
        pcapSizeLimited,
      }),
    );
    return route.fulfill({ json: { success: true, data } });
  });
  await page.goto("https://suite.invalid/");
  await expect(ui("stop-forensic")).toHaveCount(15);
  await page.clock.runFor(1000);
  await expect.poll(() => polls).toBe(1);
  await page.clock.runFor(4000);
  assert.equal(polls, 1);
  await page.clock.runFor(1000);
  await expect.poll(() => polls).toBe(2);
  await page.clock.fastForward(3000);
  await expect(ui("capture-stopping")).toHaveCount(15);
  await expect(ui("capture-stopping").first()).toHaveText(
    en ? "Stopping…" : "正在结束…",
  );
  await expect(ui("stop-forensic")).toHaveCount(0);
  await expect(
    page.locator(".live-pulse-bars, .capturing-row-indicator"),
  ).toHaveCount(0);
  await expect.poll(() => polls).toBe(3);
  for (const row of rows)
    Object.assign(row, { pcapStatus: "saving", pcapStartTime: null });
  await page.clock.runFor(1000);
  await expect(ui("capture-saving")).toHaveCount(15);
  await expect(ui("capture-saving").first()).toHaveText(
    en ? "Saving…" : "正在保存…",
  );
  await expect(ui("download-pcap")).toHaveCount(0);
  assert.equal(polls, 4);
  // 连续失败保留保存状态，只报告一次，恢复后移除已从其他窗口下线的实例。
  const failure = page.getByText(
    /Could not load capture progress|无法获取取证进度/,
  );
  await page.clock.runFor(1000);
  await expect(failure).toHaveCount(1);
  await page.clock.runFor(1000);
  await expect.poll(() => polls).toBe(6);
  await expect(ui("capture-saving")).toHaveCount(15);
  await expect(failure).toHaveCount(1);
  rows.pop();
  for (const row of rows)
    Object.assign(row, { pcapStatus: "ready", pcapFilePath: row.id + ".pcap" });
  Object.assign(rows[0], { pcapStatus: "idle", pcapFilePath: null });
  Object.assign(rows[1], { pcapStatus: "failed", pcapFilePath: null });
  await page.clock.runFor(1000);
  await expect(ui("download-pcap")).toHaveCount(12);
  await expect(ui("start-forensic")).toHaveCount(2);
  await expect(
    page.getByText(/Could not save the PCAP|PCAP 文件保存失败/),
  ).toBeVisible();
  await page.clock.runFor(10000);
  assert.equal(polls, 7);
  assert.equal(lists, 1);
}

/** 验证每个实例独立选择时长、服务端计时、提前结束和成品删除。 */
async function checkCapture(page, ui, row, requests, en) {
  const duration = ui("sim-deployments-table").getByRole("combobox");
  const minutes = (n) => (en ? n + " min" : n + " 分钟");
  await expect(duration).toHaveCount(2);
  await expect(duration.first()).toHaveText(minutes(5));
  await duration.first().click();
  await expect(page.getByRole("option")).toHaveCount(7);
  await page.getByRole("option", { name: minutes(30), exact: true }).click();
  await expect(duration.first()).toHaveText(minutes(30));
  await expect(duration.last()).toHaveText(minutes(5));
  await ui("start-forensic").first().click();
  await expect(ui("stop-forensic")).toContainText("/ 30:00");
  assert.deepEqual(requests, [{ durationSeconds: 1800 }]);
  await expect(duration).toHaveCount(1);
  row.pcapStartTime -= 360;
  await ui("refresh-list").click();
  await expect(ui("stop-forensic")).toContainText("06:");
  await ui("stop-forensic").click();
  await expect(ui("download-pcap")).toBeVisible();
  await expect(ui("open-capture-analysis")).toHaveCount(0);
  const pending = page.waitForEvent("download");
  await ui("download-pcap").click();
  const download = await pending;
  assert.equal(download.suggestedFilename(), "veydeck-80-1.pcap");
  assert.deepEqual(await readFile(await download.path()), Buffer.alloc(44, 42));
  await ui("download-pcap").click();
  const failure = page.getByText(
    en ? "Failed to download PCAP file" : "下载 PCAP 失败",
    { exact: true },
  );
  await expect(failure).toBeVisible();
  await page
    .getByRole("alert")
    .filter({ has: failure })
    .getByRole("button")
    .click();
  await expect(failure).toBeHidden();
  assert.equal(page.url(), "https://suite.invalid/");
  await expect(ui("delete-forensic")).toHaveText(en ? "Delete" : "删除");
  const confirm = page.getByRole("alertdialog");
  await ui("delete-forensic").click();
  await expect(confirm).toContainText("PCAP");
  await page.keyboard.press("Escape");
  await expect(ui("download-pcap")).toBeVisible();
  await ui("delete-forensic").click();
  await confirm
    .getByRole("button", { name: en ? "Delete" : "删除", exact: true })
    .click();
  await expect(duration).toHaveCount(2);
  await expect(duration.first()).toHaveText(minutes(5));
  await ui("start-forensic").first().click();
  await expect(ui("stop-forensic")).toContainText("/ 05:00");
  assert.equal(requests[1].durationSeconds, 300);
  Object.assign(row, {
    pcapStatus: "ready",
    pcapStartTime: null,
    pcapSizeLimited: true,
    pcapFilePath: "pcap_demo.pcap",
  });
  await expect(ui("pcap-size-limit")).toContainText("512 MiB", {
    timeout: 8000,
  });
  await expect(ui("download-pcap")).toBeVisible();
}

/** 检查表单与高级模式互转、错误拦截、提交字段和详情显示。 */
async function checkHttpHeaders(page, ui, rules, en) {
  const input = (name) =>
    page.locator(
      'input[data-ui="' + name + '"], [data-ui="' + name + '"] input',
    );
  const global = ui("http-headers-global");
  const route = ui("http-headers-route");
  await ui("create-rule").click();
  await input("rule-name").fill("HTTP headers");
  await global.locator('[data-ui="add-header"]').press("Enter");
  await input("header-name").first().fill("X-Source");
  await input("header-value").first().fill("global");
  // 点击窗口外的遮罩后仍可继续编辑，且保留已填写的规则和响应头。
  const overlay = ui("create-rule-dialog");
  await overlay.click({ position: { x: 4, y: 4 } });
  await expect(input("rule-name")).toHaveValue("HTTP headers");
  await expect(input("header-value").first()).toHaveValue("global");
  await global.locator('[data-ui="add-header"]').click();
  const name = input("header-name").nth(1);
  for (const bad of ["bad name", "SERVER", "Content-Length", "x-source"]) {
    await name.fill(bad);
    await expect(global.locator('[data-ui="header-error"]')).toBeVisible();
  }
  await ui("submit-rule").click();
  await expect(global).toBeVisible();
  assert.equal(rules.length, 0);
  await ui("remove-header").last().click();
  await ui("add-http-route").click();
  await input("http-route-path").fill("/test");
  await route.locator('[data-ui="add-header"]').click();
  await input("header-name").last().fill("x-source");
  await input("header-value").last().fill("route");
  await expect(ui("header-error")).toHaveCount(0);
  const desktop = page.viewportSize();
  await page.setViewportSize({ width: 460, height: 690 });
  await input("header-value").last().fill("long-value".repeat(80));
  for (const editor of [global, route]) {
    await expect(editor).toBeVisible();
    assert.ok(
      await editor.evaluate(
        (el) =>
          el.scrollWidth <= el.clientWidth &&
          el.getBoundingClientRect().right <= window.innerWidth,
      ),
    );
  }
  await input("header-value").last().fill("route");
  await page.setViewportSize(desktop);
  await ui("rule-json").click();
  const json = ui("rule-json-input");
  const draft = JSON.parse(await json.inputValue());
  assert.deepEqual(draft.headers, { "X-Source": "global" });
  assert.deepEqual(draft.exploit_paths[0].response_headers, {
    "x-source": "route",
  });
  for (const fields of [
    { "Bad Name": "x" },
    { "X-Test": "bad\r\nvalue" },
    { "X-Test": 1 },
    { "X-Test": "a", "x-test": "b" },
    { Connection: "close" },
    Object.fromEntries(
      Array.from({ length: 129 }, (_, i) => ["X-" + i, "value"]),
    ),
    [],
  ]) {
    const invalid = structuredClone(draft);
    invalid.exploit_paths[0].response_headers = fields;
    const raw = JSON.stringify(invalid);
    await json.fill(raw);
    await ui("submit-rule").click();
    await expect(json).toHaveValue(raw);
    assert.equal(rules.length, 0);
  }
  for (const raw of [
    "{",
    JSON.stringify({ behavior: { headers: { Server: "no" } } }),
    JSON.stringify({ headers: { "X-Invalid": null } }),
  ]) {
    await json.fill(raw);
    await ui("submit-rule").click();
    await expect(json).toHaveValue(raw);
    assert.equal(rules.length, 0);
  }
  const unsupported = JSON.stringify({ ...draft, extra: "keep" });
  await json.fill(unsupported);
  await ui("rule-guided").click();
  await expect(json).toHaveValue(unsupported);
  draft.headers["X-Empty"] = "";
  draft.html = "<p>Test</p>";
  draft.server_header = "demo";
  draft.exploit_paths[0].response_headers["x-source"] = "updated";
  draft.exploit_paths.push({
    path: "/other",
    trigger_method: null,
    response_status: 200,
    response_body: "",
  });
  await json.fill(JSON.stringify(draft));
  await ui("rule-guided").click();
  await expect(input("header-value").last()).toHaveValue("updated");
  await expect(input("header-name").nth(1)).toHaveValue("X-Empty");
  await ui("submit-rule").click();
  await expect(ui("rule-details")).toBeVisible();
  assert.equal(rules.length, 1);
  assert.deepEqual(JSON.parse(rules[0].configJson).behavior, draft);
  await ui("rule-details").click();
  await expect(ui("http-global-detail")).toContainText("X-Source: global");
  await expect(ui("http-route-detail").first()).toContainText(
    "x-source: updated",
  );
  await expect(ui("http-route-detail").last()).toContainText(
    en ? "Inherit global headers" : "继承全局",
  );
  await page.keyboard.press("Escape");
  await ui("create-rule").click();
  await expect(ui("header-row")).toHaveCount(0);
  await input("rule-name").fill("HTTP JSON");
  await ui("rule-json").click();
  const direct = { headers: { "X-Test": "json" } };
  await json.fill(JSON.stringify(direct));
  await overlay.click({ position: { x: 4, y: 4 } });
  await expect(json).toHaveValue(JSON.stringify(direct));
  await ui("submit-rule").click();
  await expect(json).not.toBeVisible();
  assert.equal(rules.length, 2);
  assert.deepEqual(JSON.parse(rules[1].configJson).behavior, direct);

  // 禁用遮罩关闭后，三种主动退出方式仍然可用。
  for (const close of [
    () => ui("cancel-rule").click(),
    () => overlay.getByRole("button").filter({ hasText: "×" }).click(),
    () => page.keyboard.press("Escape"),
  ]) {
    await ui("create-rule").click();
    await expect(overlay).toBeVisible();
    await close();
    await expect(overlay).not.toBeVisible();
  }
}

(async () => {
  const browser = await chromium.launch();
  try {
    await check(browser, "en-US", "dark", 960, 610);
    await check(browser, "zh-CN", "light", 1200, 750);
    console.log(
      "PASS: 首次重试、刷新勾选、审计列表、请求去重、双主题、中英文布局、HTTP 响应头、抓包时长、15 实例到期与保存轮询、异常恢复和原生附件下载",
    );
  } finally {
    await browser.close();
  }
})().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});

/** 在同源宿主中验证成品关联、任务状态与安装变化。 */
async function checkAnalysis(page, row, en) {
  await page.goto("https://suite.invalid/desktop");
  const frame = page.frameLocator("iframe");
  const action = frame.locator('[data-ui="open-capture-analysis"]');
  const download = frame.locator('[data-ui="download-pcap"]');
  const remove = frame.locator('[data-ui="delete-forensic"]');
  const id = row.pcapArtifactId;
  const send = (type, payload) =>
    page.evaluate(
      ([type, payload]) =>
        window.frames[0].postMessage(
          { source: "veydeck-host", protocolVersion: 1, type, payload },
          location.origin,
        ),
      [type, payload],
    );
  const state = (status, artifacts = []) =>
    send("host:captures:state", { status, artifacts });
  await expect(remove).toBeVisible();
  await page.waitForFunction(
    (id) =>
      window.messages.some(
        (m) =>
          m.type === "suite:captures:lookup" &&
          m.payload.artifacts.includes(id),
      ),
    id,
    { timeout: 4000 },
  );
  await state("missing");
  await expect(action).toHaveCount(0);
  await expect(download).toHaveText(en ? "Download" : "下载");
  await state("disabled");
  await expect(action).toBeDisabled();
  await state("ready");
  await expect(action).toHaveText(en ? "Analyze" : "流量解析");
  await expect(download).toHaveText(en ? "Download" : "下载");
  await action.click();
  await page.waitForFunction(
    (id) =>
      window.messages.some(
        (m) => m.type === "suite:captures:open" && m.payload.artifactId === id,
      ),
    id,
    { timeout: 4000 },
  );
  await send("host:captures:progress", { [id]: 45 });
  await expect(action).toContainText("45%");
  await expect(remove).toBeDisabled();
  await send("host:captures:progress", {});
  await state("ready", [id]);
  await expect(action).toHaveText(en ? "View analysis" : "查看解析");
  await expect(download).toHaveText(en ? "Download" : "下载");
  await expect(remove).toBeEnabled();
}
