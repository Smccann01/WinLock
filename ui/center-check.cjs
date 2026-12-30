const { chromium } = require("playwright-core");
const { pathToFileURL } = require("node:url");
const assert = require("node:assert/strict");
(async () => {
  const browser = await chromium.launch({
    executablePath: process.env.CHROME_PATH || "/usr/bin/google-chrome",
  });
  try {
    const page = await browser.newPage({
      viewport: { width: 1360, height: 950 },
    });
    const errors = [];
    page.on("pageerror", (e) => errors.push(e.message));
    page.setDefaultTimeout(5000);
    await page.addInitScript(() => {
      const time = (offset = 0) => new Date(Date.now() + offset).toISOString();
      const image = {
        Path: "C:\\Training\\example.exe",
        Digest: "d".repeat(64),
      };
      const sample = (window.sample = {
        Host: "ACADEMY-PC",
        OS: "Windows · Desktop fixture",
        At: time(),
        SecurityRead: "Available",
        Activity: {
          Security: "Subscribed",
          Directory: "Watching",
          Gaps: 0,
          Dropped: 0,
          Events: [],
        },
        FeedSize: 0,
        Issues: [],
        Processes: [{ PID: 42, Name: "example.exe", Parent: 4 }],
        Network: [
          {
            PID: 42,
            Local: "192.0.2.5:51000",
            Remote: "203.0.113.42:9443",
            State: "ESTABLISHED",
          },
        ],
        Started: { 42: time(-50000) },
        Images: { 42: image },
        Decisions: {
          Recent: [
            {
              At: time(),
              Target: "203.0.113.42",
              Rule: "TEST",
              Reason: "Second observation required",
              Outcome: "Abstain",
            },
          ],
        },
        Findings: [
          {
            Severity: "Medium",
            Title: "Review connection ownership",
            Rule: "TEST",
            Action: "Review network evidence",
            Evidence: "Fixture",
          },
        ],
      });
      const state = (window.state = {
        Policy: "Scalpel",
        Sessions: null,
        CooldownUntil: null,
        Uncertain: false,
        Schema: 1,
        Paused: false,
        CheckRequired: false,
        Receipt: { ID: "", Verified: false },
      });
      window.actions = [];
      window.go = {
        main: {
          Console: {
            Snapshot: async () => {
              if (window.offline) throw Error("Service offline");
              return { Latest: sample, Timeline: [] };
            },
          },
          Desktop: {
            SaveSummary: async (counts) => {
              window.savedCounts = counts;
              return true;
            },
          },
          Admin: {
            DefenseStatus: async () => {
              const result = {
                Host: sample.Host,
                Elevated: !window.standard,
                Service: window.offline ? "Stopped" : "Running",
                Controller: window.standard
                  ? null
                  : { Captured: time(), ...structuredClone(state) },
              };
              if (window.hold) {
                window.hold = false;
                await new Promise((resolve) => (window.finish = resolve));
              }
              return result;
            },
            Status: async () => ({
              Service: "Running",
              History: "",
              Version: "0.32.9",
              Recovery: "No receipt",
              Configured: false,
              Policy: "OBSERVE",
            }),
            PreviewResponse: async () => window.actions.push("preview"),
            ConfirmResponse: async () => window.actions.push("confirm"),
            DiscardResponse: async () => window.actions.push("discard"),
            Live: async (action) => {
              window.actions.push(action);
              return "";
            },
            Inventory: async () => ({ Rows: [] }),
            Incidents: async () => ({
              Queue: {
                Cursor: 1,
                Capacity: 256,
                Gap: "",
                Items: [
                  {
                    Target: image.Path,
                    ID: "file",
                    Rule: "FIM-01",
                    First: time(),
                    Last: time(),
                    Count: 1,
                    Timeline: [],
                    Status: "Open",
                  },
                ],
              },
              Cases: {},
            }),
            Execute: async (action) => {
              window.actions.push(action);
            },
          },
        },
      };
    });
    await page.goto(pathToFileURL("cmd/dashboard/dist/index.html").href);
    const btn = (name) => page.getByRole("button", { name, exact: true });
    const see = (text) =>
      page
        .getByText(text, { exact: true })
        .filter({ visible: true })
        .first()
        .waitFor();
    const update = (data) =>
      page.evaluate((d) => {
        Object.assign(window.state, d);
        window.dispatchEvent(new Event("focus"));
      }, data);
    const bar = page.locator("body .recoveryBar:visible").last();
    await see("Scalpel policy configured");
    await page.screenshot({ path: "bin/Control-Center-overview.png" });
    const key = (k) => page.keyboard.press(k);
    await btn("Admin").focus();
    await key("Enter");
    const sections = page.getByRole("navigation", { name: "Admin sections" });
    await sections.getByRole("button", { name: "WinLock" }).focus();
    await key("ArrowDown");
    assert.equal(
      await page.evaluate(() => document.activeElement.textContent),
      "Incidents",
    );
    await key("Home");
    await key("F6");
    assert(await page.locator(".centerContent:focus").count());
    await key("F6");
    assert(await sections.locator("button:focus").count());
    await key("F1");
    const guide = page.getByRole("dialog", { name: "WinLock help" });
    await guide.waitFor();
    for (const [width, height] of [
      [1440, 1000],
      [1180, 800],
      [800, 560],
      [640, 448],
      [480, 333],
      [400, 280],
    ]) {
      await page.setViewportSize({ width, height });
      assert(
        await guide.evaluate((g) => g.scrollWidth <= g.clientWidth + 1),
        "guide overflow at " + width,
      );
      await btn("Save redacted summary").scrollIntoViewIfNeeded();
      assert(await btn("Save redacted summary").isVisible());
    }
    await page.setViewportSize({ width: 1180, height: 800 });
    await page.emulateMedia({ forcedColors: "active" });
    await btn("Save redacted summary").focus();
    await key("Enter");
    await see("Redacted summary saved.");
    const counts = await page.evaluate(() => window.savedCounts);
    assert.deepEqual(Object.keys(counts).sort(), [
      "ActivityGaps",
      "Connections",
      "Dropped",
      "Findings",
      "Issues",
      "Processes",
    ]);
    assert.equal(counts.Processes, 1);
    assert.equal(counts.Connections, 1);
    assert(
      Object.values(counts).every((n) => n === null || Number.isInteger(n)),
    );
    await page.screenshot({ path: "bin/High-contrast-0.32.9-fixture.png" });
    await page.emulateMedia({ forcedColors: "none" });
    await page.setViewportSize({ width: 1440, height: 1080 });
    await guide.evaluate((g) => (g.scrollTop = 0));
    await page.screenshot({ path: "bin/Help-0.32.9-fixture.png" });
    await key("Escape");
    await guide.waitFor({ state: "hidden" });
    assert(await sections.locator("button:focus").count());
    await key("Escape");
    await page.locator("dialog.fullCenter").waitFor({ state: "hidden" });
    assert(await btn("Admin").evaluate((b) => b === document.activeElement));
    await page.setViewportSize({ width: 1360, height: 950 });
    console.log(
      "Keyboard navigation, focus return, guide reflow, forced colors and summary allowlist passed",
    );
    await btn("File incidents").click();
    await page.getByText("Investigate current evidence").click();
    await page
      .getByText(/Destination decision .*Second observation required/)
      .waitFor();
    await page.screenshot({ path: "bin/Control-Center-investigation.png" });
    await page.getByText("Investigate current evidence").click();
    await btn("Close control center").click();
    await page.locator("nav").getByRole("button", { name: "Network" }).click();
    await page.getByText("No matching peer record", { exact: true }).click();
    await page.getByText(/On-disk SHA-256/).waitFor();
    await update({
      Sessions: [
        {
          ID: "shadow",
          Owner: "analyst",
          Mode: "shadow",
          Heartbeat: new Date().toISOString(),
          Deadline: new Date(Date.now() + 120000).toISOString(),
        },
      ],
    });
    await page.getByText(/Shadow ·/).waitFor();
    await update({ Sessions: null, Uncertain: true });
    await see("Controller session uncertain");
    await update({ Policy: "Unconfigured", Uncertain: false });
    await see("No live policy");
    await update({
      Policy: "Scalpel",
      Sessions: [
        {
          ID: "fixture",
          Mode: "arm-once",
          Owner: "Local admin",
          Heartbeat: new Date().toISOString(),
          Deadline: new Date(Date.now() + 550000).toISOString(),
        },
      ],
      CooldownUntil: new Date(Date.now() + 1200000).toISOString(),
    });
    await see("One-shot controller observed");
    await page.getByText(/Rearm cooldown/).waitFor();
    await btn("Defense").click();
    await see("Review session and policy before proceeding");
    assert(await btn("Preview live restriction").isDisabled());
    await btn("Close control center").click();
    const receipt = {
      Scope: "Scalpel",
      Target: "203.0.113.42",
      Effect: "Traffic unverified",
      At: new Date().toISOString(),
      Deadline: new Date(Date.now() + 49000).toISOString(),
      ID: "test",
      Verified: false,
    };
    await update({
      Sessions: null,
      CheckRequired: true,
      Paused: true,
      Receipt: receipt,
    });
    await see("Recovery check required");
    assert.match(await bar.innerText(), /planned release/);
    await page.evaluate(() => window.scrollTo(0, 0));
    await page.screenshot({ path: "bin/Control-Center-recovery.png" });
    for (const [width, height] of [
      [1440, 1000],
      [1180, 800],
      [800, 560],
      [640, 448],
    ]) {
      await page.setViewportSize({ width, height });
      await page.evaluate(() => window.scrollTo(0, document.body.scrollHeight));
      assert(
        await page.evaluate(
          () => document.documentElement.scrollWidth <= innerWidth + 1,
        ),
        "horizontal overflow " + width,
      );
      const box = await btn("Release live").boundingBox();
      assert(box.y >= 0 && box.y + box.height < height);
    }
    assert.deepEqual(await page.evaluate(() => window.actions), []);
    await btn("Release live").click();
    await see("Request sent. Check recovery before continuing.");
    await update({
      Receipt: { ...receipt, Deadline: new Date(0).toISOString() },
    });
    await page
      .getByText(/Verify removal/)
      .filter({ visible: true })
      .first()
      .waitFor();
    await update({
      Receipt: { ...receipt, Verified: true },
      CheckRequired: false,
      Paused: false,
    });
    await see("Cleanup verified");
    await update({ Schema: 0 });
    await see("Controller status unknown");
    await update({ Schema: 1, Captured: "2020-01-01T00:00:00Z" });
    await see("Controller status unknown");
    await page.evaluate(() => {
      delete window.state.Captured;
      window.standard = true;
      window.dispatchEvent(new Event("focus"));
    });
    await see("Standard access · controller status unavailable");
    await page.evaluate(() => {
      window.standard = false;
      window.offline = true;
      window.hold = true;
      window.dispatchEvent(new Event("focus"));
    });
    await page.waitForFunction(() => !!window.finish);
    await update({ Policy: "Unconfigured" });
    await page.evaluate(() => window.finish());
    await see("No live policy");
    await btn("Refresh").click();
    await see("Disconnected");
    await btn("Recovery").click();
    await page.getByText("Recovery checklist").waitFor();
    assert.deepEqual(await page.evaluate(() => window.actions), ["release"]);
    assert.deepEqual(errors, []);
    console.log(
      "Control Center navigation, identity, authority, cooldown, recovery, stale and offline states passed",
    );
  } finally {
    await browser.close();
  }
})().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
