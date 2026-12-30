const { chromium } = require("playwright-core");
const { pathToFileURL } = require("node:url");
const { resolve } = require("node:path");
const fs = require("node:fs");
const assert = require("node:assert/strict");
(async () => {
  const ver = fs.readFileSync("VERSION", "utf8").trim();
  const dir = "bin/desktop-" + ver;
  fs.mkdirSync(dir, { recursive: true });
  const browser = await chromium.launch({
    executablePath: process.env.CHROME_PATH || "/usr/bin/google-chrome",
  });
  try {
    const page = await browser.newPage();
    const errors = [];
    page.on("pageerror", (e) => errors.push(e.message));
    page.setDefaultTimeout(5000);
    await page.addInitScript((version) => {
      const now = new Date().toISOString();
      const events = Array.from({ length: 48 }, (_, i) => ({
        Time: new Date(Date.now() - i * 10200).toISOString(),
        Level: "Info",
        Source: "Collector",
        Detail: "Inventory sample",
      }));
      const sample = {
        Latest: {
          Host: "ACADEMY-LAB",
          OS: "Windows x64 · Synthetic training data",
          At: now,
          FeedSize: 0,
          FeedSource: "Local",
          Issues: [],
          Baseline: { Samples: 24, Images: [], Peers: [] },
          Files: {
            "policy.json": "Example",
            "canary.txt": "Example",
            hosts: "Example",
          },
          Processes: [
            "agent.exe",
            "dashboard.exe",
            "explorer.exe",
            "spoolsv.exe",
            "svchost.exe",
            "services.exe",
          ].map((Name, i) => ({ Name, Parent: 4, PID: 416 + i })),
          Network: [
            {
              Local: "127.0.0.1:8080",
              Remote: "0.0.0.0:0",
              State: "LISTENING",
              PID: 416,
            },
            {
              Local: "[::]:8443",
              Remote: "[::]:0",
              State: "LISTENING",
              PID: 421,
            },
          ],
          Activity: {
            Security: "Subscribed",
            Directory: "Watching",
            Dropped: 0,
            Gaps: 0,
            Events: events.slice(0, 3),
          },
          Findings: [
            {
              Rule: "NET-01",
              Severity: "Medium",
              Title: "Remote service listening",
              Evidence: "[::]:8443 · PID 421",
              Action:
                "Check the firewall scope and confirm this listener is required.",
            },
          ],
        },
        Timeline: events,
      };
      const capture = {
        At: now,
        Mission: "Full review",
        Revision: 1,
        Groups: [
          {
            Name: "Listeners",
            Rows: [
              { Name: "127.0.0.1:8080", Value: "TCP", State: "PID 416" },
              { Name: "[::]:8443", Value: "TCP", State: "PID 421" },
            ],
          },
          {
            Name: "Services",
            Rows: sample.Latest.Processes.slice(3).map((x) => ({
              Name: x.Name,
              Value: "Automatic",
              State: "Running",
            })),
          },
        ],
        Changes: [
          { Source: "Listeners", Name: "[::]:8443", Before: "", After: "TCP" },
        ],
        Alerts: [],
      };
      window.go = {
        main: {
          Console: { Snapshot: async () => sample },
          Admin: {
            Status: async () => ({
              Version: version,
              IntegrityError: "",
              Service: "Running",
              Policy: "OBSERVE",
              Recovery: "No receipt",
              Configured: false,
              History: "",
            }),
          },
          Desk: {
            Board: async () => ({
              Config: {
                Policy: {
                  Interval: 0,
                  Failures: 5,
                  Identity: true,
                  Startup: true,
                },
                Revision: 1,
                Approved: { Listeners: { "127.0.0.1:8080": "TCP" } },
              },
              Cases: [],
              Log: [],
            }),
            Scan: async () => ({ Capture: capture, Token: "preview" }),
          },
        },
      };
    }, ver);
    await page.goto(
      pathToFileURL(resolve("cmd/dashboard/dist/index.html")).href,
    );
    await page.getByText("Connected", { exact: true }).waitFor();
    const click = async (name) =>
      page.getByRole("button", { name }).first().click();
    for (const [width, height] of [
      [1440, 1000],
      [1180, 800],
      [800, 560],
      [640, 448],
      [534, 374],
      [400, 280],
    ]) {
      await page.setViewportSize({ width, height });
      const verify = async (name) => {
        const overflow = await page.evaluate(() => {
          const modal = document.querySelector("dialog[open]");
          const box = modal || document.documentElement;
          return box.scrollWidth - box.clientWidth;
        });
        assert(overflow <= 1, name + " at " + width + " overflow " + overflow);
        if (width === 1440)
          await page.screenshot({ path: dir + "/" + name + "-synthetic.png" });
      };
      await verify("Dashboard");
      await click(/^Admin$/);
      await page.getByText("Running", { exact: true }).first().waitFor();
      await verify("Admin");
      await page.keyboard.press("Escape");
      await click(/^Investigate/);
      await click(/^Run review$/);
      await page.getByLabel("Search records").waitFor();
      await verify("Investigate");
      await page.keyboard.press("Escape");
      await page.locator("dialog[open]").waitFor({ state: "hidden" });
      console.log(width, height, "desktop and dialogs passed");
    }
    assert.deepEqual(errors, []);
  } finally {
    await browser.close();
  }
})().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
