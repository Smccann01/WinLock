const { chromium } = require("playwright-core");
const { pathToFileURL } = require("node:url");
const assert = require("node:assert/strict");
(async () => {
  const browser = await chromium.launch({
    executablePath: process.env.CHROME_PATH || "/usr/bin/google-chrome",
  });
  try {
    const page = await browser.newPage({
      viewport: { width: 1440, height: 1080 },
    });
    page.setDefaultTimeout(5500);
    const errors = [];
    page.on("pageerror", (e) => errors.push(e.message));
    await page.addInitScript(() => {
      const at = (delta = 0) => new Date(Date.now() + delta).toISOString();
      const app = "C:\\Training\\Example.exe",
        digest = "dec0".repeat(16);
      const state = (window.state = {
        Schema: 1,
        Policy: "Scalpel",
        Uncertain: false,
        CheckRequired: false,
        Paused: false,
        Receipt: { ID: "", Verified: false },
        Sessions: null,
        CooldownUntil: null,
      });
      const incident = (window.incident = {
        Target: app,
        ID: "incident-1",
        Rule: "FIM-01",
        Revision: 3,
        First: at(-62000),
        Last: at(-62000),
        Status: "Open",
        Count: 1,
        Partial: false,
        Timeline: [
          {
            After: digest,
            At: at(-62000),
            Before: "d".repeat(64),
            Sequence: 110,
          },
        ],
      });
      window.actions = [];
      window.discarded = [];
      window.go = {
        main: {
          Console: {
            Snapshot: async () => ({
              Latest: {
                Host: "ACADEMY-PC",
                At: at(),
                OS: "Training fixture",
                Network: [],
                Findings: [],
                Processes: [],
              },
            }),
          },
          Admin: {
            Status: async () => ({
              Service: "Running",
              Version: "0.32.9",
              Recovery: "No receipt",
              History: "",
              Policy: "OBSERVE",
            }),
            DefenseStatus: async () => ({
              Host: "ACADEMY-PC",
              Elevated: true,
              Service: "Running",
              Controller: { ...structuredClone(state), Captured: at() },
            }),
            Inventory: async () => ({ Rows: [] }),
            Incidents: async () => ({
              Queue: {
                Items: [structuredClone(incident)],
                Gap: "",
                Cursor: 111,
                Capacity: 256,
              },
              Cases: {},
            }),
            PreviewResponse: async (id, revision) => {
              if (id !== "incident-1" || revision !== 3)
                throw Error("wrong source");
              return {
                Ticket: "single",
                Machine: "ACADEMY-PC",
                Digest: window.mismatch ? "e".repeat(64) : digest,
                Application: app,
                Operator: "Lab operator",
                PID: 4120,
                Scope: state.Policy,
                Address: "203.0.113.42",
                Endpoint: "203.0.113.42:9443",
                Decision: "decision-1",
                Recovery: "10.0.0.74:9444",
                Sequence: 111,
                Started: at(-120000),
                Observed: at(-8000),
                Expires: at(window.short ? 1200 : 80000),
                Impact: "1 observed owner · Example.exe (PID 4120)",
                Limit: 30,
              };
            },
            DiscardResponse: async (k) => window.discarded.push(k),
            ConfirmResponse: async (k, reason) => {
              if (k !== "single" || reason !== "Verified in local lab")
                throw Error("wrong parameters");
              if (window.reject) throw Error(window.reject);
              window.actions.push("confirm");
              state.CheckRequired = true;
              state.Receipt = {
                ID: "receipt-1",
                Scope: state.Policy,
                Decision: "decision-1",
                Target: "203.0.113.42",
                At: at(),
                Effect: "Traffic effect unverified",
                Deadline: at(29000),
                Verified: false,
              };
              window.dispatchEvent(new Event("focus"));
              await new Promise((r) => (window.finish = r));
              return "Controller finished";
            },
            Live: async (action) => {
              window.actions.push(action);
              if (action !== "release") throw Error("unexpected command");
              state.CheckRequired = false;
              state.Receipt.Verified = true;
              window.finish();
              return "";
            },
          },
        },
      };
    });
    await page.goto(pathToFileURL("cmd/dashboard/dist/index.html").href);
    const button = (name) => page.getByRole("button", { name, exact: true });
    const click = (name) => button(name).click();
    const review = () => click("Check incident eligibility");
    const confirm = "Confirm live change in Windows";
    const explain = () =>
      page.getByLabel("Response reason").fill("Verified in local lab");
    const text = (s) =>
      page
        .getByText(s, { exact: true })
        .filter({ visible: true })
        .first()
        .waitFor();
    await click("File incidents");
    await page.evaluate(() => (window.mismatch = true));
    await review();
    await text("Error: Evidence changed. Reload and review again.");
    await page.evaluate(() => {
      window.mismatch = false;
      window.short = true;
    });
    await review();
    await explain();
    await text("Review expired or policy changed. Discard and check again.");
    assert(await button(confirm).isDisabled());
    await click("Discard live preview");
    await page.waitForFunction(() => window.discarded.includes("single"));
    await page.evaluate(() => {
      window.short = false;
      window.state.Policy = "Shield";
      window.dispatchEvent(new Event("focus"));
    });
    await text("Shield policy configured");
    await review();
    await text("Shield · 203.0.113.42");
    assert(await button(confirm).isDisabled());
    await page.getByText(/All applications · New outbound TCP/).waitFor();
    await explain();
    for (const width of [640, 800, 1180, 1440]) {
      await page.setViewportSize({
        width,
        height: width === 1440 ? 1080 : 560,
      });
      assert(
        await page
          .locator(".centerContent")
          .evaluate((e) => e.scrollWidth <= e.clientWidth + 1),
        "overflow " + width,
      );
    }
    await page.screenshot({ path: "bin/Incident-response-0.32.9-fixture.png" });
    for (const reason of ["Windows approval declined", "Incident changed"]) {
      await page.evaluate((r) => (window.reject = r), reason);
      await click(confirm);
      await text("Error: " + reason);
      await review();
      await explain();
    }
    await click("Discard live preview");
    await page.evaluate(() => {
      window.reject = "";
      window.state.Policy = "Scalpel";
      window.dispatchEvent(new Event("focus"));
    });
    await text("Scalpel policy configured");
    await review();
    await explain();
    await click(confirm);
    await text("Recovery check required");
    assert(await button("Close control center").isDisabled());
    await page
      .getByRole("dialog")
      .getByRole("button", { name: "Release live", exact: true })
      .click();
    await text("Cleanup verified");
    assert.deepEqual(await page.evaluate(() => window.actions), [
      "confirm",
      "release",
    ]);
    await page.evaluate(() => (window.incident.Partial = true));
    await click("Reload incidents");
    await page.getByText(/Live review requires an unresolved/).waitFor();
    assert.equal(await button("Check incident eligibility").count(), 0);
    assert.deepEqual(errors, []);
    console.log(
      "Incident preview, mismatch, expiry, discard, refusal, changed evidence, approval, early release and verified receipt passed",
    );
  } finally {
    await browser.close();
  }
})().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
