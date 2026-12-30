const { chromium } = require("playwright-core");
const { pathToFileURL } = require("node:url");
const { resolve } = require("node:path");
const assert = require("node:assert/strict");
(async () => {
  const browser = await chromium.launch({
    executablePath: process.env.CHROME_PATH || "/usr/bin/google-chrome",
  });
  try {
    const page = await browser.newPage({
      viewport: { width: 1180, height: 900 },
    });
    page.setDefaultTimeout(4000);
    const errors = [];
    page.on("pageerror", (e) => errors.push(e.message));
    await page.addInitScript(() => {
      const board = {
        Config: {
          Policy: { Interval: 0, Failures: 5, Identity: true, Startup: true },
          Revision: 0,
          Approved: { Listeners: { "127.0.0.1:8080": "TCP" } },
        },
        Cases: [],
        Log: [],
      };
      const data = {
        At: new Date().toISOString(),
        Mission: "Full review",
        Revision: 0,
        Groups: [
          {
            Name: "Listeners",
            Rows: [
              { Name: "127.0.0.1:8080", State: "PID 321", Value: "TCP" },
              { Name: "[::]:8443", State: "PID 1005", Value: "TCP" },
            ],
          },
          {
            Name: "Services",
            Rows: [{ Name: "WinLock", Value: "Automatic", State: "Running" }],
          },
          { Name: "Tasks", Rows: [], Warning: "Access denied" },
          {
            Name: "Sign-ins",
            Rows: [
              { Name: "10:01", State: "Failed", Value: "4625 · LogonType=3" },
              { Name: "10:08", State: "Success", Value: "4624 · LogonType=10" },
            ],
          },
        ],
        Changes: [
          { Source: "Listeners", Name: "[::]:8443", Before: "", After: "TCP" },
        ],
        Alerts: ["Tasks · Access denied"],
      };
      window.go = {
        main: {
          Console: {
            Snapshot: async () => {
              throw Error("Fixture · service offline");
            },
          },
          Desk: {
            Board: async () => structuredClone(board),
            Scan: async (name) => {
              window.scans = (window.scans || 0) + 1;
              return {
                Capture: { ...data, Mission: name },
                Token: "review",
              };
            },
            Update: async (r) => {
              if (r.Action === "approve") throw Error("review declined");
              if (r.Action === "create")
                board.Cases.unshift({
                  ID: 1,
                  Title: r.Title,
                  History: [],
                  Status: "Open",
                  Hash: "fixture",
                });
              if (r.Action === "close") board.Cases[0].Status = "Closed";
              if (r.Action === "policy") {
                board.Config.Policy = r.Policy;
                board.Config.Revision++;
              }
              return structuredClone(board);
            },
            Evidence: async (id) => ({
              Capture: data,
              Incident: board.Cases[0],
            }),
          },
          Admin: { Status: async () => ({ History: "" }) },
        },
      };
    });
    await page.clock.install();
    await page.goto(
      pathToFileURL(resolve("cmd/dashboard/dist/index.html")).href,
    );
    const btn = (name) => page.getByRole("button", { name, exact: true });
    const click = async (name) => btn(name).click();
    await click("Investigate");
    await click("Run review");
    await page.getByText("Tasks · Access denied", { exact: true }).waitFor();
    assert(
      !(await page.getByText(/Approve complete/).innerText()).includes("Tasks"),
    );
    await page.screenshot({ path: "bin/Investigate-0.25.0-fixture.png" });
    await click("Sign-ins · 2");
    await click("Remote interactive & sessions");
    assert.equal(await page.locator(".watchRows>div").count(), 1);
    await page.getByText(/4624 · LogonType=10/).waitFor();
    const note = page.getByLabel("Operator note");
    await note.fill("Authorized review");
    await click("Approve baseline");
    await page.getByText("review declined").waitFor();
    await page.getByPlaceholder("Case title").fill("Test incident");
    await click("Create case");
    await click("Verify evidence");
    await page.getByText(/Verified SHA-256/).waitFor();
    await note.fill("Resolved in lab");
    await click("Close case");
    await btn("Reopen case").waitFor();
    await click("Recovery");
    await page.getByLabel("Recovery guide").selectOption("Unexpected startup");
    await page.getByRole("checkbox").first().check();
    await click("Prepare follow-up review");
    assert.equal(await page.getByLabel("Mission").inputValue(), "Persistence");
    await click("Monitoring");
    await page.getByLabel("Include sign-in history").uncheck();
    await page.getByLabel("Review interval").selectOption("5");
    await note.fill("Disable in lab");
    await click("Save monitoring settings");
    await click("Review");
    assert.equal(await page.getByLabel("Mission").locator("option").count(), 3);
    await page.clock.fastForward(301000);
    assert.equal(await page.evaluate(() => window.scans), 1);
    await click("Close investigations");
    await page.clock.fastForward(301000);
    await page.waitForFunction(() => window.scans === 2);
    await page.setViewportSize({ width: 800, height: 560 });
    assert(
      await page.evaluate(() => document.documentElement.scrollWidth <= 800),
    );
    assert.deepEqual(errors, []);
    console.log(
      "Investigations fixture passed reviews, coverage, RDP filtering, approval refusal, cases, recovery and monitoring",
    );
  } finally {
    await browser.close();
  }
})().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
