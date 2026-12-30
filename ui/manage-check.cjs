const { chromium } = require("playwright-core");
const { pathToFileURL } = require("node:url");
const assert = require("node:assert/strict");
(async () => {
  const browser = await chromium.launch({
    executablePath: process.env.CHROME_PATH || "/usr/bin/google-chrome",
  });
  try {
    const p = await browser.newPage({ viewport: { width: 1180, height: 800 } });
    const errors = [];
    p.on("pageerror", (e) => errors.push(e.message));
    p.setDefaultTimeout(4000);
    await p.addInitScript(() => {
      const lab = {
        Name: "WinLockLab",
        Label: "WinLock test worker",
        State: "Running",
        Detail:
          "Manual · PID 1940\nAccount: LocalService\nDepends on: None listed",
        Actions: ["Stop", "Restart"],
      };
      const locked = {
        Name: "EventLog",
        Label: "Windows Event Log",
        State: "Running",
        Detail: "Automatic · PID 1000",
        Refusal:
          "Use Windows Services under Tools for operating system and third-party services.",
      };
      const config = {
        Policy: { Enabled: false, Rules: ["ID-01"], Version: 1, Cooldown: 15 },
        Rules: [
          "BL-01",
          "NET-01",
          "FIM-01",
          "DRV-01",
          "DRV-02",
          "ID-01",
          "ID-02",
          "HM-01",
          "COR-01",
        ],
        Revision: "v1",
      };
      window.calls = [];
      let proposed;
      window.go = {
        main: {
          Console: {
            Snapshot: async () => ({
              Latest: {
                Host: "Training PC",
                OS: "Windows fixture",
                At: new Date().toISOString(),
                Findings: [],
                Network: [],
                Processes: [],
                Alerts: {
                  Enabled: true,
                  Recent: [
                    {
                      At: "14:04 UTC",
                      Rule: "ID-01",
                      Title: "Failed sign-in burst",
                      Evidence: "Example data",
                      Severity: "High",
                    },
                  ],
                },
              },
            }),
          },
          Admin: {
            Status: async () => ({
              Service: "Running",
              Version: "0.26.0",
              Policy: "OBSERVE",
              Recovery: "No receipt",
              History: JSON.stringify({
                at: "14:04 UTC",
                action: "Audit",
                state: "completed",
              }),
            }),
            Simulate: async () => ({
              Count: 60,
              Emitted: 4,
              Partial: 1,
              Gaps: 0,
              First: "14:01 UTC",
              Last: "15:00 UTC",
              PerRule: { "ID-01": 4 },
              Suppressed: 5,
            }),
            AlertSettings: async () => structuredClone(config),
            Inventory: async (g) => ({
              Rows:
                g === "Services"
                  ? [
                      locked,
                      lab,
                      {
                        Name: "LabReports",
                        State: "Stopped",
                        Label: "Reports worker",
                      },
                    ]
                  : [{ Name: g + " example", State: "Visible" }],
            }),
            PickFile: async (Reason) =>
              window.go.main.Admin.Prepare({
                Reason,
                Group: "Files",
                Action: "Watch file",
                Target: "demo.txt",
              }),
            Prepare: async (q) => {
              proposed = q;
              return {
                ...q,
                ID: "ticket",
                Expires: new Date(Date.now() + 120000).toISOString(),
                Impact: "Review impact",
                Recovery: "Check result",
              };
            },
            Confirm: async (id) => {
              window.calls.push([id, proposed]);
              if (proposed.Action === "Stop")
                throw Error("target changed since preview");
              return "Approved and verified";
            },
          },
        },
      };
    });
    await p.goto(pathToFileURL("cmd/dashboard/dist/index.html").href);
    const button = (name) => p.getByRole("button", { name, exact: true });
    await button("Admin").click();
    const d = p.getByRole("dialog");
    const click = (name) =>
      d.getByRole("button", { name, exact: true }).click();
    await click("Services");
    await d.getByText(/Use Windows Services/).waitFor();
    assert.equal(await d.getByText("Review stop").count(), 0);
    await d.getByLabel("Filter state").selectOption("Stopped");
    await d.getByText("1 of 3").waitFor();
    await d.getByLabel("Filter state").selectOption("");
    await d.getByLabel("Search inventory").fill("1940");
    assert(await button("Review stop").isDisabled());
    await d.getByLabel(/Reason/).fill("Maintenance drill");
    await p.screenshot({ path: "bin/Admin-services-0.26.0-fixture.png" });
    await click("Review stop");
    await click("Cancel");
    assert.equal(await p.evaluate(() => window.calls.length), 0);
    await click("Review stop");
    await click("Continue to Windows approval");
    await d.getByText(/target changed/).waitFor();
    for (const name of [
      "Processes",
      "Startup",
      "Tasks",
      "Accounts",
      "Sessions",
      "Sign-ins",
      "Files",
      "Listeners",
      "Tools",
    ]) {
      await click(name);
      await d
        .locator(".inventory")
        .getByText(name + " example")
        .waitFor();
    }
    await click("Files");
    await d.getByLabel(/Reason/).fill("Track training file");
    await click("Choose file");
    await d.getByText(/Watch file · demo/).waitFor();
    await click("Cancel");
    await click("History");
    await d
      .locator(".actionCard")
      .getByText("completed", { exact: true })
      .first()
      .waitFor();
    await click("Alerts");
    await click("Simulate on recent history");
    await d.getByText(/4 alerts from 60 samples/).waitFor();
    await d.getByLabel("Record alerts").check();
    assert.equal(await d.getByText(/4 alerts from 60 samples/).count(), 0);
    await d.getByLabel("Cooldown per rule").selectOption("5");
    await d.getByLabel(/File changed/).check();
    await d.getByLabel(/Reason/).fill("Pilot alert policy");
    await p.screenshot({ path: "bin/Admin-alerts-0.26.0-fixture.png" });
    await click("Review settings");
    await click("Continue to Windows approval");
    await d.getByText(/Approved and verified/).waitFor();
    const calls = await p.evaluate(() => window.calls);
    assert.equal(calls.length, 2);
    assert.deepEqual(calls[1][1].Policy, {
      Enabled: true,
      Rules: ["ID-01", "FIM-01"],
      Version: 1,
      Cooldown: 5,
    });
    for (const width of [800, 640, 420]) {
      await p.setViewportSize({ width, height: 560 });
      for (const name of ["Services", "Alerts"]) {
        await click(name);
        await d.locator(".manageBody,.ruleGrid").waitFor();
        assert(
          await d.evaluate((x) => x.scrollWidth <= x.clientWidth + 1),
          name + " overflow " + width,
        );
      }
    }
    assert.deepEqual(errors, []);
    console.log(
      "Admin inventory, search, protected targets, previews, declined drift, alert rules and layouts passed",
    );
  } finally {
    await browser.close();
  }
})().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
