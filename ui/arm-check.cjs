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
      state.AllowOnce = false;
      window.confirmed = 0;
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
            Incidents: async () => ({}),
            Live: async () => "",
            PreviewArm: async () => ({
              Ticket: "ticket",
              Fingerprint: "a1b2".repeat(16),
              Machine: "ACADEMY-PC",
              Operator: "Lab operator",
              Application: app,
              Digest: digest,
              Endpoint: "203.0.113.42:9443",
              Recovery: "192.0.2.10:443",
              Limit: 48,
              PolicyExpires: at(7200000),
              ReviewExpires: at(window.expired ? -1000 : 120000),
            }),
            DiscardArm: async () => {},
            ConfirmArm: async (key, reason) => {
              if (key !== "ticket" || reason !== "Authorized lab test")
                throw Error("wrong binding");
              if (window.decline) throw Error("declined");
              window.confirmed++;
              state.Arm = {
                ID: "test",
                Owner: "Lab operator",
                Key: "aa",
                State: "Waiting",
                At: at(),
                Decision: "",
              };
              state.Sessions = [
                {
                  ID: "test",
                  Mode: "arm-once",
                  Owner: "Lab operator",
                  Heartbeat: at(),
                  Deadline: at(600000),
                },
              ];
              state.CooldownUntil = at(1260000);
              return "test";
            },
            CancelArm: async (id) => {
              if (id !== "test") throw Error("wrong ID");
              state.Arm.State = "Cancel requested";
            },
          },
        },
      };
    });
    await page.goto(pathToFileURL("cmd/dashboard/dist/index.html").href);
    const button = (name) => page.getByRole("button", { name, exact: true });
    const click = (name) => button(name).click();

    const see = (s) => page.getByText(s, { exact: true }).first().waitFor();
    const refresh = () => click("Refresh status");
    const preview = "Review one-shot policy",
      authorize = "Authorize in Windows";
    await click("Arm once");
    await see(
      "Unavailable. Check pilot permission, Scalpel scope and at least ten minutes of policy lifetime.",
    );
    assert(await button(preview).isDisabled());
    await page.evaluate(() => {
      window.state.AllowOnce = true;
      window.expired = true;
    });
    await refresh();
    await click(preview);
    await see("Review unavailable or expired. Discard and recheck.");
    assert(await button(authorize).isDisabled());
    await click("Discard review");
    await page.evaluate(() => {
      window.expired = false;
      window.decline = true;
    });
    const prepare = async () => {
      await click(preview);
      assert(await button(authorize).isDisabled());
      await page.getByLabel("Authorization reason").fill("Authorized lab test");
      assert(await button(authorize).isDisabled());
      await page
        .getByRole("checkbox", { name: /independent recovery/ })
        .check();
    };
    await prepare();
    await click(authorize);
    await see("Error: declined");
    await page.evaluate(() => {
      window.decline = false;
    });
    await prepare();
    await page.screenshot({ path: "bin/Arm-once-0.32.9-fixture.png" });
    await click(authorize);
    await see("Waiting");
    assert(await button(preview).isDisabled());
    await click("Close control center");
    await click("Arm once");
    await click("Cancel pending authorization");
    await see("Awaiting controller acknowledgement.");
    assert.equal(await page.getByText("Canceled", { exact: true }).count(), 0);
    await page.evaluate(() => {
      window.state.Arm.State = "Canceled";
      window.state.Sessions = null;
    });
    await refresh();
    await see("Canceled");
    assert(await button(preview).isDisabled());
    await page.setViewportSize({ width: 800, height: 560 });
    await page.evaluate(() => {
      window.state.Arm.State = "Dispatched";
      window.state.Arm.Decision = "d";
    });
    await refresh();
    await see("Dispatched");
    assert.equal(await button("Cancel pending authorization").count(), 0);
    await page.evaluate(() => {
      window.state.Arm.State = "Completed";
      window.state.Receipt = {
        ID: "other",
        ArmID: "test",
        Operator: "Lab operator",
        Verified: true,
        Decision: "other",
        Target: "203.0.113.42",
        Scope: "Scalpel",
        Effect: "test",
        Deadline: new Date().toISOString(),
      };
    });
    await refresh();
    await see("Completed");
    await page.getByText(/Verify the matching receipt/).waitFor();
    await page.evaluate(() => (window.state.Receipt.Decision = "d"));
    await refresh();
    await page.getByText(/Decision d .*Cleanup verified/).waitFor();
    assert.equal(await page.evaluate(() => window.confirmed), 1);
    assert.deepEqual(errors, []);
    console.log(
      "Arm once fixture passed pilot gating, expiry, decline, confirmation, reopen, cancellation, cooldown and receipt matching",
    );
  } finally {
    await browser.close();
  }
})().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
