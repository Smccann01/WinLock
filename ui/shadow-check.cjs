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
            Incidents: async () => ({}),
            ShadowReport: async () => structuredClone(window.report),
            StartShadow: async (minutes) => {
              if (minutes !== 120) throw Error("duration");
              const now = Date.now();
              window.report.Selected = "session";
              window.report.Runs = [
                {
                  ID: "session",
                  Owner: "Lab operator",
                  Start: now,
                  Heartbeat: now,
                  Deadline: now + 7200000,
                  State: "Running",
                  Scope: "Scalpel",
                  Application: app,
                  Destination: "203.0.113.42:9443",
                },
              ];
              return "session";
            },
            StopShadow: async (id) => {
              if (id !== "session") throw Error("wrong session");
              window.report.Runs[0].State = "Stopping";
            },
            LabelShadow: async (id, event, prior, label) => {
              if (id !== "session" || event !== 2 || prior !== "")
                throw Error("wrong outcome");
              window.report.Events[0].Label = label;
              window.report.Benign = 1;
              window.report.FalsePositives = 1;
            },
          },
        },
      };
      window.report = {
        Runs: [],
        Events: [],
        Total: 0,
        Abstained: 0,
        Threat: 0,
        Benign: 0,
        FalsePositives: 0,
        Misses: 0,
      };
    });
    await page.goto(pathToFileURL("cmd/dashboard/dist/index.html").href);
    const button = (name) => page.getByRole("button", { name, exact: true });
    const click = (name) => button(name).click();

    const see = (s) => page.getByText(s, { exact: true }).first().waitFor();
    await click("Shadow");
    await see("Insufficient evidence. Start a session to collect decisions.");
    await page.getByLabel("Observation duration").selectOption("120");
    await click("Start shadow");
    await see("Running");
    await see("Insufficient evidence. No outcomes recorded.");
    assert.equal(await button("Start shadow").count(), 0);
    await click("Close control center");
    await page.evaluate(() => {
      const r = window.report;
      r.Total = 2;
      r.Abstained = 1;
      r.Threat = 1;
      r.Misses = 1;
      r.Events = [
        {
          ID: 2,
          At: Date.now(),
          Eligible: true,
          Reason:
            "Samples 110 and 111 · PID 4120 · Matching owner and destination",
          Label: "",
        },
        {
          ID: 1,
          At: Date.now() - 30000,
          Eligible: false,
          Reason: "Two consecutive observations required",
          Label: "Threat",
          Reviewer: "Lab operator",
        },
      ];
    });
    await click("Shadow");
    await see("Would restrict");
    await see("Abstained");
    await page.getByLabel("Outcome 2").selectOption("Benign");
    await see("2 / 2 · 100%");
    assert.equal(
      await page.getByText("1 / 1 · 100%", { exact: true }).count(),
      2,
    );
    await page.screenshot({ path: "bin/Shadow-0.32.9-fixture.png" });
    await page.setViewportSize({ width: 800, height: 560 });
    await click("Stop current observer");
    await see("Stop requested");
    await page.evaluate(() => (window.report.Runs[0].State = "Stopped"));
    await click("Latest session");
    await see("Stopped");
    await page.evaluate(() => (window.report.Runs[0].State = "Expired"));
    await click("Latest session");
    await see("Expired");
    assert.deepEqual(errors, []);
    console.log(
      "Shadow fixture passed start, reopen, label, ratios, stop acknowledgement and expiry",
    );
  } finally {
    await browser.close();
  }
})().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
