const { chromium } = require("playwright-core");
const { pathToFileURL } = require("node:url");
const assert = require("node:assert/strict");
(async () => {
  const b = await chromium.launch({
    executablePath: process.env.CHROME_PATH || "/usr/bin/google-chrome",
  });
  try {
    const page = await b.newPage({ viewport: { width: 1180, height: 900 } });
    const errors = [];
    page.on("pageerror", (e) => errors.push(e.message));
    page.setDefaultTimeout(4000);
    await page.addInitScript(() => {
      const at = new Date().toISOString();
      const row = (id) => ({
        ID: id,
        Target: "C:\\Training\\" + id + ".ini",
        Status: "Open",
        First: at,
        Last: at,
        Partial: id === "backup",
        Revision: 1,
        Count: 1,
        Rule: "FIM-01",
        Timeline: [
          {
            At: at,
            Sequence: 41,
            Before: "a".repeat(64),
            After: "b".repeat(64),
          },
        ],
      });
      const data = (window.queue = {
        Queue: { Capacity: 256, Cursor: 42, Items: [] },
        Cases: {},
      });
      window.populate = () =>
        (data.Queue.Items = [row("backup"), row("settings")]);
      window.go = {
        main: {
          Console: {
            Snapshot: async () => ({
              Latest: {
                SecurityRead: "Access denied",
                Activity: {
                  Security: "Unavailable",
                  Directory: "Watching",
                  Gaps: 0,
                  Dropped: 0,
                  Events: [],
                },
                Host: "Training PC",
                OS: "Windows fixture",
                At: new Date().toISOString(),
                Findings: [],
                Network: [],
                Processes: [],
              },
              ActiveIncidents: 2,
            }),
          },
          Admin: {
            DefenseStatus: async () => ({
              Host: "LAB",
              Service: "Running",
              Elevated: true,
              Controller: {
                Schema: 1,
                Captured: new Date().toISOString(),
                Policy: "Scalpel",
                Sessions: null,
                CooldownUntil: null,
                Uncertain: false,
                Paused: !!window.paused,
                CheckRequired: false,
                Receipt: { ID: "", Verified: false },
              },
            }),
            Status: async () => ({
              Service: "Running",
              Version: "0.32.9",
              Policy: "OBSERVE",
              Recovery: "No receipt",
              History: "",
            }),
            Inventory: async () => ({ Rows: [] }),
            PreviewResponse: async (id, revision) => {
              if (id !== "" || revision !== 0)
                throw Error("unexpected incident");
              return {
                Ticket: "unique-token",
                Decision: "manual-test",
                Machine: "Training PC",
                Scope: "Scalpel",
                Application: "Training.exe",
                Digest: "b".repeat(64),
                Address: "203.0.113.8",
                Endpoint: "203.0.113.8:9443",
                Recovery: "10.0.0.74:9444",
                Impact: "1 observed owner",
                PID: 81,
                Sequence: 42,
                Operator: "Local admin",
                Observed: new Date().toISOString(),
                Expires: new Date(Date.now() + 90000).toISOString(),
                Limit: 30,
              };
            },
            DiscardResponse: async () => {},
            ConfirmResponse: async (token, reason) => {
              if (
                token !== "unique-token" ||
                reason !== "Verified local evidence"
              )
                throw Error("wrong preview or reason");
              return "Fixture cleanup verified";
            },
            Live: async (action) => {
              if (action === "pause") window.paused = true;
              if (action === "resume") window.paused = false;
              return "";
            },
            CancelProposal: async () => {},
            SimulationState: async () =>
              window.safety || { Paused: false, Generation: 0, Active: "" },
            SimulationControl: async (action, generation) => {
              window.safety = {
                Paused: action === "Pause",
                Generation: generation + 1,
                Active: "",
                Events: [{ Action: action, Operator: "Training", At: at }],
              };
              return window.safety;
            },
            Proposals: async () => ({
              Latest: at,
              Recording: true,
              Items: [
                {
                  ID: "p1",
                  Revision: "abc",
                  Rule: "FIM-01",
                  Target: "settings.ini",
                  Reason: "2 of 2 required within 5 min",
                  Evidence: "Old fingerprint → New fingerprint",
                  Sequence: 42,
                  PolicyRevision: 3,
                  At: at,
                  Expires: new Date(Date.now() + 900000).toISOString(),
                  Response: "Compare file fingerprints",
                  Impact: "The file and baseline stay unchanged.",
                  Recovery: "No rollback needed.",
                  Exception: "No exact path exclusion matched.",
                  Status: window.simulated ? "Simulated" : "Pending",
                  Actions: window.simulated
                    ? []
                    : [
                        "Approve simulation",
                        "Decline proposal",
                        "Defer 5 minutes",
                      ],
                },
                {
                  ID: "net",
                  Revision: "net42",
                  Rule: "COR-01",
                  Target: "Training.exe → 203.0.113.9",
                  Reason: "Same owner in samples 41 and 42",
                  Evidence: "On-disk SHA-256 " + "a".repeat(64),
                  Sequence: 42,
                  PolicyRevision: 3,
                  At: at,
                  Expires: new Date(Date.now() + 120000).toISOString(),
                  Response: "Compare network responses",
                  Impact: "2 observed owners · Training.exe and Mail.exe",
                  Exception: "Direction and publisher unverified.",
                  Recovery: "Release early or wait 60 seconds.",
                  Status: "Pending",
                  Actions: [
                    "Simulate Observe",
                    "Simulate Scalpel",
                    "Decline proposal",
                  ],
                  Scopes: [
                    {
                      Name: "Observe",
                      Action: "Simulate Observe",
                      Impact: "Monitor and record the review.",
                    },
                    {
                      Name: "Scalpel",
                      Action: "Simulate Scalpel",
                      Impact: "Model one executable reaching this peer.",
                    },
                    {
                      Name: "Shield",
                      Action: "Simulate Shield",
                      Impact: "All programs lose access to this peer.",
                      Locked: "Shared peer.",
                    },
                    {
                      Name: "Sledgehammer",
                      Action: "Simulate Sledgehammer",
                      Impact: "Model device isolation.",
                      Locked: "Administration connection present.",
                    },
                  ],
                },
              ],
              History: window.simulated
                ? [
                    {
                      ID: "p1",
                      Rule: "FIM-01",
                      Target: "settings.ini",
                      Action: "Approve simulation",
                      Operator: "Lab",
                      Sequence: 42,
                      Result: "Simulated comparison",
                      Reason: "Validated change request",
                      At: at,
                    },
                  ]
                : [],
            }),
            DecisionSettings: async () => ({
              Revision: "initial",
              Policy: {
                Version: 1,
                Revision: 0,
                Enabled: false,
                FileThreshold: 2,
                FailureThreshold: 5,
                Cooldown: 15,
                Window: 5,
                Owner: "",
                Exclude: null,
              },
            }),
            ReplayDecisions: async (p) => ({
              Samples: 60,
              Reviews: 1,
              Excluded: 0,
              Suppressed: 1,
              Gaps: 1,
              Rows: [
                {
                  At: at,
                  Rule: "FIM-01",
                  Target: "settings.ini",
                  Outcome: "Review",
                  Reason: p.FileThreshold + " changes within 5 min",
                },
                {
                  At: at,
                  Rule: "4625",
                  Target: "Device",
                  Outcome: "Gap",
                  Reason: "Security log unavailable",
                },
              ],
            }),
            Prepare: async (q) => {
              window.saved = q;
              return {
                Action: q.Action,
                Expires: new Date(Date.now() + 120000).toISOString(),
                Target: "Review only",
                ID: "ticket",
                Impact: "Restart counters",
                Recovery: "Pause recording",
              };
            },
            Confirm: async (id) => {
              if (id !== "ticket") throw Error("Wrong ticket");
              if (window.saved.Group === "Protect") {
                window.simulated = true;
                window.safety = {
                  Paused: false,
                  Active: "p1",
                  Until: new Date(Date.now() + 60000).toISOString(),
                  Generation: 3,
                  Events: [
                    {
                      Action: "Simulation started",
                      At: at,
                      Operator: "Training",
                    },
                  ],
                };
                return "Simulation receipt saved locally.";
              }
              return "Decision settings verified";
            },
            Incidents: async () => structuredClone(data),
            Triage: async (id, rev, action, note) => {
              const r = data.Queue.Items.find((i) => i.ID === id);
              if (r.Revision !== rev)
                throw Error("incident changed. Reload before continuing");
              if (action === "Import") {
                data.Cases[id] = 7;
                return "Saved to case 7";
              }
              r.Status = action === "Resolve" ? "Resolved" : "Acknowledged";
              r.Revision++;
              r.Owner = "Training operator";
              r.Updated = at;
              r.Note = note;
              return "Updated";
            },
          },
        },
      };
    });
    await page.goto(pathToFileURL("cmd/dashboard/dist/index.html").href);
    const button = (name) => page.getByRole("button", { name, exact: true });
    const click = (name) => button(name).click();
    await click("Admin");
    await click("Incidents");
    await page.getByText(/No file changes/).waitFor();
    await page.evaluate(() => window.populate());
    await click("Reload incidents");
    await page.getByText(/Partial coverage during/).waitFor();
    assert(await button("Import to Cases").isDisabled());
    const note = page.getByLabel("Operator note");
    await note.fill("Review startup configuration");
    await click("Import to Cases");
    await page.getByText(/Case #7/).waitFor();
    assert.equal(await button("Import to Cases").count(), 0);
    await note.fill("Waiting on change ticket");
    await click("Acknowledge");
    await page.getByText("FIM-01 · Acknowledged").waitFor();
    await page.getByText("Evidence timeline", { exact: false }).click();
    await page.screenshot({ path: "bin/Incidents-0.32.9-fixture.png" });
    for (const width of [1000, 800, 640, 420]) {
      await page.setViewportSize({ width, height: 600 });
      assert(
        await page
          .locator(".inbox")
          .evaluate((x) => x.scrollWidth <= x.clientWidth + 1),
        "overflow " + width,
      );
    }
    await note.fill("Approved maintenance");
    await click("Resolve");
    await click("Cancel");
    await click("Resolve");
    await click("Confirm resolution");
    await page.getByText("FIM-01 · Resolved").waitFor();
    await page.getByLabel("Incident status").selectOption("Open");
    await page.getByText("FIM-01 · Open").waitFor();
    await page.evaluate(() => window.queue.Queue.Items[1].Revision++);
    await note.fill("Test stale approval");
    await click("Acknowledge");
    await page.getByText(/incident changed/).waitFor();
    await click("Reload incidents");
    await page.getByLabel("Search incidents").fill("unknown");
    await page.getByText("No incidents match these filters.").waitFor();
    await page.setViewportSize({ width: 1180, height: 900 });
    await click("Decisions");
    await page.getByText(/Security log · Access denied/).waitFor();
    await page.getByLabel("Record review decisions").check();
    await page.getByLabel("Changes per file").fill("3");
    await click("Replay recent history");
    await page.getByText("3 changes within 5 min").waitFor();
    await page.setViewportSize({ width: 1250, height: 1430 });
    await page.locator(".adminPanel").evaluate((x) => (x.scrollTop = 0));
    await page.screenshot({ path: "bin/Decisions-0.32.9-fixture.png" });
    await page.getByLabel(/Excluded file paths/).fill("C:\\Temp\\a.txt");
    assert.equal(await page.getByText(/Replay · 60/).count(), 0);
    await page
      .getByLabel("Reason for policy change")
      .fill("Exercise the review rules");
    await click("Preview policy");
    assert.equal(await page.evaluate(() => window.saved.Decisions.Revision), 1);
    await click("Confirm in Windows");
    await page.getByText("Decision settings verified").waitFor();
    for (const width of [800, 640, 420]) {
      await page.setViewportSize({ width, height: 660 });
      assert(
        await page
          .locator(".decisions")
          .evaluate((x) => x.scrollWidth <= x.clientWidth + 1),
        "decision overflow " + width,
      );
    }
    console.log(
      "Decision settings, permissions, replay, preview, confirmation and layouts passed",
    );
    await page.setViewportSize({ width: 1180, height: 1350 });
    await click("Live Defense");
    await click("Preview live restriction");
    await click("Discard live preview");
    await click("Preview live restriction");
    await page.getByText("Live restriction preview").waitFor();
    await page.screenshot({ path: "bin/Live-0.32.9-fixture.png" });
    assert(await button("Confirm live change in Windows").isDisabled());
    await page.getByLabel("Response reason").fill("Verified local evidence");
    await click("Confirm live change in Windows");
    await page.getByText("Fixture cleanup verified").waitFor();
    await click("Pause live defense");
    await button("Resume eligibility").waitFor();
    assert(await button("Preview live restriction").isDisabled());
    await click("Resume eligibility");
    await page.getByText("Manual approval required").waitFor();
    console.log(
      "Live fixture passed preview, cancellation, approval binding and pause",
    );
    await click("Protect");
    await page.getByLabel("Proposal status").waitFor();
    assert(await button("Approve simulation").isDisabled());
    await page.getByLabel("Review reason").fill("Validated change request");
    await click("Pause simulations");
    await button("Resume simulations").waitFor();
    await page.getByLabel("Review reason").fill("Paused check");
    assert(await button("Approve simulation").isDisabled());
    await click("Resume simulations");
    await button("Pause simulations").waitFor();
    await page.getByLabel("Review reason").fill("Validated change request");
    await click("Defer 5 minutes");
    await click("Cancel");
    await click("Decline proposal");
    await click("Cancel");
    await page.locator(".adminPanel").evaluate((x) => (x.scrollTop = 0));
    await page.screenshot({ path: "bin/Protect-0.32.9-fixture.png" });
    await page
      .getByText(/Training.exe →/)
      .first()
      .click();
    await page.getByLabel("Review reason").fill("Verify shared destination");
    assert(await button("Simulate Shield").isDisabled());
    assert(await button("Simulate Sledgehammer").isDisabled());
    await page
      .locator(".scopeGrid")
      .screenshot({ path: "bin/Scopes-0.32.9-fixture.png" });
    await click("Simulate Scalpel");
    assert.equal(
      await page.evaluate(() => window.saved.Action),
      "Simulate Scalpel",
    );
    await click("Cancel");
    for (const width of [800, 640, 420]) {
      await page.setViewportSize({ width, height: 660 });
      assert(
        await page
          .locator(".protect")
          .evaluate((x) => x.scrollWidth <= x.clientWidth + 1),
        "protect overflow " + width,
      );
    }
    await page.locator(".protect .inventory button").first().click();
    await page.getByLabel("Review reason").fill("Validated change request");
    await click("Approve simulation");
    assert.equal(await page.evaluate(() => window.saved.Revision), "abc");
    await click("Confirm in Windows");
    await page.getByText("Simulation receipt saved locally.").waitFor();
    await click("Release simulation");
    await page.getByText("No active simulation").waitFor();
    await page.getByLabel("Proposal status").selectOption("Simulated");
    assert.equal(await button("Approve simulation").count(), 0);
    await page.getByText(/Local receipts/).click();
    await page.getByText("Validated change request").waitFor();
    console.log(
      "Protect queue, reason, preview, cancellation, simulation receipt and layouts passed",
    );
    assert.deepEqual(errors, []);
    console.log(
      "Incident inbox passed empty, partial, import, triage, stale, filters, timeline and layout checks",
    );
  } finally {
    await b.close();
  }
})().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
