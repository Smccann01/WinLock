const { chromium } = require("playwright-core");
const { pathToFileURL } = require("node:url");
const assert = require("node:assert/strict");
(async () => {
  const browser = await chromium.launch({
    executablePath: process.env.CHROME_PATH || "/usr/bin/google-chrome",
  });
  try {
    const page = await browser.newPage({
      viewport: { width: 1320, height: 990 },
    });
    page.setDefaultTimeout(4000);
    const errors = [];
    page.on("pageerror", (e) => errors.push(e.message));
    await page.addInitScript(() => {
      const app = { Path: "C:\\Training\\Example.exe", Digest: "e".repeat(64) };
      const defaults = {
        Revision: "first",
        Policy: null,
        Safety: { protected: null, recovery: "" },
      };
      window.saves = 0;
      window.actions = [];
      let proposed;
      window.go = {
        main: {
          Console: {
            Snapshot: async () => ({
              Latest: {
                Host: "ACADEMY-PC",
                OS: "Windows fixture",
                At: new Date().toISOString(),
                Network: [],
                Findings: [],
                Processes: [],
              },
            }),
          },
          Admin: {
            Inventory: async () => ({ Rows: [] }),
            Incidents: async () => ({}),
            Live: async (verb) => window.actions.push(verb),
            Status: async () => ({
              Service: "Running",
              Version: "0.32.9",
              History: "",
              Recovery: "No receipt",
              Policy: "OBSERVE",
            }),
            DefenseStatus: async () => ({
              Host: "ACADEMY-PC",
              Elevated: true,
              Service: "Running",
              Controller: {
                Schema: 1,
                Captured: new Date().toISOString(),
                Policy: "Unconfigured",
                Sessions: null,
                Uncertain: false,
                Paused: false,
                CooldownUntil: null,
                Receipt: { ID: "", Verified: false },
                CheckRequired: !!window.pending,
              },
            }),
            PolicySettings: async () => JSON.stringify(defaults),
            PickApplication: async () => app,
            PreviewPolicy: async (d) => {
              if ("Application" in d || "AllowOnce" in d)
                throw Error("unexpected inputs");
              if (d.Destination.endsWith(":3389"))
                throw Error("management destination");
              proposed = {
                manualPolicy: {
                  Machine: "ACADEMY-PC",
                  Scope: d.Scope,
                  Destination: d.Destination,
                  Expires: new Date(
                    Date.now() + d.Minutes * 60000,
                  ).toISOString(),
                  Application: app.Path,
                  SHA256: app.Digest,
                  AllowOnce: false,
                },
                protected: d.Protected,
                recovery: d.Recovery,
                maxSeconds: d.MaxSeconds,
              };
              return JSON.stringify({ Token: "ticket", Proposed: proposed });
            },
            FinishPolicy: async (token) => {
              if (!token) {
                proposed = null;
                return "";
              }
              if (window.refuse) throw Error(window.refuse);
              if (token !== "ticket" || !proposed) throw Error("no approval");
              window.saves++;
              defaults.Safety = proposed;
              defaults.Policy = proposed.manualPolicy;
              defaults.Revision = "second";
              return JSON.stringify("Saved fixture policy");
            },
          },
        },
      };
    });
    await page.goto(pathToFileURL("cmd/dashboard/dist/index.html").href);
    const click = (name) =>
      page.getByRole("button", { name, exact: true }).click();
    const button = (name) => page.getByRole("button", { name, exact: true });
    const fill = (label, v) => page.getByLabel(label, { exact: true }).fill(v);
    await click("Edit policy");
    await click("Choose executable");
    assert(await button("Review policy").isDisabled());
    await fill("Destination IP and port", "203.0.113.42:3389");
    await fill("Protected networks", "10.0.0.0/8\n192.168.0.0/16");
    await fill("Recovery IP and port", "10.0.0.74:9444");
    await fill("Change reason", "Review lab application traffic");
    await fill("Live limit (seconds)", "49");
    assert(await button("Review policy").isDisabled());
    await fill("Live limit (seconds)", "30");
    await click("Review policy");
    await page.getByText(/management destination/).waitFor();
    await fill("Destination IP and port", "203.0.113.42:9443");
    await click("Shield");
    await click("Review policy");
    await page.getByText(/All applications ·/).waitFor();
    await click("Discard preview");
    await click("Scalpel");
    await page.locator(".centerContent").evaluate((el) => (el.scrollTop = 0));
    await page.screenshot({ path: "bin/Policy-editor-0.32.9-fixture.png" });
    await click("Review policy");
    for (const width of [1320, 800, 640, 420]) {
      await page.setViewportSize({ width, height: 760 });
      assert(
        await page
          .locator(".centerContent")
          .evaluate((el) => el.scrollWidth <= el.clientWidth + 1),
        "overflow " + width,
      );
    }
    await page.setViewportSize({ width: 1320, height: 1060 });
    await page.screenshot({ path: "bin/Policy-review-0.32.9-fixture.png" });
    for (const refusal of [
      "Save canceled",
      "Settings changed",
      "Recovery unavailable",
    ]) {
      await page.evaluate((x) => (window.refuse = x), refusal);
      await click("Confirm save in Windows");
      await page.getByText("Error: " + refusal, { exact: true }).waitFor();
      await click("Review policy");
    }
    assert.equal(await page.evaluate(() => window.saves), 0);
    await page.evaluate(() => (window.refuse = ""));
    await click("Confirm save in Windows");
    await page.getByText("Saved fixture policy").waitFor();
    await page.getByText(/Current settings · Scalpel/).waitFor();
    assert.equal(await page.evaluate(() => window.saves), 1);
    await page.evaluate(() => {
      window.pending = true;
      window.dispatchEvent(new Event("focus"));
    });
    await page.getByText(/Editing unavailable/).waitFor();
    assert(await button("Choose executable").isDisabled());
    assert.deepEqual(await page.evaluate(() => window.actions), []);
    assert.deepEqual(errors, []);
    console.log(
      "Policy editor preview, limits, scopes, cancellation, stale settings, recovery refusal, save and layouts passed",
    );
  } finally {
    await browser.close();
  }
})().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
