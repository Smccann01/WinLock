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
      viewport: { width: 1000, height: 760 },
    });
    page.setDefaultTimeout(4500);
    const errors = [];
    page.on("pageerror", (e) => errors.push(e.message));
    await page.addInitScript(() => {
      const status = (window.fixtureStatus = {
        Version: "0.25.0",
        IntegrityError: "",
        Service: "Stopped",
        LastFailure: "2026-12-18 21:15:05 UTC · commit observation · SQLite 5",
        Policy: "OBSERVE",
        Recovery: "No receipt",
        History: "",
        Configured: true,
        Releasable: false,
      });
      window.actions = [];
      let done;
      window.go = {
        main: {
          Console: {
            Snapshot: async () => {
              if (status.Service === "Stopped")
                throw Error("Service unavailable");
              return {
                Latest: {
                  Host: "LAB-PC",
                  OS: "Windows fixture",
                  At: new Date().toISOString(),
                  FeedSize: 0,
                  Network: [
                    {
                      PID: 42,
                      Local: "192.0.2.1:2345",
                      Remote: "203.0.113.7:443",
                      State: "ESTABLISHED",
                    },
                  ],
                },
              };
            },
          },
          Admin: {
            Status: async () => ({ ...status }),
            CanRelease: async () => status.Releasable,
            Execute: async (action, ip, note) => {
              window.actions.push([action, ip, note]);
              if (action === "start") status.Service = "Running";
              if (action === "stop")
                throw Error("approval declined or expired");
              if (action === "preview")
                return "Review outbound access to " + ip;
              if (action === "restrict") {
                status.Releasable = true;
                return new Promise((resolve) => (done = resolve));
              }
            },
            Release: async () => {
              status.Releasable = false;
              status.Recovery = "Verified";
              done("rollback verified");
            },
          },
        },
      };
    });
    await page.goto(
      pathToFileURL(resolve("cmd/dashboard/dist/index.html")).href,
    );
    const button = (name) => page.getByRole("button", { name, exact: true });
    await button("Admin").click();
    await button("Start").waitFor();
    await page.getByText(/Last recorded failure .*SQLite 5/).waitFor();
    assert(await button("Start").isDisabled());
    const reason = page.getByLabel("Reason for change");
    await reason.fill("Local console");
    await button("Start").click();
    await reason.fill("Local console");
    await button("Stop").click();
    await page.getByText(/approval declined/).waitFor();
    await page.getByLabel("Connected peer").selectOption("203.0.113.7");
    await button("Review peer").click();
    await button("Block for 60s").waitFor();
    assert(await button("Block for 60s").isDisabled());
    await page.getByLabel("Confirm peer").fill("203.0.113.7");
    await page.screenshot({ path: "bin/Admin-fixture.png" });
    await button("Block for 60s").click();
    await button("Release early").click();
    await page.getByText("rollback verified", { exact: true }).waitFor();
    await button("Close control center").click();
    await page.evaluate(
      () => (window.fixtureStatus.IntegrityError = "control.exe changed"),
    );
    await button("Admin").click();
    await page.getByText(/Integrity check failed/).waitFor();
    assert(await button("Audit history").isDisabled());
    assert.deepEqual(await page.evaluate(() => window.actions), [
      ["start", "", "Local console"],
      ["stop", "", "Local console"],
      ["preview", "203.0.113.7", ""],
      ["restrict", "203.0.113.7", "Local console"],
    ]);
    assert.deepEqual(errors, []);
    console.log(
      "Admin fixture passed service recovery, rejection, preview, confirmation and release",
    );
  } finally {
    await browser.close();
  }
})().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
