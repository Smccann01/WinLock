const { chromium } = require("playwright-core");
const { pathToFileURL } = require("node:url");
const { resolve } = require("node:path");
const assert = require("node:assert/strict");
(async () => {
  const browser = await chromium.launch({
    executablePath: process.env.CHROME_PATH || "/usr/bin/google-chrome",
  });
  try {
    const page = await browser.newPage();
    page.setDefaultTimeout(5000);
    const errors = [];
    page.on("pageerror", (e) => errors.push(e.message));
    await page.addInitScript(() => {
      let activated = false;
      window.actions = [];
      window.go = {
        main: {
          Console: {
            Snapshot: async () => ({
              Latest: {
                Host: "Windows UI fixture",
                At: new Date().toISOString(),
                OS: "Simulated Windows",
                FeedSize: 0,
                FeedSource: activated ? "Hosted Exchange" : "Off",
                ReviewedBans: ["203.0.113.42"],
                ReviewedUntil: {
                  "203.0.113.42": new Date(Date.now() + 1500).toISOString(),
                },
              },
            }),
          },
          Membership: {
            Open: async (a) => {
              window.actions.push(a);
              if (a === "activate") activated = true;
            },
            Share: async (ip, approve) => {
              window.actions.push([ip, approve]);
              return approve ? "pending" : "Preview only";
            },
          },
        },
      };
    });
    await page.goto(
      pathToFileURL(resolve("cmd/dashboard/dist/index.html")).href,
    );
    await page.getByText(/HoneyMesh Exchange ·/).click();
    const click = (name) =>
      page.getByRole("button", { name, exact: true }).click();
    await click("Subscribe · $5/month");
    await click("Activate");
    await click("Refresh");
    await page.getByText(/Reviewed community bans.*203/).waitFor();
    await page.getByText(/No unexpired bans/).waitFor();
    await page.getByLabel("Recently blocked public IP").fill("203.0.113.42");
    await click("Preview");
    await click("Confirm and share ban");
    await page.getByText("Exchange response · pending").waitFor();
    assert.deepEqual(await page.evaluate(() => window.actions), [
      "checkout",
      "activate",
      ["203.0.113.42", false],
      ["203.0.113.42", true],
    ]);
    assert.deepEqual(errors, []);
    console.log(
      "Desktop UI fixture passed without opening a checkout or submitting a ban",
    );
  } finally {
    await browser.close();
  }
})();
