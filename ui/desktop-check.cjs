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
    page.on("pageerror", (error) => errors.push(error.message));
    await page.addInitScript(() => {
      window.go = {
        main: {
          Desktop: {
            SaveReport: async (body) => {
              window.lastExport = JSON.parse(body);
              if (window.saveResult === "fail")
                throw Error("file already exists");
              return window.saveResult !== "cancel";
            },
          },
          Console: {
            Snapshot: async () => {
              if (!window.sample) throw Error("Service unavailable");
              return { Latest: window.sample };
            },
          },
        },
      };
    });
    await page.goto(
      pathToFileURL(resolve("cmd/dashboard/dist/index.html")).href,
    );
    await page
      .getByRole("alert")
      .filter({ hasText: "Service unavailable" })
      .waitFor();
    const refresh = async (sample) => {
      await page.evaluate((s) => (window.sample = s), sample);
      await page.getByRole("button", { name: "Refresh" }).click();
    };
    const sample = {
      Host: "WIN-TEST",
      OS: "Windows test fixture",
      At: new Date().toISOString(),
      Processes: [{ PID: 42, Name: "example.exe", Parent: 1 }],
      FeedSize: 0,
    };
    const status = (text) =>
      page.locator(".timestamp").getByText(text, { exact: true }).waitFor();
    if (process.argv[2]) {
      const { Latest } = JSON.parse(
        require("node:fs").readFileSync(process.argv[2], "utf8"),
      );
      await refresh(Latest);
      await page.getByRole("heading", { name: Latest.Host }).waitFor();
      await status(
        Date.now() - Date.parse(Latest.At) > 120000
          ? "Stale sample"
          : Latest.Issues?.length
            ? "Partial data"
            : "Connected",
      );
      console.log("Controller export rendered");
    }
    const started = new Date(Date.now() - 5000).toISOString();
    const image = { Path: "C:\\example.exe", Digest: "a".repeat(64) };
    const peer = {
      PID: 42,
      Peer: "203.0.113.7",
      Started: started,
      Shared: false,
      Until: new Date(Date.now() + 60000).toISOString(),
      Image: image,
    };
    const tcp = {
      PID: 42,
      State: "ESTABLISHED",
      Local: "192.0.2.1:50123",
      Remote: peer.Peer + ":443",
    };
    const connected = {
      ...sample,
      Network: [tcp],
      Started: { 42: started },
      Images: { 42: image },
    };
    await refresh(connected);
    await status("Connected");
    await page.getByRole("heading", { name: sample.Host }).waitFor();
    for (const name of [
      "Activity",
      "Network",
      "Integrity",
      "Findings",
      "Processes",
    ]) {
      await page.locator("nav").getByRole("button", { name }).click();
      await page.getByPlaceholder("Search " + name.toLowerCase()).waitFor();
      if (name === "Network") {
        await page.getByText("No matching peer record").waitFor();
        for (const [change, label] of [
          [{ Started: {} }, "Start time unavailable"],
          [{ Images: {} }, "No disk hash recorded"],
          [{ MatchedOwners: [peer] }, "Owner linked at capture"],
          [
            { MatchedOwners: [{ ...peer, Shared: true }] },
            "Shared peer at capture",
          ],
          [
            { MatchedOwners: [{ ...peer, Started: sample.At }] },
            "No matching peer record",
          ],
        ]) {
          await refresh({ ...connected, ...change });
          await page.getByText(label).waitFor();
        }
      }
    }
    await page
      .getByText(/example\.exe/)
      .first()
      .waitFor();
    await page.getByText(/Session note/).click();
    await page.locator("textarea").fill("Review pending");
    const updated = { ...sample, At: new Date().toISOString(), Sequence: 2 };
    await refresh(updated);
    const save = page.getByRole("button", { name: "Export report" });
    await save.click();
    await page.getByText(/Report saved/).waitFor();
    const report = await page.evaluate(() => window.lastExport);
    assert.equal(report.AnalystNote, "Review pending");
    assert.equal(report.Snapshot.Latest.Sequence, 2);
    await page.evaluate(() => (window.saveResult = "cancel"));
    await save.click();
    await page.getByText("Save canceled.").waitFor();
    await page.evaluate(() => (window.saveResult = "fail"));
    await save.click();
    await page.getByText(/file already exists/).waitFor();
    await page.getByRole("button", { name: "Dismiss" }).click();
    await refresh({ ...sample, Issues: ["Log unavailable"] });
    await status("Partial data");
    await refresh({
      ...sample,
      At: new Date(Date.now() - 180000).toISOString(),
    });
    await status("Stale sample");
    await refresh(null);
    await status("Disconnected");
    await refresh(sample);
    await status("Connected");
    assert.equal(await page.getByRole("alert").count(), 0);
    assert.deepEqual(errors, []);
    console.log(
      "Desktop fixture passed startup, navigation, warning states and recovery",
    );
  } finally {
    await browser.close();
  }
})().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
