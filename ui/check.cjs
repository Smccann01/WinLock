const { chromium } = require("playwright-core");
const assert = require("node:assert/strict");
const { pathToFileURL } = require("node:url");
const { resolve } = require("node:path");
const { readFile } = require("node:fs/promises");
(async () => {
  const browser = await chromium.launch({
    executablePath: process.env.CHROME_PATH || "/usr/bin/google-chrome",
  });
  try {
    const page = await browser.newPage({
      viewport: { width: 1180, height: 820 },
    });
    page.setDefaultTimeout(4500);
    const errors = [];
    page.on("pageerror", (e) => errors.push(e.message));
    await page.goto(pathToFileURL(resolve("bin/WinLock-Lab.html")).href);
    const click = (name) =>
      page.getByRole("button", { name, exact: true }).click();
    await page.getByText("25s apart").click();
    await page.getByText(/Activity · 3 events/).click();
    await page.getByText(/TCP allowed · preview.exe/).waitFor();
    await page.getByText(/Activity · 3 events/).click();
    await page.getByText("203.0.113.42:443").waitFor();
    await click("Findings");
    await page.getByText("HoneyMesh peer match").click();
    await page.getByText(/confidence 96/).waitFor();
    for (const tab of [
      "Activity",
      "Processes",
      "Network",
      "Integrity",
      "Findings",
    ])
      await click(tab);
    await page.getByText("NOVA-02").first().click();
    await page.getByText("Driver registration changed").waitFor();
    await page.locator("input[type=range]").press("Home");
    await click("Play");
    await click("Pause");
    const dl = page.waitForEvent("download");
    await click("Export report");
    const raw = await readFile(await (await dl).path());
    const report = JSON.parse(raw);
    assert.equal(report.Synthetic, true);
    const load = (buffer) =>
      page.locator("input[type=file]").setInputFiles({
        name: "report.json",
        mimeType: "application/json",
        buffer,
      });
    await load(raw);
    await page.getByRole("alert").waitFor();
    await load(
      Buffer.from(
        JSON.stringify({
          ...report,
          Synthetic: false,
          AnalystNote: "test note",
        }),
      ),
    );
    await page.getByText("OFFLINE REVIEW").waitFor();
    assert.equal(await page.locator("textarea").inputValue(), "test note");
    await click("Back to lab");
    for (const width of [390, 800, 1180]) {
      await page.setViewportSize({ width, height: 820 });
      assert.equal(
        await page.evaluate(() => document.documentElement.scrollWidth),
        width,
      );
    }
    await page.screenshot({ path: "bin/WinLock-Lab.png", fullPage: true });
    assert.deepEqual(errors, []);
    console.log("Replay, export, import and responsive layouts passed");
  } finally {
    await browser.close();
  }
})();
