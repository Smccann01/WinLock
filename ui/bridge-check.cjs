const { chromium } = require("playwright-core");
const { spawn } = require("node:child_process");
const { once } = require("node:events");
const { createServer } = require("node:http");
const { mkdtemp, writeFile, rm } = require("node:fs/promises");
const { tmpdir } = require("node:os");
const { join } = require("node:path");
const assert = require("node:assert/strict");
(async () => {
  const dir = await mkdtemp(join(tmpdir(), "winlock-test-"));
  let child, browser;
  const server = createServer((req, res) => {
    if (
      req.url !== "/api/events" ||
      req.headers["x-honey-token"] !== "fixture"
    ) {
      res.writeHead(403).end();
      return;
    }
    res.end(
      JSON.stringify([
        {
          timestamp: "2026-12-16T14:10:35Z",
          attacker: "203.0.113.42",
          node: "LINUX-TEST",
          service: "SSH",
          type: "TRAP_HIT",
          payload: "PRIVATE_PAYLOAD",
        },
      ]),
    );
  });
  try {
    const save = (At) =>
      writeFile(
        join(dir, "windows.json"),
        JSON.stringify({
          Latest: {
            Host: "WINDOWS-TEST",
            At,
            OS: "Windows",
            FeedSize: 0,
            Baseline: { Samples: 1 },
            Network: [
              {
                Local: "10.0.0.1:1234",
                Remote: "203.0.113.42:443",
                PID: 123,
                State: "ESTABLISHED",
              },
            ],
          },
        }),
      );
    await save("2026-12-16T14:11:00Z");
    server.listen(0, "127.0.0.1");
    await once(server, "listening");
    child = spawn(
      "bin/winlock-console",
      ["-reports", dir, "-honey", "http://127.0.0.1:" + server.address().port],
      { env: { ...process.env, HM_ADMIN_TOKEN: "fixture" } },
    );
    const [line] = await once(child.stdout, "data");
    const url = line.toString().split(" ")[1];
    browser = await chromium.launch({
      executablePath: process.env.CHROME_PATH || "/usr/bin/google-chrome",
    });
    const page = await browser.newPage();
    page.setDefaultTimeout(5000);
    await page.goto(url);
    await page.getByText("25s apart").waitFor();
    const resp = await page.request.get(url + "data");
    assert.doesNotMatch(await resp.text(), /PRIVATE_PAYLOAD|fixture/);
    await save("2026-12-16T14:15:36Z");
    await page.getByRole("button", { name: "Refresh" }).click();
    await page.getByText("No matching peers in this window").waitFor();
    // Exercise the live evidence drill-down with a mocked bridge response.
    await page.route(url + "data", async (route) => {
      const data = await (await route.fetch()).json();
      data.Devices = [
        {
          ID: "test-device",
          Label: "LAB",
          Heartbeat: new Date().toISOString(),
          Received: new Date().toISOString(),
        },
      ];
      data.Live = [
        {
          Device: "test-device",
          Label: "LAB",
          EventID: "test-device/1",
          Observed: "2026-12-16T14:11:00Z",
          Received: "2026-12-16T14:15:00Z",
          Peer: { Image: "lab.exe", PID: 42, Remote: "203.0.113.42:443" },
          Event: data.Events[0],
        },
      ];
      await route.fulfill({ json: data });
    });
    await page.getByRole("button", { name: "Refresh" }).click();
    await page.getByText("lab.exe · PID 42").click();
    await page.getByText(/Delayed delivery/).waitFor();
    await page.getByText(/test-device\/1/).waitFor();
    console.log(
      "Linux console, token handling, payload exclusion and match expiration passed",
    );
  } finally {
    if (browser) await browser.close();
    child?.kill();
    server.close();
    await rm(dir, { recursive: true, force: true });
  }
})();
