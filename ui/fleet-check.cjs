const { chromium } = require("playwright-core");
const { spawn, execFileSync } = require("node:child_process");
const { once } = require("node:events");
const { createServer } = require("node:net");
const { mkdtemp, rm } = require("node:fs/promises");
const { tmpdir } = require("node:os");
const { join, resolve } = require("node:path");
const assert = require("node:assert/strict");
(async () => {
  const cwd = await mkdtemp(join(tmpdir(), "winlock-fleet-"));
  const exe = (name) => resolve("bin/winlock-" + name);
  const command = (name, ...args) =>
    execFileSync(exe(name), args, { cwd, encoding: "utf8" }).trim();
  const launch = async (name, args, pipe) => {
    const child = spawn(exe(name), args, { cwd });
    const startup = await Promise.race([
      once(child[pipe], "data"),
      once(child, "exit").then(() => {
        throw Error("startup failed");
      }),
    ]);
    return [child, String(startup[0])];
  };
  const stop = async (child) => {
    if (child && child.exitCode === null && !child.signalCode) {
      const done = once(child, "exit");
      child.kill();
      await done;
    }
  };
  let receiver, consoleProc, browser;
  try {
    const sock = createServer();
    sock.listen(0, "127.0.0.1");
    await once(sock, "listening");
    const addr = "127.0.0.1:" + sock.address().port;
    sock.close();
    await once(sock, "close");
    command("receiver", "-init", addr);
    const id = command(
      "receiver",
      "-fixture",
      "-peers",
      "-label",
      "Ubuntu lab",
      "-invite",
      "test.invite",
    );
    [receiver] = await launch("receiver", ["-serve"], "stderr");
    command("fixture", "-enroll", "test.invite", "-samples", "1");
    await stop(receiver);
    command("fixture", "-offline", "-samples", "99");
    [receiver] = await launch("receiver", ["-serve"], "stderr");
    assert.match(command("fixture"), /0 pending/);
    let line;
    [consoleProc, line] = await launch(
      "console",
      [
        "-fleet",
        "winlock-state/fleet.db",
        "-cases",
        "cases.db",
        "-analyst",
        "Pat",
      ],
      "stdout",
    );
    browser = await chromium.launch({
      executablePath: process.env.CHROME_PATH || "/usr/bin/google-chrome",
    });
    const page = await browser.newPage();
    page.setDefaultTimeout(6000);
    const url = line.split(" ")[1];
    await page.goto(url);
    await page.getByText("Synthetic fixture", { exact: false }).click();
    await page.getByText("Sample #100", { exact: false }).waitFor();
    await page.getByText(/fixture.exe/).waitFor();
    await page.screenshot({ path: "bin/Receiver.png", fullPage: true });
    await page.getByText(/Investigations ·/).click();
    await page.getByLabel("Case evidence").selectOption({ index: 1 });
    await page.getByRole("button", { name: "Open case" }).click();
    await page.getByLabel("Assign to").fill("Sam");
    await page.getByLabel("Disposition").selectOption("Investigating");
    await page
      .getByLabel("Investigation note")
      .fill("Review the connection against the lab schedule.");
    await page.getByRole("button", { name: "Save update" }).click();
    await page.getByText("Investigating · Sam", { exact: true }).waitFor();
    await page.reload();
    await page.getByText(/Investigations · 1/).click();
    await page
      .getByText("Review the connection against the lab schedule.", {
        exact: true,
      })
      .waitFor();
    const download = page.waitForEvent("download");
    await page.getByRole("button", { name: "Export redacted case" }).click();
    const file = await (await download).path();
    const text = require("node:fs").readFileSync(file, "utf8");
    assert.doesNotMatch(
      text,
      /Sam|Review the connection against the lab schedule.|203.0.113|fixture.exe|Ubuntu lab/,
    );
    const verify = page.locator('input[type=file][accept=".json"]').last();
    await verify.setInputFiles(file);
    await page.getByText("Evidence checksum matches").waitFor();
    await page.screenshot({ path: "bin/Investigations.png", fullPage: true });
    await verify.setInputFiles({
      name: "tampered.json",
      mimeType: "application/json",
      buffer: Buffer.from(text.replace("Investigating", "Confirmed")),
    });
    await page.getByText("Invalid case or checksum mismatch").waitFor();

    await page.getByText(/Investigations · 1/).click();
    await page.clock.install();
    await page.clock.fastForward(100000);
    await page.getByRole("button", { name: "Refresh" }).click();
    await page.getByText("Offline", { exact: true }).waitFor();
    command("receiver", "-rotate", id, "-invite", "rotate.invite");
    command("fixture", "-rotate", "-enroll", "rotate.invite", "-samples", "1");
    await page.getByRole("button", { name: "Refresh" }).click();
    await page.getByText("Sample #101", { exact: false }).waitFor();
    command("receiver", "-revoke", id);
    await page.getByRole("button", { name: "Refresh" }).click();
    await page.getByText("Revoked", { exact: true }).waitFor();
    console.log(
      "Compiled receiver, fixture, restart, backlog, rotation and console revocation passed",
    );
  } finally {
    if (browser) await browser.close();
    await stop(consoleProc);
    await stop(receiver);
    await rm(cwd, { recursive: true, force: true });
  }
})();
