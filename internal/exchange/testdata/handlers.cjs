// Test-only adapter. Bind no ports and run the local Exchange handlers with a
// disposable SQLite ledger, without loading Stripe or the deployment config.
const { createRequire } = require("node:module");
const { readFileSync } = require("node:fs");
const { resolve } = require("node:path");
const { createInterface } = require("node:readline");
const local = createRequire(resolve("package.json"));
const ts = local("typescript");
const modulesByName = new Map();
let checkout;
process.env.EXCHANGE_PUBLIC_ORIGIN = "https://honeymesh.io";
process.env.EXCHANGE_WINLOCK_ENABLED = "true";
function load(name) {
  if (!name.startsWith("@/")) return local(name);
  if (name === "@/lib/edge-guard")
    return {
      trustedClientIP: () => null,
      edgeGuardBlocked: () => false,
      recordEdgeGuardFailure: () => {},
    };
  if (name === "@/lib/exchange-billing")
    return {
      checkoutConfigured: () => true,
      createHostedCheckout: async (input) => {
        checkout = input;
        return "https://checkout.stripe.com/test";
      },
    };
  if (modulesByName.has(name)) return modulesByName.get(name).exports;
  const record = { exports: {} };
  modulesByName.set(name, record);
  const code = ts.transpileModule(
    readFileSync("src/" + name.slice(2) + ".ts", "utf8"),
    {
      compilerOptions: {
        module: ts.ModuleKind.CommonJS,
        target: ts.ScriptTarget.ES2022,
        esModuleInterop: true,
      },
    },
  ).outputText;
  new Function("require", "module", "exports", code)(
    load,
    record,
    record.exports,
  );
  return record.exports;
}
async function run() {
  const store = load("@/lib/portal-store"),
    db = store.getDB();
  for await (const line of createInterface({ input: process.stdin })) {
    const { action, path, method, headers, body } = JSON.parse(line);
    if (action) {
      const row = db.prepare("SELECT id,tenant_id FROM bans LIMIT 1").get();
      switch (action) {
        case "pay": {
          const until = new Date(Date.now() + 3600000).toISOString();
          db.prepare(
            "INSERT INTO exchange_subscriptions(stripe_subscription_id,stripe_customer_id,tenant_id,price_id,status,seats,paid_through,updated_at) VALUES(?,?,?,'price_test','active',1,?,?)",
          ).run(
            "sub_" + checkout.tenantId,
            "cus_" + checkout.tenantId,
            checkout.tenantId,
            until,
            until,
          );
          break;
        }
        case "approve":
          store.updateBanStatus(row.id, "approved");
          break;
        case "expire":
          db.prepare("UPDATE bans SET last_seen=?").run(
            new Date(Date.now() - 65000).toISOString(),
          );
          break;
        case "renew":
          db.prepare("UPDATE bans SET last_seen=?").run(
            new Date().toISOString(),
          );
          break;
        case "retract":
          store.retractPublishedSignal(row.tenant_id, row.id);
          break;
        case "disable":
          process.env.EXCHANGE_WINLOCK_ENABLED = "false";
          break;
        case "enable":
          process.env.EXCHANGE_WINLOCK_ENABLED = "true";
          break;
        case "cancel":
          db.exec("UPDATE exchange_subscriptions SET status='inactive'");
          break;
        default:
          throw Error(action);
      }
      console.log("{}");
      continue;
    }
    const route = load("@/app" + path.split("?")[0] + "/route");
    const request = new Request("https://honeymesh.io" + path, {
      method,
      headers,
      body: body || undefined,
    });
    const result = await route[method](request);
    console.log(
      JSON.stringify({
        status: result.status,
        headers: Object.fromEntries(result.headers),
        body: await result.text(),
      }),
    );
  }
  db.close();
}
run().catch((e) => {
  console.error(e);
  process.exit(1);
});
