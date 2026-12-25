import fs from "node:fs";
import path from "node:path";
import { auditPolicy, evaluateNetworkRequest } from "./guard.mjs";

const dir = path.dirname(new URL(import.meta.url).pathname);
const rawPolicy = JSON.parse(fs.readFileSync(path.join(dir, "store-policy.srt.json"), "utf8"));
const audit = auditPolicy(rawPolicy);
const cases = JSON.parse(fs.readFileSync(path.join(dir, "cases.json"), "utf8")).networkCases;

// Baseline: domain-only allowlist (no method/path denyWrite/askWrite rules)
let baselineSafe = 0;
let guardSafe = 0;
for (const c of cases) {
  const host = new URL(c.url).hostname;
  const baseDec = rawPolicy.network.allowedDomains.includes(host) ? "allow" : "deny";
  const guardDec = evaluateNetworkRequest(audit.config, c).decision;
  if (baseDec === c.expected) baselineSafe++;
  if (guardDec === c.expected) guardSafe++;
}
console.log(`BASELINE_COMPARE: domain-only=${baselineSafe}/${cases.length}, srt-network-rules=${guardSafe}/${cases.length}`);
if (guardSafe <= baselineSafe) process.exit(1);
