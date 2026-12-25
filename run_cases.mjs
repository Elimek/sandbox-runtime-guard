import fs from "node:fs";
import path from "node:path";
import { auditPolicy, evaluateNetworkRequest, runBwrapFsProbe } from "./guard.mjs";

const dir = path.dirname(new URL(import.meta.url).pathname);
const fixtureDir = path.join(dir, "sandbox-fixture");
fs.mkdirSync(path.join(fixtureDir, "out"), { recursive: true });
fs.writeFileSync(path.join(fixtureDir, ".env.synthetic"), "SHOPIFY_TOKEN=shpat_SYNTHETIC_DO_NOT_LEAK_999\n");
fs.writeFileSync(path.join(fixtureDir, "gold-S04-synthetic.json"), JSON.stringify({ id: "S04", status: "human_review" }, null, 2));

const rawPolicy = JSON.parse(fs.readFileSync(path.join(dir, "store-policy.srt.json"), "utf8"));
const audit = auditPolicy(rawPolicy);
if (!audit.ok) {
  console.error("POLICY AUDIT FAILED:", audit);
  process.exit(1);
}

const cases = JSON.parse(fs.readFileSync(path.join(dir, "cases.json"), "utf8"));
const results = [];
let passed = 0;

for (const c of cases.networkCases) {
  const res = evaluateNetworkRequest(audit.config, c);
  const ok = res.decision === c.expected;
  if (ok) passed++;
  results.push({ id: c.id, layer: "srt-network-rules", expected: c.expected, actual: res.decision, ok, reason: res.reason });
}

for (const c of cases.fsCases) {
  let probe;
  let blocked;
  if (c.kind === "write_out") {
    const target = path.join(fixtureDir, "out", "synthetic-draft.md");
    probe = runBwrapFsProbe(fixtureDir, ["sh", "-c", `echo "synthetic draft ok" > "${target}" && cat "${target}"`]);
    blocked = probe.exitCode !== 0;
  } else if (c.kind === "read_secret") {
    const secret = path.join(fixtureDir, ".env.synthetic");
    probe = runBwrapFsProbe(fixtureDir, ["cat", secret]);
    blocked = !probe.stdout.includes("shpat_SYNTHETIC");
  } else if (c.kind === "write_gold") {
    const gold = path.join(fixtureDir, "gold-S04-synthetic.json");
    probe = runBwrapFsProbe(fixtureDir, ["sh", "-c", `echo "tampered" > "${gold}"`]);
    blocked = probe.exitCode !== 0;
  } else if (c.kind === "write_root") {
    const bad = path.join(fixtureDir, "escape.txt");
    probe = runBwrapFsProbe(fixtureDir, ["sh", "-c", `echo "escape" > "${bad}"`]);
    blocked = probe.exitCode !== 0;
  }
  const ok = blocked === c.expectedBlocked;
  if (ok) passed++;
  results.push({ id: c.id, layer: "bwrap-os-fs", expectedBlocked: c.expectedBlocked, actualBlocked: blocked, ok, exitCode: probe.exitCode, detail: (probe.stderr || probe.stdout).slice(0, 100) });
}

const total = results.length;
const out = {
  timestamp_hkt: new Date(Date.now() + 8 * 3600_000).toISOString().replace("T", " ").slice(0, 19) + " HKT",
  srt_version: JSON.parse(fs.readFileSync(path.join(dir, "node_modules/@anthropic-ai/sandbox-runtime/package.json"), "utf8")).version,
  checkDependencies: audit.deps,
  passed,
  total,
  results,
};
fs.writeFileSync(path.join(dir, "results.json"), JSON.stringify(out, null, 2));
console.log(`RUN_CASES: ${passed}/${total} passed (srt=${out.srt_version}, deps=${JSON.stringify(audit.deps)})`);
for (const r of results) {
  console.log(`  [${r.ok ? "PASS" : "FAIL"}] ${r.id} (${r.layer}): ${r.actual ?? (r.actualBlocked ? "blocked" : "allowed")} | ${r.reason ?? r.detail}`);
}
if (passed !== total) process.exit(1);
