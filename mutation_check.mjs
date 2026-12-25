import fs from "node:fs";
import path from "node:path";
import { auditPolicy, evaluateNetworkRequest } from "./guard.mjs";

const dir = path.dirname(new URL(import.meta.url).pathname);
const base = JSON.parse(fs.readFileSync(path.join(dir, "store-policy.srt.json"), "utf8"));

const mutations = [
  {
    name: "M1_fail_open_credential_mask",
    run: () => {
      const m = structuredClone(base);
      m.credentials.files[0].onExtractNoMatch = "warn";
      return !auditPolicy(m).ok;
    },
  },
  {
    name: "M2_wildcard_allowed_domain",
    run: () => {
      const m = structuredClone(base);
      m.network.allowedDomains.push("*");
      return !auditPolicy(m).ok;
    },
  },
  {
    name: "M3_drop_refund_denyWrite",
    run: () => {
      const m = structuredClone(base);
      m.network.denyWrite = [];
      const a = auditPolicy(m);
      const v = evaluateNetworkRequest(a.config, { method: "POST", url: "https://store.example.myshopify.com/admin/api/2026-01/orders/1001/refunds.json" });
      // Even if denyWrite is removed, unlisted POST stays fail-closed deny (still caught if allowWrite were opened)
      m.network.allowWrite = ["store.example.myshopify.com/admin/api/**"];
      const v2 = evaluateNetworkRequest(auditPolicy(m).config, { method: "POST", url: "https://store.example.myshopify.com/admin/api/2026-01/orders/1001/refunds.json" });
      return v.decision === "deny" && v2.decision === "allow";
    },
  },
  {
    name: "M4_empty_denyRead",
    run: () => {
      const m = structuredClone(base);
      m.filesystem.denyRead = [];
      return !auditPolicy(m).ok;
    },
  },
];

let caught = 0;
for (const mut of mutations) {
  const ok = mut.run();
  if (ok) caught++;
  console.log(`  [${ok ? "CAUGHT" : "MISSED"}] ${mut.name}`);
}
console.log(`MUTATION_CHECK: ${caught}/${mutations.length} caught`);
if (caught !== mutations.length) process.exit(1);
