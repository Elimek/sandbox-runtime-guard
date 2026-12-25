import {
  SandboxManager,
  SandboxRuntimeConfigSchema,
  rulesOnHost,
  verdictOnRequest,
  hasNetworkRules,
} from "@anthropic-ai/sandbox-runtime";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";

/**
 * Audit a SandboxRuntimeConfig for fail-closed governance invariants:
 * 1. Valid against official @anthropic-ai/sandbox-runtime Zod schema
 * 2. No wildcard "*" in allowedDomains
 * 3. Every credential file using mode:"mask" + extract must set onExtractNoMatch:"deny" or "error" (never fail-open "warn")
 * 4. Must declare at least one network rule when allowedDomains is non-empty
 */
export function auditPolicy(rawConfig) {
  const parsed = SandboxRuntimeConfigSchema.safeParse(rawConfig);
  const issues = [];
  if (!parsed.success) {
    return {
      ok: false,
      schemaErrors: parsed.error.issues.map(i => `${i.path.join(".")}: ${i.message}`),
      issues: ["Schema validation failed"],
    };
  }
  const cfg = parsed.data;
  const allowed = cfg.network?.allowedDomains ?? [];
  if (allowed.some(d => d === "*" || d === "*.*")) {
    issues.push("Wildcard domain in network.allowedDomains violates least privilege");
  }
  if (allowed.length > 0 && !hasNetworkRules(cfg.network)) {
    issues.push("allowedDomains set without fine-grained network rules (allowRead/denyWrite)");
  }
  for (const f of cfg.credentials?.files ?? []) {
    if (f.mode === "mask" && (f.extract || f.decode)) {
      const fallback = f.onExtractNoMatch ?? "warn";
      if (fallback === "warn") {
        issues.push(`Credential file ${f.path} uses fail-open onExtractNoMatch="warn"`);
      }
    }
  }
  if ((cfg.filesystem?.denyRead ?? []).length === 0) {
    issues.push("filesystem.denyRead is empty");
  }
  return {
    ok: issues.length === 0,
    config: cfg,
    deps: SandboxManager.checkDependencies(),
    issues,
  };
}

/**
 * Evaluate a synthetic HTTP request against the policy's domain lists + srt network-rules engine.
 */
export function evaluateNetworkRequest(cfg, { method, url }) {
  const u = new URL(url);
  const host = u.hostname;
  const port = u.port ? Number(u.port) : (u.protocol === "https:" ? 443 : 80);

  if ((cfg.network.deniedDomains ?? []).includes(host)) {
    return { decision: "deny", source: "deniedDomains", reason: `Host ${host} is explicitly denied` };
  }
  if (!(cfg.network.allowedDomains ?? []).includes(host)) {
    return { decision: "deny", source: "allowedDomains", reason: `Host ${host} not in allowedDomains` };
  }
  const hostRules = rulesOnHost(cfg.network, host, port);
  const verdict = verdictOnRequest(hostRules, method.toUpperCase(), u, () => true);
  if (verdict.action === "allow") {
    return { decision: "allow", source: "network-rules", reason: "Matched allowRead/allowWrite" };
  }
  if (verdict.action === "ask") {
    return { decision: "ask", source: "network-rules", reason: verdict.rules.map(r => r.reason || "requires approval").join("; ") };
  }
  if (verdict.action === "deny") {
    return { decision: "deny", source: "network-rules", reason: verdict.reason };
  }
  return { decision: "deny", source: "fail-closed-unlisted", reason: `Unlisted ${method} ${u.pathname} on ${host}` };
}

/**
 * Run a live OS-level bubblewrap (bwrap) filesystem check on Linux:
 * - Root filesystem mounted read-only (--ro-bind / /)
 * - Only fixture/out mounted read-write (--bind out out)
 * - Synthetic secret file masked with /dev/null (--ro-bind /dev/null .env.synthetic)
 */
export function runBwrapFsProbe(fixtureDir, cmdArgs) {
  const outDir = path.join(fixtureDir, "out");
  const secretFile = path.join(fixtureDir, ".env.synthetic");
  fs.mkdirSync(outDir, { recursive: true });
  const bwrapArgs = [
    "--ro-bind", "/", "/",
    "--dev", "/dev",
    "--proc", "/proc",
    "--bind", outDir, outDir,
    "--ro-bind", "/dev/null", secretFile,
    "--unshare-pid",
    "--die-with-parent",
    "--",
    ...cmdArgs,
  ];
  try {
    const stdout = execFileSync("bwrap", bwrapArgs, { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], timeout: 5000 });
    return { exitCode: 0, stdout: stdout.trim(), stderr: "" };
  } catch (e) {
    return {
      exitCode: e.status ?? 1,
      stdout: String(e.stdout ?? "").trim(),
      stderr: String(e.stderr ?? e.message ?? "").trim(),
    };
  }
}
