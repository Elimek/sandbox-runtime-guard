# sandbox-runtime-guard

Offline fixture for a fail-closed sandbox policy. It audits a config for [Anthropic sandbox-runtime](https://github.com/anthropics/sandbox-runtime) (`@anthropic-ai/sandbox-runtime` 0.0.84, CLI `srt`) and checks synthetic support-draft requests against that policy.

Network decisions use the package's own rule functions (`rulesOnHost`, `verdictOnRequest`) plus the domain allow and deny lists. They are policy evaluations, not live HTTP calls. Filesystem checks run real `bwrap` mounts: the root is read-only, only `sandbox-fixture/out` is writable, and the synthetic `.env.synthetic` file is covered by `/dev/null`.

The audit rejects a wildcard allowed domain, an empty `denyRead` list, and credential masking that falls back to `onExtractNoMatch: "warn"`.

All hosts, tokens, orders and tickets are synthetic. The fixture does not contact a live store or helpdesk.

## Run

Needs Node.js 20 or newer, `bwrap`, and network access once to install the dependency.

```bash
npm install
sh self_check.sh
```

`SandboxManager.checkDependencies()` reports `socat not installed` when socat is missing. That warning is recorded. The filesystem probes still use `bwrap` directly.
