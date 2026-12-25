# NOTES

- Source: anthropics/sandbox-runtime, package @anthropic-ai/sandbox-runtime 0.0.84.
- Network cases call the library's rule engine. They do not open sockets.
- Filesystem cases call bwrap directly. They are not launched through the srt CLI.
- Local result: 12/12 synthetic cases passed. A domain-only baseline matched 4/8 network expectations; the method and path rules matched 8/8. Mutation checks caught 4/4.
- socat was not installed on the machine that ran this, so the full in-process network proxy was not exercised.
