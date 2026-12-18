## Context

Deployments splitting the MCP approval requester from the privileged firewall executor run two `systemd` services under separate OS accounts, project credentials with `LoadCredential=`, and restrict network access with host firewall rules. Until now, those wrappers had to live downstream because the upstream CLIs lacked a daemon loop, `sd_notify`, `*_FILE` secrets, and isolated CLI transport flags.

## Decisions

- **Keep all CLI runtime behavior environment-driven.** Neither `unifi-agent-mcp` nor `unifi-firewall-executor` adds positional CLI flags; configuration stays cleanly declarative inside unit files and environment files.
- **Keep `sd_notify` pure stdlib.** Emit `AF_UNIX` `SOCK_DGRAM` datagrams to `NOTIFY_SOCKET` only when set and rooted (`/` or `@`), failing open to `False` when unset so tests and non-systemd runs work identically without extra packages.
- **Distinguish transient backend errors from fatal defects in `serve()`.** `UniFiApiError` logs only `error.code`, emits `WATCHDOG=1`, and continues on the next interval without re-claiming a prior write; any unexpected exception escapes immediately without `WATCHDOG=1` or `STOPPING=1` so `systemd` restarts cleanly.
- **Keep `VAR` and `VAR_FILE` mutually exclusive.** Accepting both silently creates ambiguity over which secret wins; refusing when both are non-empty prevents credential mismatch.
- **Fail closed across all transport/mode combinations.** Authenticated approval mode rejects `stdio` and non-loopback hosts; isolated approval mode rejects bearer tokens and rejects non-loopback hosts unless `UNIFI_MCP_ALLOW_UNAUTHENTICATED=1` is set; `sse` omits `stateless_http=True`.
- **Keep HTTP server `sd_notify` separate.** Document `unifi-firewall-mcp.service` with `Type=exec` and track HTTP server readiness/health probes separately so this change stays minimal and reversible.

## Trade-offs

- Keeping `unifi-agent-mcp` HTTP mode as `Type=exec` avoids hooking ASGI/FastMCP server startup internals in this release.
- Requiring explicit `UNIFI_MCP_ALLOW_UNAUTHENTICATED=1` for any non-loopback unauthenticated bind prevents accidental LAN exposure while making firewall-protected binds explicit in unit files.
