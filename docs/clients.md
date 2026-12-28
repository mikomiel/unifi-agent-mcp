# MCP Client Setup Guide

Copy-paste setup snippets for connecting common MCP clients to `unifi-agent-mcp`. All examples use synthetic hosts (`controller.example.test`) and placeholder file paths — replace them with your controller URL and a read-only **Viewer** API key. For interactive, agent-guided setup across clients and deployment modes, see [agent-setup.md](agent-setup.md).

## Prerequisites

- **UniFi Network Integration API URL:** `https://controller.example.test/proxy/network/integration`
- **Viewer API key file:** create a read-only Viewer key under **UniFi Network → Integrations**, save it to a local file readable only by you (`chmod 600 /path/to/viewer.key`), and keep write keys out of the MCP process in Mode 1 and Mode 2.
- **Self-signed controller certificate (optional):** set `UNIFI_NETWORK_PINNED_CERT_FILE` to a single unexpired controller leaf certificate PEM (use `unifi-agent-mcp pin-cert` to inspect the SHA-256 fingerprint and save it).
- **Package runner:** install [uv](https://docs.astral.sh/uv/) so clients can run `uvx unifi-agent-mcp` (static Go binaries inside platform wheels for Linux, macOS, and Windows `amd64`/`arm64`; zero Python runtime overhead). Alternatively, install with `uv tool install unifi-agent-mcp` or `pipx install unifi-agent-mcp`, download standalone release archives (`tar.gz` / `.zip` with `SHA256SUMS` and `gh attestation verify`), or run `ghcr.io/mikomiel/unifi-agent-mcp`. Official MCP Registry (`server.json`), `.mcpb`, and Homebrew are planned follow-ups.
- **Try without a controller:** run `unifi-agent-mcp --demo` to serve synthetic read-only UniFi Network 11 data offline (refuses `UNIFI_GATEWAY_SSH_*`, scope, broker, token, and write-key settings). Use `--check`, `doctor [--json]`, or `check-update [--json]` for preflight and update checks.

> **Tip:** Never commit API keys to project-level MCP configuration files. Prefer `UNIFI_NETWORK_API_KEY_FILE` (pointing to a `0600` file) or your client's secret-prompt mechanism.

## Claude Code

Add the read-only server with `claude mcp add`:

```sh
claude mcp add --transport stdio unifi \
  --env UNIFI_NETWORK_URL=https://controller.example.test/proxy/network/integration \
  --env UNIFI_NETWORK_API_KEY_FILE=/path/to/viewer.key \
  -- uvx unifi-agent-mcp
```

For a shared repository `.mcp.json` (no secrets committed):

```json
{
  "mcpServers": {
    "unifi": {
      "command": "uvx",
      "args": ["unifi-agent-mcp"],
      "env": {
        "UNIFI_NETWORK_URL": "https://controller.example.test/proxy/network/integration",
        "UNIFI_NETWORK_API_KEY_FILE": "/path/to/viewer.key"
      }
    }
  }
}
```

## Claude Desktop

Config file location:

- **macOS:** `~/Library/Application Support/Claude/claude_desktop_config.json`
- **Linux:** `~/.config/Claude/claude_desktop_config.json`
- **Windows:** `%APPDATA%\Claude\claude_desktop_config.json` — native Windows wheels (`win_amd64`, `win_arm64`) work directly via `uvx` / `pip`, or inside WSL2 with the Linux wheel.

```json
{
  "mcpServers": {
    "unifi": {
      "command": "uvx",
      "args": ["unifi-agent-mcp"],
      "env": {
        "UNIFI_NETWORK_URL": "https://controller.example.test/proxy/network/integration",
        "UNIFI_NETWORK_API_KEY_FILE": "/path/to/viewer.key"
      }
    }
  }
}
```

Restart Claude Desktop after saving. If your controller uses a self-signed certificate, add `"UNIFI_NETWORK_PINNED_CERT_FILE": "/path/to/controller-cert.pem"` to `env`.

## Cursor

Add to `.cursor/mcp.json` (project) or `~/.cursor/mcp.json` (user):

```json
{
  "mcpServers": {
    "unifi": {
      "command": "uvx",
      "args": ["unifi-agent-mcp"],
      "env": {
        "UNIFI_NETWORK_URL": "https://controller.example.test/proxy/network/integration",
        "UNIFI_NETWORK_API_KEY_FILE": "/path/to/viewer.key"
      }
    }
  }
}
```

## VS Code

Add to `.vscode/mcp.json`. Use `"inputs"` with `"password": true` so VS Code prompts for the Viewer API key at launch instead of storing it in the workspace file:

```json
{
  "inputs": [
    {
      "id": "unifi_api_key",
      "type": "promptString",
      "description": "UniFi Network Integration API Viewer key",
      "password": true
    }
  ],
  "servers": {
    "unifi": {
      "type": "stdio",
      "command": "uvx",
      "args": ["unifi-agent-mcp"],
      "env": {
        "UNIFI_NETWORK_URL": "https://controller.example.test/proxy/network/integration",
        "UNIFI_NETWORK_API_KEY": "${input:unifi_api_key}"
      }
    }
  }
}
```

To use a key file instead of prompting, replace `"UNIFI_NETWORK_API_KEY": "${input:unifi_api_key}"` with `"UNIFI_NETWORK_API_KEY_FILE": "/path/to/viewer.key"` and omit `"inputs"`.

## Codex CLI

Add to `~/.codex/config.toml`:

```toml
[mcp_servers.unifi]
command = "uvx"
args = ["unifi-agent-mcp"]

[mcp_servers.unifi.env]
UNIFI_NETWORK_URL = "https://controller.example.test/proxy/network/integration"
UNIFI_NETWORK_API_KEY_FILE = "/path/to/viewer.key"
```

## OpenCode

Add to `opencode.json`.

Mode 1 (read-only over `stdio`):

```json
{
  "mcp": {
    "unifi": {
      "type": "local",
      "command": ["uvx", "unifi-agent-mcp"],
      "environment": {
        "UNIFI_NETWORK_URL": "https://controller.example.test/proxy/network/integration",
        "UNIFI_NETWORK_API_KEY_FILE": "/path/to/viewer.key"
      }
    }
  }
}
```

Mode 2 (remote HTTP approval endpoint, bearer-token default):

```json
{
  "mcp": {
    "unifi-firewall": {
      "type": "remote",
      "url": "http://127.0.0.1:8080/mcp",
      "oauth": false,
      "headers": {
        "Authorization": "Bearer {env:UNIFI_MCP_REQUEST_TOKEN}"
      }
    }
  }
}
```

Omit `headers` only when the server runs with `UNIFI_MCP_ISOLATED_APPROVAL=1` behind host-firewall (`nftables`) or proxy admission (see Mode 2 HTTP Client Notes below).

## Mode 2 HTTP Client Notes

When connecting to a Mode 2 approval server (`UNIFI_FIREWALL_SCOPE_FILE` set) over `streamable-http`:

- **Bearer-token loopback mode (default):** clients must send `Authorization: Bearer <token>` using either `UNIFI_MCP_READ_TOKEN` (11 diagnostic tools; 18 with optional Gateway OS SSH) or `UNIFI_MCP_REQUEST_TOKEN` (all 21 tools; 28 with optional Gateway OS SSH). Place a TLS reverse proxy in front of the loopback port if remote clients connect.
- **Isolated approval-endpoint mode (`UNIFI_MCP_ISOLATED_APPROVAL=1`):** omits MCP bearer tokens for clients that cannot attach custom `Authorization` headers. Restrict access to authorized requester hosts at the network or host-firewall layer.

See [deployment.md](deployment.md) for full `systemd`, mTLS, `nftables`, and `privilege-broker` setup details.

## Agent Skill

This repository ships an Agent Skill at [`skills/unifi-network/SKILL.md`](../skills/unifi-network/SKILL.md) covering the diagnostic decision tree, sequential zone-pair discipline, passkey approval-card formatting, and `uncertain` recovery rules.

In Agent Skills–compatible clients, copy or symlink the `skills/unifi-network/` directory into your client's skills directory (for example, `~/.claude/skills/unifi-network` for Claude Code or `~/.config/opencode/skills/unifi-network` for OpenCode) and start a new session.

Note that the skill guides the agent's workflow; it does not replace server-side `scope.json` enforcement, `privilege-broker` passkey approvals, or the hard blocks in `unifi-agent-mcp`.
