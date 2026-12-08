# Snatch

Agent-driven macOS application firewall (`NEFilterDataProvider`) + encrypted DNS proxy (`NEDNSProxyProvider` with DoH/DoT) built for [Pine](https://github.com/pmndre/pine).

## How Smart Guard Works

Snatch defaults to **`smart_guard`** mode so your Mac stays responsive and your AI agent is only woken on high-signal events:

- **Tier 1 (fast-path, 0ms, no events):** Existing rules, Apple platform binaries, loopback, LAN/RFC1918, Tailscale CGNAT (`100.64.0.0/10`), Snatch, and Pine's own control plane.
- **Tier 2 (silent allow + quiet async audit):** Signed macOS apps and extensions on standard ports pass immediately with zero pausing. Newly seen `(app, domain)` pairs are deduplicated into a quiet 45s `audit_digest` SSE event so your agent can curate rules or block telemetry in the background.
- **Tier 3 (pause & ask Pine):** Only genuinely suspicious outbound traffic pauses and fires `pending_batch` — unsigned or ad-hoc binaries, shells/scripts/CLI tools (`bash`, `curl`, `python`, `node`, `osascript`), binaries running from `/tmp` or `~/Downloads`, or raw-IP connections on non-standard ports.

If no Pine SSE client is connected, Snatch automatically fails open so your Mac never stalls.

## Architecture

- **`Snatch.app` (`SnatchApp/`)** — Lightweight SwiftUI menu bar host app:
  - Installs, activates, and auto-upgrades the bundled System Extension (`OSSystemExtensionManager`, `NEFilterManager`, `NEDNSProxyManager`).
  - Runs an authenticated localhost-only HTTP server (`127.0.0.1:47717`):
    - `POST /mcp` — Streamable HTTP MCP server (15 tools with `readOnlyHint` annotations & daemon-side guardrails).
    - `GET /events` — Server-Sent Events (SSE) stream (`pending_batch`, `audit_digest`, `flow_resolved`, `dns_blocked`, `mode_changed`, `vpn_changed`).
    - `GET /health` — Local liveness check.
  - Bundles `snatch-mcp-stdio.py` in `Contents/Resources/` for sandboxed stdio MCP clients.
  - Persists config, permanent rules, and a `0600` bearer token under `~/.config/snatch/`.
- **`dev.drcmda.snatch.network.systemextension` (`SnatchExtension/`)** — Single Network System Extension hosting both providers in one process:
  - **`FilterDataProvider` (`NEFilterDataProvider`)** — 3-tier Smart Guard classification, TLS ClientHello SNI & HTTP `Host` peeking, per-process storm coalescing, timeout fallback (25s TCP / 8s UDP), and kernel-verified XPC (`setCodeSigningRequirement`).
  - **`DNSProxyProvider` (`NEDNSProxyProvider`)** — Per-process UDP & TCP DNS interception, domain blocklist (`NXDOMAIN`), encrypted DoH (RFC 8484) and DoT (TLS:853), LAN/split-DNS passthrough (e.g. `.local`, Tailscale MagicDNS), and an in-memory IP→domain cache shared directly with `FilterDataProvider`.
- **`Shared/`** — Pure Swift models, specificity-ranked rule engine, packet parsers, process/codesign/argv inspector, and XPC protocol.

## Build, Test & Install

Requires macOS 15+, Xcode, `xcodegen`, and a paid Apple Developer account with the Network Extension capability. If building with your own Apple Developer account, update `DEVELOPMENT_TEAM` in `project.yml` and `teamID` in `Shared/SharedConstants.swift`.

macOS requires System Extension host apps to live in `/Applications`:

```bash
# Run unit tests
make test

# Generate Xcode project, build, sign, install to /Applications/Snatch.app, and launch
make run
```

On first launch, click **Install & Activate System Extension** in the Snatch menu bar popover, then approve Snatch in **System Settings → General → Login Items & Extensions → Network Extensions** and accept the macOS Filter & DNS Proxy prompts.

## Connecting to a Pine Agent

1. Click **Copy Pine Info** in the Snatch menu bar popover and paste it into your Pine firewall agent (or see [PINE_AGENT_SETUP.md](PINE_AGENT_SETUP.md)).
2. Your agent never reads `~/.config/snatch/token` directly — it prompts you to run `pbcopy < ~/.config/snatch/token` and then opens Pine's native secret dialogs (`add_mcp_server` + `add_source`) for you to paste into.

## Importing Little Snitch 6 Rules

You can migrate existing Little Snitch 6 rules (including `via` CLI rules, deny rules, and DNS encryption exceptions such as Tailscale MagicDNS):

```bash
sudo littlesnitch export-model > /tmp/ls-model.json && python3 scripts/import-littlesnitch.py /tmp/ls-model.json && rm -f /tmp/ls-model.json
```

*(Requires "Allow access via command-line interface" enabled temporarily in Little Snitch → Settings → Security.)*

## Optional: WireGuard VPN Integration

Snatch automatically detects standard `wg-quick` `.conf` profiles in `/opt/homebrew/etc/wireguard/`, `/usr/local/etc/wireguard/`, and `/etc/wireguard/` (works with any WireGuard provider — Mullvad, IVPN, ProtonVPN, or self-hosted). When profiles are present, Snatch shows a **WireGuard VPN** toggle (and profile switcher if multiple configs exist) in the menu bar and exposes the `snatch_set_vpn` MCP tool so your Pine agent can toggle or switch profiles on demand.

- Snatch never reads `.conf` file contents (private keys are untouched); it reads only profile filenames and `/var/run/wireguard/` runtime markers.
- From the menu bar, Snatch falls back to macOS's native administrator prompt automatically. For instant, passwordless UI & MCP toggling, add a narrowly scoped `/etc/sudoers.d/snatch-wireguard` rule:

```text
Defaults!/opt/homebrew/bin/wg-quick secure_path="/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"
%admin ALL=(root) NOPASSWD: /opt/homebrew/bin/wg-quick up *, /opt/homebrew/bin/wg-quick down *
```

## Guardrails

- **Anti-deadlock rules (immutable):** Loopback, Snatch itself, `mDNSResponder`, `trustd`, and Pine's control plane are always allowed so the agent cannot lock itself out while deciding on flows.
- **MCP restrictions:** Agents cannot switch Snatch into `allow_all` bypass mode, delete immutable rules, or create global `any_process + any_host` allow rules.
- **XPC authentication:** The System Extension enforces `NSXPCConnection.setCodeSigningRequirement` so only the signed `Snatch.app` host binary can connect.
