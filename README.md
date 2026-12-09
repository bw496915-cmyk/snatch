# Snatch

Snatch is an agent-driven macOS application firewall (`NEFilterDataProvider`) with an encrypted DNS proxy (`NEDNSProxyProvider`, DoH/DoT) and optional WireGuard VPN controls. It's built for [Pine](https://github.com/pmndre/pine) and works with other MCP clients.

Snatch handles traffic in a fast, in-memory Swift data plane in macOS's Network Extension framework. An AI agent uses the localhost-only MCP and SSE control plane to handle unknown connections, block telemetry, and toggle the VPN without interrupting you for routine traffic.

## Highlights

- **Smart Guard firewall (`NEFilterDataProvider`):** The three-tier firewall matches rules in microseconds by code-signing ID, Apple Team ID, binary path or prefix, domain or wildcard, IP or CIDR, port, and protocol. It can peek at TLS ClientHello SNI and HTTP `Host` and inspect command-line arguments with `KERN_PROCARGS2`.
- **Encrypted DNS and blocklists (`NEDNSProxyProvider`):** The proxy runs in the same System Extension process as the firewall and feeds it an in-memory IP→domain cache directly. It supports system-wide DoH (RFC 8484), which defaults to the Swiss nonprofit Quad9 (`9.9.9.9`), and DoT (TLS:853). Open-source DNS blocklist subscriptions use `O(labels)` lookups. HaGeZi Multi Light and HaGeZi Threat Intel are on by default; OISD Small and HaGeZi Multi Pro can be enabled with one click. You can also add custom domain, hosts, or AdBlock lists over HTTPS. Allowlist entries override blocklists, and local and split DNS pass through (`.local`, Tailscale MagicDNS, etc.).
- **WireGuard VPN and login item:** Snatch finds standard `wg-quick` `.conf` profiles from Mullvad, IVPN, ProtonVPN, or a self-hosted server. Toggle the VPN or switch profiles from the menu bar, or use the `snatch_set_vpn` MCP tool. **Auto-Connect VPN on Launch** and **Launch at Login** (`SMAppService`) are optional. Snatch never reads private keys.
- **Pine integration:** Immutable rules prevent deadlocks, and Snatch fails open when no SSE client is attached. It coalesces connection storms per process and debounces the `pending_batch` and `audit_digest` SSE streams.
- **Little Snitch 6 importer:** Import allow and deny rules, `via` CLI rules, and DNS encryption exceptions in one command.

## How Smart Guard Works

The default mode is **`smart_guard`**. Routine traffic doesn't wait for the agent; only the third tier pauses a flow for a decision.

| Tier | Matches | Action | Agent woken? |
|---|---|---|---|
| **1. Fast-path** | Existing rules, Apple platform binaries, loopback, LAN/RFC1918, Tailscale `100.64.0.0/10`, Snatch, Pine control plane | Allow/deny in microseconds | Never |
| **2. Silent Allow + Audit** | Signed apps & VPN extensions on standard ports | Allow immediately (zero pause); deduplicate `(app, base_domain)` | Quiet `audit_digest` every 45s |
| **3. Pause & Ask Pine** | Unsigned/ad-hoc binaries, shells/scripts (`bash`, `curl`, `python`, `node`, `osascript`), `/tmp` & `~/Downloads` binaries, raw-IP non-standard ports | Pause flow (25s TCP / 8s UDP) | Immediate `pending_batch` |

What if no SSE client is connected? When `sse_clients == 0`, Snatch automatically fails open rather than hold up traffic.

## Architecture

```text
┌──────────────────────────────────────────────────────────────────────────┐
│  Snatch.app (Menu Bar Host + Local Control Plane)                        │
│  ├─ MenuBarView + SystemExtensionManager + WireGuardManager              │
│  ├─ RuleStore (~/.config/snatch/{config.json,rules.json,token})          │
│  └─ LocalHTTPServer (127.0.0.1:47717, Bearer auth)                       │
│     ├─ POST /mcp     (16 MCP tools, readOnlyHint annotations)            │
│     ├─ GET  /events  (SSE: pending_batch, audit_digest, flow_resolved,   │
│     │                      dns_blocked, mode_changed, vpn_changed)       │
│     └─ GET  /health                                                      │
└──────────────────────────────▲───────────────────────────────────────────┘
                               │ Mach XPC (kernel-verified code signature)
┌──────────────────────────────▼───────────────────────────────────────────┐
│  dev.drcmda.snatch.network.systemextension (Single NE Process)           │
│  ├─ FilterDataProvider  (NEFilterDataProvider — SNI/Host peek + pause)   │
│  ├─ DNSProxyProvider    (NEDNSProxyProvider — DoH/DoT + blocklist)       │
│  └─ ExtensionCore       (shared IP→domain cache, rule engine, queues)    │
└──────────────────────────────────────────────────────────────────────────┘
```

### Repository Layout

- `SnatchApp/`: The SwiftUI menu bar app, including `SystemExtensionManager`, `WireGuardManager`, `RuleStore`, `LocalHTTPServer`, `MCPHandler`, and `ExtensionClient`.
- `SnatchExtension/`: The Network System Extension runs `FilterDataProvider` and `DNSProxyProvider` together with `ExtensionCore`.
- `Shared/`: Pure Swift models, the specificity-ranked `RuleEngine`, TLS/HTTP/DNS `PacketParsers`, `ProcessInspector` (`SecCode` + `libproc` + `KERN_PROCARGS2`), and the XPC protocol.
- `scripts/`: `snatch-mcp-stdio.py` (bundled stdio MCP bridge), `import-littlesnitch.py` (Little Snitch 6 importer), and `patch-mullvad-wg.py` (Tailscale-compatible `wg-quick` config helper).
- `Tests/`: The `SnatchCoreTests` unit test suite covers rule specificity, TLS SNI / HTTP Host / DNS parsing, Smart Guard classification, Pine anti-deadlock rules, and the MCP protocol and guardrails.

## Build, Test & Install

**Requirements:** macOS 15+, Xcode, `xcodegen`, and a paid Apple Developer account with the Network Extension capability (`content-filter-provider` and `dns-proxy`).

If you're building with your own Apple Developer team, update `DEVELOPMENT_TEAM` in [project.yml](project.yml) and `teamID` in [Shared/SharedConstants.swift](Shared/SharedConstants.swift).

macOS requires System Extension host apps to run from `/Applications`.

```bash
# Run unit tests
make test

# Generate Xcode project, build, sign, install to /Applications/Snatch.app, and launch
make run
```

On first launch:

1. Click the shield icon in the menu bar and choose **Install & Activate System Extension**.
2. Approve Snatch in **System Settings → General → Login Items & Extensions → Network Extensions**.
3. Click **Allow** on both the Filter and DNS Proxy prompts.

## Connecting to a Pine Agent

1. Click **Copy Pine Info** in the Snatch menu bar popover and paste it into your Pine firewall agent. See [PINE_AGENT_SETUP.md](PINE_AGENT_SETUP.md) for the full setup.
2. The agent doesn't read `~/.config/snatch/token` directly. It gives you a runnable `pbcopy < ~/.config/snatch/token` block and waits for you to run it. It then opens Pine's native secret dialogs (`add_mcp_server` and `add_source`), where you can paste the token (`⌘V`).
3. For sandboxed agents, Snatch bundles `snatch-mcp-stdio.py` at `/Applications/Snatch.app/Contents/Resources/snatch-mcp-stdio.py`. Streamable HTTP clients can connect directly to `http://127.0.0.1:47717/mcp` with `Authorization: Bearer <token>`.

## MCP Tools Reference (16 Tools)

Every tool includes MCP `annotations` (`readOnlyHint`, `destructiveHint`, `idempotentHint`) for use with Pine's `approve: "tainted"` policy.

| Tool | Access | Description |
|---|---|---|
| `snatch_status` | Read-only | Firewall mode, extension health, DNS config, WireGuard VPN status, counts, and SSE subscribers |
| `snatch_list_pending` | Read-only | Currently paused outbound flows awaiting a decision |
| `snatch_list_rules` | Read-only | List rules (filterable by `process`, `host`, `action`) |
| `snatch_recent_connections` | Read-only | Recent connection log entries |
| `snatch_recent_dns` | Read-only | Recent encrypted DNS query log entries |
| `snatch_inspect_process` | Read-only | Inspect a binary on disk (code signature, Team ID, entitlements, SHA-256) |
| `snatch_decide_flow` | Mutating | Allow or deny a single paused flow (`once`, `session`, or `permanent`) |
| `snatch_decide_batch` | Mutating | Resolve multiple paused flows in one call (saving a rule unblocks matching pending flows immediately) |
| `snatch_add_rule` | Mutating | Add an explicit process/host rule (optional TTL) |
| `snatch_remove_rule` | Mutating | Delete a non-immutable rule by UUID |
| `snatch_dns_block` | Mutating | Block or unblock a domain (`exact` or `*.wildcard`); unblocking also allowlists it over subscribed lists |
| `snatch_dns_subscriptions` | Mutating | List, enable, disable, add, remove, or refresh DNS blocklist subscriptions (HaGeZi, OISD, custom HTTPS lists) |
| `snatch_set_dns_upstream` | Mutating | Switch encrypted DNS upstream (`doh`, `dot`, or `system`) |
| `snatch_set_mode` | Mutating | Switch mode (`smart_guard`, `ask_pine`, `silent_allow`, `silent_deny`) |
| `snatch_reload_rules` | Mutating | Hot-reload `config.json` and `rules.json` from `~/.config/snatch/` |
| `snatch_set_vpn` | Mutating | Connect, disconnect, or switch a discovered WireGuard VPN profile (`{enabled, profile?}`) |

## Optional: WireGuard VPN + Tailscale Coexistence

Snatch automatically looks for standard `wg-quick` `.conf` profiles in `/opt/homebrew/etc/wireguard/`, `/usr/local/etc/wireguard/`, and `/etc/wireguard/`. This works with Mullvad, IVPN, ProtonVPN, and self-hosted WireGuard servers. If there aren't any configs, the VPN UI stays hidden.

- **Private keys:** Snatch doesn't open or read `.conf` files. It checks only filenames and runtime markers in `/var/run/wireguard/`.
- **Tailscale routing:** Many standalone VPN apps install `pf` rules that block Tailscale's `100.64.0.0/10` subnet and MagicDNS. Use `wireguard-tools` (`brew install wireguard-tools`) with a standard WireGuard `.conf` to avoid that conflict. `wg-quick` routes internet traffic through WireGuard, while macOS's longest-prefix routing keeps Tailscale and LAN traffic direct. Snatch sends public DNS over DoH through WireGuard and leaves Tailscale MagicDNS intact.
- **Mullvad config helper:** To prepare a Mullvad config for use alongside Tailscale, run:
  ```bash
  python3 scripts/patch-mullvad-wg.py ~/Downloads/ch-zrh-wg-001.conf /opt/homebrew/etc/wireguard/mullvad-zrh.conf
  ```
- **Passwordless VPN toggling:** When you toggle the VPN from the menu bar, Snatch automatically falls back to the native macOS Touch ID or admin prompt. For instant passwordless toggling from both the menu bar and Pine (`snatch_set_vpn`), install this scoped `/etc/sudoers.d/snatch-wireguard` rule:
  ```bash
  printf 'Defaults!/opt/homebrew/bin/wg-quick secure_path="/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"\n%%admin ALL=(root) NOPASSWD: /opt/homebrew/bin/wg-quick up *, /opt/homebrew/bin/wg-quick down *\n' | sudo tee /etc/sudoers.d/snatch-wireguard >/dev/null && sudo chmod 0440 /etc/sudoers.d/snatch-wireguard && sudo visudo -cf /etc/sudoers.d/snatch-wireguard
  ```

## Importing Little Snitch 6 Rules

The importer brings over existing Little Snitch 6 rules, including `via` CLI rules, personal deny rules, and DNS encryption exceptions such as Tailscale MagicDNS.

Before running the command, turn on **Allow access via command-line interface** in Little Snitch → Settings → Security. Turn it back off after the import.

```bash
sudo littlesnitch export-model > /tmp/ls-model.json && python3 scripts/import-littlesnitch.py /tmp/ls-model.json && rm -f /tmp/ls-model.json
```

## Security & Guardrails

- **Immutable anti-deadlock rules:** Loopback, Snatch itself, `mDNSResponder`, `trustd`, and Pine's control plane are always allowed. The agent can't lock itself out while deciding on a flow.
- **MCP guardrails:** Agents can't activate `allow_all` bypass mode, delete immutable rules, or create global `any_process + any_host` allow rules.
- **Kernel-enforced XPC authentication:** The System Extension uses `NSXPCConnection.setCodeSigningRequirement` so only the signed `Snatch.app` host binary can connect.
- **Localhost-only API:** The HTTP/MCP/SSE server binds only to `127.0.0.1` and authenticates with a random 256-bit bearer token stored with `0600` permissions.
