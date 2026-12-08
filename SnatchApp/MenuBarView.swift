import AppKit
import SwiftUI

struct MenuBarView: View {
    @ObservedObject var controller: AppController
    @State private var copiedFeedback = false

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            headerSection
            Divider()
            modeSection
            Divider()
            if !controller.pendingFlows.isEmpty {
                pendingSection
                Divider()
            }
            dnsSection
            Divider()
            statsSection
            Divider()
            footerSection
        }
        .padding(14)
        .frame(width: 340)
    }

    private var headerSection: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Label("Snatch Firewall", systemImage: "shield.checkered")
                    .font(.headline)
                Spacer()
                statusPill(
                    title: controller.xpcConnected ? "Connected" : "Offline",
                    color: controller.xpcConnected ? .green : .orange
                )
            }

            HStack(spacing: 8) {
                statusDot("Filter", active: controller.extensionManager.filterEnabled && controller.stats.filterRunning)
                statusDot("DNS Proxy", active: controller.extensionManager.dnsProxyEnabled && controller.stats.dnsProxyRunning)
                statusDot("Pine SSE (\(controller.sseClientCount))", active: controller.sseClientCount > 0)
            }
            .font(.caption)

            HStack(spacing: 8) {
                Toggle("Filter", isOn: Binding(
                    get: { controller.extensionManager.filterEnabled },
                    set: { controller.extensionManager.setFilterEnabled($0) }
                ))
                .toggleStyle(.switch)
                .controlSize(.mini)

                Spacer()

                Toggle("DNS Proxy", isOn: Binding(
                    get: { controller.extensionManager.dnsProxyEnabled },
                    set: { controller.extensionManager.setDNSProxyEnabled($0) }
                ))
                .toggleStyle(.switch)
                .controlSize(.mini)
            }
            .font(.caption)

            if !controller.xpcConnected {
                Button {
                    controller.extensionManager.activateSystemExtension()
                } label: {
                    Label("Install & Activate System Extension", systemImage: "bolt.shield")
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.small)
            }

            if !controller.extensionManager.statusMessage.isEmpty {
                Text(controller.extensionManager.statusMessage)
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }

            if let serverError = controller.serverError {
                Text("MCP Server Error: \(serverError)")
                    .font(.caption2)
                    .foregroundStyle(.red)
            }
        }
    }

    private var modeSection: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text("Firewall Mode")
                .font(.caption)
                .foregroundStyle(.secondary)

            Picker("Mode", selection: Binding(
                get: { controller.config.mode },
                set: { controller.setModeFromUI($0) }
            )) {
                Text("Smart").tag(FirewallMode.smartGuard)
                Text("Ask All").tag(FirewallMode.askPine)
                Text("Silent").tag(FirewallMode.silentAllow)
                Text("Bypass").tag(FirewallMode.allowAll)
            }
            .pickerStyle(.segmented)
            .labelsHidden()
        }
    }

    private var pendingSection: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text("Pending Decisions (\(controller.pendingFlows.count))")
                    .font(.caption.bold())
                    .foregroundStyle(.orange)
                Spacer()
            }

            ForEach(controller.pendingFlows.prefix(4)) { pending in
                VStack(alignment: .leading, spacing: 4) {
                    HStack {
                        Text(pending.process.name)
                            .font(.caption.bold())
                            .lineLimit(1)
                        Spacer()
                        Text(pending.networkProtocol.uppercased())
                            .font(.caption2.monospaced())
                            .foregroundStyle(.secondary)
                    }
                    Text(pending.displayTarget)
                        .font(.caption2.monospaced())
                        .foregroundStyle(.secondary)
                        .lineLimit(1)

                    HStack(spacing: 6) {
                        Button("Allow Once") {
                            controller.decideFromUI(pending: pending, action: .allow, remember: .once)
                        }
                        .controlSize(.mini)

                        Button("Always") {
                            controller.decideFromUI(pending: pending, action: .allow, remember: .permanent)
                        }
                        .controlSize(.mini)

                        Spacer()

                        Button("Deny") {
                            controller.decideFromUI(pending: pending, action: .deny, remember: .permanent)
                        }
                        .controlSize(.mini)
                        .tint(.red)
                    }
                }
                .padding(8)
                .background(.quaternary.opacity(0.5), in: RoundedRectangle(cornerRadius: 6))
            }
        }
    }

    private var dnsSection: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text("Encrypted DNS")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                Spacer()
                Text(controller.config.dns.upstreamMode == .doh
                     ? controller.config.dns.dohURL
                     : (controller.config.dns.upstreamMode == .dot ? "tls://\(controller.config.dns.dotHost)" : "System"))
                    .font(.caption2.monospaced())
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }

            HStack(spacing: 6) {
                Button("Cloudflare DoH") {
                    controller.setDNSUpstreamFromUI(mode: .doh, dohURL: "https://1.1.1.1/dns-query")
                }
                .controlSize(.mini)
                .buttonStyle(.bordered)

                Button("Quad9 DoH") {
                    controller.setDNSUpstreamFromUI(mode: .doh, dohURL: "https://9.9.9.9/dns-query")
                }
                .controlSize(.mini)
                .buttonStyle(.bordered)

                Button("DoT 1.1.1.1") {
                    controller.setDNSUpstreamFromUI(mode: .dot, dotHost: "1.1.1.1", dotServerName: "cloudflare-dns.com")
                }
                .controlSize(.mini)
                .buttonStyle(.bordered)
            }
        }
    }

    private var statsSection: some View {
        HStack {
            statCell("Allowed", value: controller.stats.totalAllowed)
            Spacer()
            statCell("Denied", value: controller.stats.totalDenied)
            Spacer()
            statCell("DNS", value: controller.stats.totalDNSQueries)
            Spacer()
            statCell("Rules", value: controller.rules.count)
        }
    }

    private var footerSection: some View {
        HStack(spacing: 8) {
            Button(copiedFeedback ? "Copied!" : "Copy Pine Info") {
                NSPasteboard.general.clearContents()
                NSPasteboard.general.setString(controller.pineSetupInstructions(), forType: .string)
                copiedFeedback = true
                DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) {
                    copiedFeedback = false
                }
            }
            .controlSize(.small)

            Button("Config") {
                NSWorkspace.shared.open(controller.ruleStore.configDirectory)
            }
            .controlSize(.small)

            Menu {
                Button("Copy Auth Token") {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(controller.ruleStore.bearerToken, forType: .string)
                }
                Divider()
                Button("Reinstall System Extension") {
                    controller.extensionManager.activateSystemExtension()
                }
                Button("Open Config Folder") {
                    NSWorkspace.shared.open(controller.ruleStore.configDirectory)
                }
            } label: {
                Image(systemName: "gearshape")
            }
            .menuStyle(.borderlessButton)
            .fixedSize()
            .help("Extension options")

            Spacer()

            Button("Quit") {
                NSApplication.shared.terminate(nil)
            }
            .controlSize(.small)
        }
    }

    private func statusPill(title: String, color: Color) -> some View {
        Text(title)
            .font(.caption2.bold())
            .padding(.horizontal, 6)
            .padding(.vertical, 2)
            .background(color.opacity(0.18), in: Capsule())
            .foregroundStyle(color)
    }

    private func statusDot(_ label: String, active: Bool) -> some View {
        HStack(spacing: 4) {
            Circle()
                .fill(active ? Color.green : Color.secondary.opacity(0.4))
                .frame(width: 6, height: 6)
            Text(label)
                .foregroundStyle(active ? .primary : .secondary)
        }
    }

    private func statCell(_ title: String, value: Int) -> some View {
        VStack(spacing: 2) {
            Text("\(value)")
                .font(.system(.callout, design: .monospaced).bold())
            Text(title)
                .font(.caption2)
                .foregroundStyle(.secondary)
        }
    }
}
