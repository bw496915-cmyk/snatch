import AppKit
import SwiftUI

struct MenuBarView: View {
    @ObservedObject var controller: AppController
    @State private var copiedFeedback = false
    @State private var copiedTokenFeedback = false
    @State private var copyHovered = false

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            headerSection

            if shouldShowNoticeBanner {
                noticeBanner
            }

            if !controller.xpcConnected {
                installButton
            }

            modeSection

            if !controller.pendingFlows.isEmpty {
                pendingSection
            }

            servicesCard

            statsCard

            footerSection
        }
        .padding(14)
        .frame(width: 344)
    }

    // MARK: - Header

    private var headerSection: some View {
        HStack(spacing: 10) {
            ZStack {
                RoundedRectangle(cornerRadius: 8, style: .continuous)
                    .fill(headerAccent.opacity(0.15))
                    .frame(width: 30, height: 30)
                Image(systemName: headerIcon)
                    .font(.system(size: 15, weight: .semibold))
                    .foregroundStyle(headerAccent)
            }

            VStack(alignment: .leading, spacing: 1) {
                Text("Snatch")
                    .font(.system(size: 14, weight: .semibold))
                Text(headerSubtitle)
                    .font(.system(size: 11))
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }

            Spacer(minLength: 8)

            statusBadge(
                title: controller.xpcConnected ? "Connected" : "Offline",
                color: controller.xpcConnected ? .green : .orange
            )
        }
    }

    private var headerIcon: String {
        if controller.config.mode == .allowAll { return "shield.slash.fill" }
        if !controller.pendingFlows.isEmpty { return "exclamationmark.shield.fill" }
        if controller.xpcConnected && controller.extensionManager.filterEnabled { return "shield.checkered" }
        return "shield"
    }

    private var headerAccent: Color {
        if !controller.xpcConnected { return .orange }
        if controller.config.mode == .allowAll { return .orange }
        if !controller.pendingFlows.isEmpty { return .orange }
        return .green
    }

    private var headerSubtitle: String {
        if !controller.xpcConnected {
            return "Extension not connected"
        }
        if controller.config.mode == .allowAll {
            return "Firewall bypassed"
        }
        if !controller.pendingFlows.isEmpty {
            let n = controller.pendingFlows.count
            return "\(n) pending \(n == 1 ? "decision" : "decisions")"
        }
        return controller.config.mode.displayName
    }

    // MARK: - Notices & Activation

    private var shouldShowNoticeBanner: Bool {
        if controller.serverError != nil { return true }
        if controller.wireGuardManager.lastError != nil { return true }
        switch controller.extensionManager.extensionState {
        case .activating, .needsUserApproval, .failed:
            return !controller.extensionManager.statusMessage.isEmpty
        case .idle, .active:
            return !controller.xpcConnected && !controller.extensionManager.statusMessage.isEmpty
        }
    }

    private var noticeBanner: some View {
        let isError: Bool = {
            if controller.serverError != nil || controller.wireGuardManager.lastError != nil { return true }
            if case .failed = controller.extensionManager.extensionState { return true }
            return false
        }()
        let text: String = {
            if let serverError = controller.serverError { return "MCP Server Error: \(serverError)" }
            if let wgError = controller.wireGuardManager.lastError { return "WireGuard: \(wgError)" }
            return controller.extensionManager.statusMessage
        }()
        let tint: Color = isError ? .red : .orange

        return HStack(alignment: .top, spacing: 8) {
            Image(systemName: isError ? "exclamationmark.triangle.fill" : "info.circle.fill")
                .font(.system(size: 12))
                .foregroundStyle(tint)
                .padding(.top, 1)
            Text(text)
                .font(.system(size: 11))
                .foregroundStyle(.primary)
                .fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 0)
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 8)
        .background(tint.opacity(0.10), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 8, style: .continuous)
                .strokeBorder(tint.opacity(0.25), lineWidth: 0.5)
        )
    }

    private var installButton: some View {
        Button {
            controller.extensionManager.activateSystemExtension()
        } label: {
            Label("Install & Activate System Extension", systemImage: "bolt.shield.fill")
                .font(.system(size: 12, weight: .medium))
                .frame(maxWidth: .infinity)
                .padding(.vertical, 3)
        }
        .buttonStyle(.borderedProminent)
        .controlSize(.regular)
    }

    // MARK: - Firewall Mode

    private struct ModeOption: Identifiable, Equatable {
        let mode: FirewallMode
        let label: String
        var id: FirewallMode { mode }
    }

    private static let modeOptions: [ModeOption] = [
        ModeOption(mode: .smartGuard, label: "Smart"),
        ModeOption(mode: .askPine, label: "Ask All"),
        ModeOption(mode: .silentAllow, label: "Silent"),
        ModeOption(mode: .allowAll, label: "Bypass")
    ]

    private var modeSection: some View {
        VStack(alignment: .leading, spacing: 6) {
            FullWidthSegmentedControl(
                items: Self.modeOptions,
                selection: Binding(
                    get: { controller.config.mode },
                    set: { controller.setModeFromUI($0) }
                ),
                title: { $0.label },
                tintForSelection: { $0 == .allowAll ? .orange : nil }
            )

            Text(modeDescription(controller.config.mode))
                .font(.system(size: 11))
                .foregroundStyle(controller.config.mode == .allowAll ? .orange : .secondary)
                .lineLimit(2)
                .fixedSize(horizontal: false, vertical: true)
                .padding(.horizontal, 2)
        }
    }

    private func modeDescription(_ mode: FirewallMode) -> String {
        switch mode {
        case .smartGuard:
            return "Signed apps flow quietly; suspicious traffic pauses for Pine."
        case .askPine:
            return "Every unknown outbound connection pauses for Pine."
        case .silentAllow:
            return "Allows unknown connections silently and logs them."
        case .silentDeny:
            return "Denies unknown outbound connections silently."
        case .allowAll:
            return "Firewall bypassed — all outbound traffic is allowed."
        }
    }

    // MARK: - Pending Decisions

    private var pendingSection: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 6) {
                Text("PENDING")
                    .font(.system(size: 10, weight: .semibold))
                    .foregroundStyle(.orange)
                    .tracking(0.6)
                Text("\(controller.pendingFlows.count)")
                    .font(.system(size: 10, weight: .semibold).monospacedDigit())
                    .padding(.horizontal, 5)
                    .padding(.vertical, 1)
                    .background(Color.orange.opacity(0.18), in: Capsule())
                    .foregroundStyle(.orange)
                Spacer()
            }
            .padding(.horizontal, 2)

            VStack(spacing: 6) {
                ForEach(controller.pendingFlows.prefix(4)) { pending in
                    pendingRow(pending)
                }
            }

            if controller.pendingFlows.count > 4 {
                Text("+\(controller.pendingFlows.count - 4) more waiting")
                    .font(.system(size: 10))
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, alignment: .trailing)
                    .padding(.horizontal, 2)
            }
        }
    }

    private func pendingRow(_ pending: PendingFlow) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 6) {
                Text(pending.process.name)
                    .font(.system(size: 12, weight: .semibold))
                    .lineLimit(1)
                if pending.flowCount > 1 {
                    Text("×\(pending.flowCount)")
                        .font(.system(size: 10, weight: .medium).monospacedDigit())
                        .padding(.horizontal, 5)
                        .padding(.vertical, 1)
                        .background(Color.orange.opacity(0.16), in: Capsule())
                        .foregroundStyle(.orange)
                }
                Spacer()
                Text(pending.networkProtocol.uppercased())
                    .font(.system(size: 10, weight: .medium, design: .monospaced))
                    .foregroundStyle(.secondary)
            }

            Text(pending.displayTarget)
                .font(.system(size: 11, design: .monospaced))
                .foregroundStyle(.secondary)
                .lineLimit(1)
                .truncationMode(.middle)

            HStack(spacing: 6) {
                PendingActionButton(title: "Allow Once", tint: nil) {
                    controller.decideFromUI(pending: pending, action: .allow, remember: .once)
                }
                PendingActionButton(title: "Always", tint: .green) {
                    controller.decideFromUI(pending: pending, action: .allow, remember: .permanent)
                }
                PendingActionButton(title: "Deny", tint: .red) {
                    controller.decideFromUI(pending: pending, action: .deny, remember: .permanent)
                }
            }
        }
        .padding(9)
        .background(Color.orange.opacity(0.07), in: RoundedRectangle(cornerRadius: 9, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 9, style: .continuous)
                .strokeBorder(Color.orange.opacity(0.22), lineWidth: 0.5)
        )
    }

    // MARK: - Services Card (Filter, Encrypted DNS, Pine Agent)

    private enum DNSPreset: String, Identifiable, CaseIterable {
        case quad9DoH
        case quad9DoT
        case cloudflareDoH

        var id: String { rawValue }

        var label: String {
            switch self {
            case .quad9DoH: return "Quad9 DoH"
            case .quad9DoT: return "Quad9 DoT"
            case .cloudflareDoH: return "Cloudflare DoH"
            }
        }
    }

    private var activeDNSPreset: DNSPreset? {
        let dns = controller.config.dns
        switch dns.upstreamMode {
        case .doh:
            if dns.dohURL.contains("9.9.9.9") || dns.dohURL.contains("quad9.net") {
                return .quad9DoH
            }
            if dns.dohURL.contains("1.1.1.1") || dns.dohURL.contains("cloudflare-dns.com") {
                return .cloudflareDoH
            }
            return nil
        case .dot:
            if dns.dotHost == "9.9.9.9" || dns.dotServerName == "dns.quad9.net" {
                return .quad9DoT
            }
            return nil
        case .system:
            return nil
        }
    }

    private var dnsSummaryLabel: String {
        let dns = controller.config.dns
        if !controller.extensionManager.dnsProxyEnabled {
            return "Off"
        }
        switch dns.upstreamMode {
        case .doh:
            if let host = URL(string: dns.dohURL)?.host {
                return "\(host) · DoH"
            }
            return "DoH"
        case .dot:
            return "\(dns.dotHost) · DoT"
        case .system:
            return "System"
        }
    }

    private var servicesCard: some View {
        VStack(spacing: 0) {
            // Row 1: Network Filter
            HStack(spacing: 10) {
                statusDot(
                    active: controller.extensionManager.filterEnabled && controller.stats.filterRunning,
                    warning: controller.extensionManager.filterEnabled && !controller.stats.filterRunning
                )
                VStack(alignment: .leading, spacing: 1) {
                    Text("Network Filter")
                        .font(.system(size: 12, weight: .medium))
                    Text(filterStatusText)
                        .font(.system(size: 10.5))
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Toggle("", isOn: Binding(
                    get: { controller.extensionManager.filterEnabled },
                    set: { controller.extensionManager.setFilterEnabled($0) }
                ))
                .labelsHidden()
                .toggleStyle(.switch)
                .controlSize(.mini)
            }
            .padding(.horizontal, 11)
            .padding(.vertical, 9)

            cardDivider

            // Row 2: Encrypted DNS + Full-width upstream switcher
            VStack(alignment: .leading, spacing: 8) {
                HStack(spacing: 10) {
                    statusDot(
                        active: controller.extensionManager.dnsProxyEnabled && controller.stats.dnsProxyRunning,
                        warning: controller.extensionManager.dnsProxyEnabled && !controller.stats.dnsProxyRunning
                    )
                    VStack(alignment: .leading, spacing: 1) {
                        Text("Encrypted DNS")
                            .font(.system(size: 12, weight: .medium))
                        Text(dnsSummaryLabel)
                            .font(.system(size: 10.5, design: .monospaced))
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    }
                    Spacer()
                    Toggle("", isOn: Binding(
                        get: { controller.extensionManager.dnsProxyEnabled },
                        set: { controller.extensionManager.setDNSProxyEnabled($0) }
                    ))
                    .labelsHidden()
                    .toggleStyle(.switch)
                    .controlSize(.mini)
                }

                FullWidthOptionalSegmentedControl(
                    items: DNSPreset.allCases,
                    selection: activeDNSPreset,
                    title: { $0.label },
                    onSelect: { preset in
                        switch preset {
                        case .quad9DoH:
                            controller.setDNSUpstreamFromUI(mode: .doh, dohURL: "https://9.9.9.9/dns-query")
                        case .quad9DoT:
                            controller.setDNSUpstreamFromUI(mode: .dot, dotHost: "9.9.9.9", dotServerName: "dns.quad9.net")
                        case .cloudflareDoH:
                            controller.setDNSUpstreamFromUI(mode: .doh, dohURL: "https://1.1.1.1/dns-query")
                        }
                    }
                )
                .opacity(controller.extensionManager.dnsProxyEnabled ? 1.0 : 0.45)
                .disabled(!controller.extensionManager.dnsProxyEnabled)

                // Compact Blocklist Subscriptions bar inside Encrypted DNS
                HStack(spacing: 6) {
                    Image(systemName: "hand.raised.fill")
                        .font(.system(size: 10))
                        .foregroundStyle(.secondary)
                    Text(blocklistSummaryText)
                        .font(.system(size: 10.5))
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                    Spacer()
                    if controller.blocklistManager.isRefreshing {
                        ProgressView()
                            .controlSize(.small)
                            .scaleEffect(0.65)
                    }
                    Menu {
                        ForEach(controller.blocklistManager.subscriptions) { sub in
                            Toggle(
                                sub.domainCount > 0
                                    ? "\(sub.name) (\(formatCount(sub.domainCount)))"
                                    : sub.name,
                                isOn: Binding(
                                    get: { sub.enabled },
                                    set: { newVal in
                                        _ = try? controller.blocklistManager.setSubscriptionEnabled(id: sub.id, enabled: newVal)
                                    }
                                )
                            )
                        }
                        Divider()
                        Button("Refresh Blocklists Now") {
                            controller.blocklistManager.refreshEnabled(force: true)
                        }
                    } label: {
                        HStack(spacing: 3) {
                            Text("Blocklists")
                                .font(.system(size: 10.5, weight: .medium))
                            Image(systemName: "chevron.up.chevron.down")
                                .font(.system(size: 8.5, weight: .semibold))
                        }
                        .foregroundStyle(.secondary)
                        .padding(.horizontal, 7)
                        .padding(.vertical, 3)
                        .background(.primary.opacity(0.06), in: RoundedRectangle(cornerRadius: 5, style: .continuous))
                    }
                    .menuStyle(.button)
                    .buttonStyle(.plain)
                    .menuIndicator(.hidden)
                    .fixedSize()
                }
                .opacity(controller.extensionManager.dnsProxyEnabled ? 1.0 : 0.45)
                .disabled(!controller.extensionManager.dnsProxyEnabled)
            }
            .padding(.horizontal, 11)
            .padding(.vertical, 9)

            cardDivider

            // Row 3 (conditional): WireGuard VPN (auto-discovered from standard wg-quick dirs)
            if controller.wireGuardManager.isAvailable {
                VStack(alignment: .leading, spacing: 8) {
                    HStack(spacing: 10) {
                        statusDot(
                            active: controller.wireGuardManager.isConnected,
                            warning: controller.wireGuardManager.isBusy
                        )
                        VStack(alignment: .leading, spacing: 1) {
                            Text("WireGuard VPN")
                                .font(.system(size: 12, weight: .medium))
                            Text(vpnStatusText)
                                .font(.system(size: 10.5, design: .monospaced))
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                        }
                        Spacer()
                        if controller.wireGuardManager.isBusy {
                            ProgressView()
                                .controlSize(.small)
                                .scaleEffect(0.7)
                        }
                        Toggle("", isOn: Binding(
                            get: { controller.wireGuardManager.isConnected },
                            set: { controller.setVPNFromUI(enabled: $0) }
                        ))
                        .labelsHidden()
                        .toggleStyle(.switch)
                        .controlSize(.mini)
                        .disabled(controller.wireGuardManager.isBusy)
                    }

                    if controller.wireGuardManager.profiles.count > 1 {
                        FullWidthOptionalSegmentedControl(
                            items: controller.wireGuardManager.profiles,
                            selection: controller.wireGuardManager.profiles.first(where: {
                                $0.name == (controller.wireGuardManager.activeProfile ?? controller.wireGuardManager.selectedProfile)
                            }),
                            title: { $0.name },
                            onSelect: { profile in
                                controller.wireGuardManager.selectedProfile = profile.name
                                if controller.wireGuardManager.isConnected {
                                    controller.setVPNFromUI(enabled: true, profile: profile.name)
                                }
                            }
                        )
                        .disabled(controller.wireGuardManager.isBusy)
                    }
                }
                .padding(.horizontal, 11)
                .padding(.vertical, 9)

                cardDivider
            }

            // Row 4: Pine Agent SSE + Copy Pine Info
            HStack(spacing: 10) {
                statusDot(active: controller.sseClientCount > 0, warning: false)
                VStack(alignment: .leading, spacing: 1) {
                    Text("Pine Agent")
                        .font(.system(size: 12, weight: .medium))
                    Text(pineStatusText)
                        .font(.system(size: 10.5))
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Button {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(controller.pineSetupInstructions(), forType: .string)
                    copiedFeedback = true
                    DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) {
                        copiedFeedback = false
                    }
                } label: {
                    HStack(spacing: 4) {
                        Image(systemName: copiedFeedback ? "checkmark" : "doc.on.doc")
                            .font(.system(size: 10, weight: .semibold))
                        Text(copiedFeedback ? "Copied" : "Copy Pine Info")
                            .font(.system(size: 11, weight: .medium))
                    }
                    .foregroundStyle(copiedFeedback ? .green : .primary)
                    .padding(.horizontal, 8)
                    .padding(.vertical, 4)
                    .background(
                        (copiedFeedback ? Color.green : Color.primary).opacity(copyHovered ? 0.14 : 0.08),
                        in: RoundedRectangle(cornerRadius: 6, style: .continuous)
                    )
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .onHover { copyHovered = $0 }
            }
            .padding(.horizontal, 11)
            .padding(.vertical, 9)
        }
        .background(.primary.opacity(0.045), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .strokeBorder(.primary.opacity(0.08), lineWidth: 0.5)
        )
    }

    private var filterStatusText: String {
        if !controller.extensionManager.filterEnabled { return "Off" }
        return controller.stats.filterRunning ? "Active" : "Starting…"
    }

    private var blocklistSummaryText: String {
        if controller.blocklistManager.isRefreshing {
            return "Updating blocklists…"
        }
        let total = controller.blocklistManager.totalBlockedDomains + controller.config.dns.blocklist.count
        let enabledLists = controller.blocklistManager.subscriptions.filter(\.enabled).count
        if total == 0 {
            return enabledLists > 0 ? "\(enabledLists) lists pending sync" : "No blocklists active"
        }
        return "\(formatCount(total)) domains blocked"
    }

    private var vpnStatusText: String {
        if controller.wireGuardManager.isBusy {
            return controller.wireGuardManager.isConnected ? "Disconnecting…" : "Connecting…"
        }
        if let active = controller.wireGuardManager.activeProfile {
            return active
        }
        if let selected = controller.wireGuardManager.selectedProfile {
            return "Off · \(selected)"
        }
        return "Off"
    }

    private var pineStatusText: String {
        if controller.sseClientCount == 0 { return "Not connected" }
        if controller.sseClientCount == 1 { return "Connected (1 stream)" }
        return "Connected (\(controller.sseClientCount) streams)"
    }

    private var cardDivider: some View {
        Rectangle()
            .fill(.primary.opacity(0.07))
            .frame(height: 0.5)
            .padding(.leading, 28)
    }

    // MARK: - Stats Card

    private var statsCard: some View {
        HStack(spacing: 0) {
            statCell("Allowed", value: controller.stats.totalAllowed, accent: nil)
            statDivider
            statCell("Denied", value: controller.stats.totalDenied, accent: controller.stats.totalDenied > 0 ? .red : nil)
            statDivider
            statCell("DNS", value: controller.stats.totalDNSQueries, accent: nil)
            statDivider
            statCell("Rules", value: controller.rules.count, accent: nil)
        }
        .padding(.vertical, 8)
        .background(.primary.opacity(0.045), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .strokeBorder(.primary.opacity(0.08), lineWidth: 0.5)
        )
    }

    private var statDivider: some View {
        Rectangle()
            .fill(.primary.opacity(0.08))
            .frame(width: 0.5, height: 24)
    }

    private func statCell(_ title: String, value: Int, accent: Color?) -> some View {
        VStack(spacing: 2) {
            Text(formatCount(value))
                .font(.system(size: 13, weight: .semibold, design: .monospaced).monospacedDigit())
                .foregroundStyle(accent ?? .primary)
                .lineLimit(1)
            Text(title)
                .font(.system(size: 10))
                .foregroundStyle(.secondary)
                .lineLimit(1)
        }
        .frame(maxWidth: .infinity)
        .help("\(title): \(value)")
    }

    private func formatCount(_ value: Int) -> String {
        if value >= 1_000_000 {
            return String(format: "%.1fM", Double(value) / 1_000_000.0)
        }
        if value >= 10_000 {
            return String(format: "%.1fk", Double(value) / 1_000.0)
        }
        return "\(value)"
    }

    // MARK: - Footer

    private var footerSection: some View {
        HStack(spacing: 6) {
            FooterButton(title: "Config", systemImage: "folder") {
                NSWorkspace.shared.open(controller.ruleStore.configDirectory)
            }

            Menu {
                Toggle("Launch at Login", isOn: Binding(
                    get: { controller.launchAtLogin },
                    set: { controller.setLaunchAtLogin($0) }
                ))
                if controller.wireGuardManager.isAvailable {
                    Toggle("Auto-Connect VPN on Launch", isOn: Binding(
                        get: { controller.config.vpnAutoConnect },
                        set: { controller.setVPNAutoConnectFromUI($0) }
                    ))
                }
                Divider()
                Button(copiedTokenFeedback ? "Token Copied!" : "Copy Auth Token") {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(controller.ruleStore.bearerToken, forType: .string)
                    copiedTokenFeedback = true
                    DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) {
                        copiedTokenFeedback = false
                    }
                }
                Button("Open Config Folder") {
                    NSWorkspace.shared.open(controller.ruleStore.configDirectory)
                }
                Divider()
                Button("Reinstall System Extension") {
                    controller.extensionManager.activateSystemExtension()
                }
            } label: {
                HStack(spacing: 4) {
                    Image(systemName: "gearshape")
                        .font(.system(size: 11, weight: .medium))
                    Text("More")
                        .font(.system(size: 11, weight: .medium))
                }
                .foregroundStyle(.secondary)
                .padding(.horizontal, 8)
                .padding(.vertical, 5)
                .background(.primary.opacity(0.05), in: RoundedRectangle(cornerRadius: 6, style: .continuous))
            }
            .menuStyle(.button)
            .buttonStyle(.plain)
            .menuIndicator(.hidden)
            .fixedSize()

            Spacer()

            FooterButton(title: "Quit", systemImage: "power") {
                NSApplication.shared.terminate(nil)
            }
        }
    }

    // MARK: - Helpers

    private func statusBadge(title: String, color: Color) -> some View {
        HStack(spacing: 5) {
            Circle()
                .fill(color)
                .frame(width: 6, height: 6)
            Text(title)
                .font(.system(size: 11, weight: .semibold))
        }
        .padding(.horizontal, 8)
        .padding(.vertical, 3)
        .background(color.opacity(0.14), in: Capsule())
        .foregroundStyle(color)
    }

    private func statusDot(active: Bool, warning: Bool) -> some View {
        let color: Color = active ? .green : (warning ? .orange : .secondary.opacity(0.35))
        return Circle()
            .fill(color)
            .frame(width: 7, height: 7)
    }
}

// MARK: - Full-Width Segmented Controls

private struct FullWidthSegmentedControl<Item: Identifiable & Equatable>: View where Item.ID: Hashable {
    @Environment(\.colorScheme) private var colorScheme
    @State private var hoveredID: Item.ID?

    let items: [Item]
    @Binding var selection: Item.ID
    let title: (Item) -> String
    var tintForSelection: ((Item.ID) -> Color?) = { _ in nil }

    private var activeFill: Color {
        colorScheme == .dark ? Color.white.opacity(0.18) : Color.white
    }

    private var activeBorder: Color {
        colorScheme == .dark ? Color.white.opacity(0.14) : Color.black.opacity(0.08)
    }

    var body: some View {
        HStack(spacing: 2) {
            ForEach(items) { item in
                let isSelected = selection == item.id
                let isHovered = hoveredID == item.id
                let customTint = isSelected ? tintForSelection(item.id) : nil

                Button {
                    withAnimation(.snappy(duration: 0.16)) {
                        selection = item.id
                    }
                } label: {
                    Text(title(item))
                        .font(.system(size: 11.5, weight: isSelected ? .semibold : .regular))
                        .foregroundStyle(
                            isSelected
                                ? (customTint != nil ? Color.white : Color.primary)
                                : (isHovered ? Color.primary : Color.secondary)
                        )
                        .lineLimit(1)
                        .minimumScaleFactor(0.9)
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 5.5)
                        .background {
                            if isSelected {
                                RoundedRectangle(cornerRadius: 6, style: .continuous)
                                    .fill(customTint ?? activeFill)
                                    .shadow(color: .black.opacity(colorScheme == .dark ? 0.25 : 0.10), radius: 1.5, x: 0, y: 0.5)
                                    .overlay(
                                        RoundedRectangle(cornerRadius: 6, style: .continuous)
                                            .strokeBorder(customTint == nil ? activeBorder : .clear, lineWidth: 0.5)
                                    )
                            } else if isHovered {
                                RoundedRectangle(cornerRadius: 6, style: .continuous)
                                    .fill(.primary.opacity(0.05))
                            }
                        }
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .onHover { hovering in
                    hoveredID = hovering ? item.id : (hoveredID == item.id ? nil : hoveredID)
                }
            }
        }
        .padding(3)
        .background(.primary.opacity(0.065), in: RoundedRectangle(cornerRadius: 8.5, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 8.5, style: .continuous)
                .strokeBorder(.primary.opacity(0.08), lineWidth: 0.5)
        )
    }
}

private struct FullWidthOptionalSegmentedControl<Item: Identifiable & Equatable>: View where Item.ID: Hashable {
    @Environment(\.colorScheme) private var colorScheme
    @State private var hoveredID: Item.ID?

    let items: [Item]
    let selection: Item?
    let title: (Item) -> String
    let onSelect: (Item) -> Void

    private var activeFill: Color {
        colorScheme == .dark ? Color.white.opacity(0.18) : Color.white
    }

    private var activeBorder: Color {
        colorScheme == .dark ? Color.white.opacity(0.14) : Color.black.opacity(0.08)
    }

    var body: some View {
        HStack(spacing: 2) {
            ForEach(items) { item in
                let isSelected = selection == item
                let isHovered = hoveredID == item.id

                Button {
                    withAnimation(.snappy(duration: 0.16)) {
                        onSelect(item)
                    }
                } label: {
                    Text(title(item))
                        .font(.system(size: 10.5, weight: isSelected ? .semibold : .regular))
                        .foregroundStyle(isSelected || isHovered ? Color.primary : Color.secondary)
                        .lineLimit(1)
                        .minimumScaleFactor(0.9)
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 4.5)
                        .background {
                            if isSelected {
                                RoundedRectangle(cornerRadius: 5.5, style: .continuous)
                                    .fill(activeFill)
                                    .shadow(color: .black.opacity(colorScheme == .dark ? 0.22 : 0.08), radius: 1, x: 0, y: 0.5)
                                    .overlay(
                                        RoundedRectangle(cornerRadius: 5.5, style: .continuous)
                                            .strokeBorder(activeBorder, lineWidth: 0.5)
                                    )
                            } else if isHovered {
                                RoundedRectangle(cornerRadius: 5.5, style: .continuous)
                                    .fill(.primary.opacity(0.05))
                            }
                        }
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .onHover { hovering in
                    hoveredID = hovering ? item.id : (hoveredID == item.id ? nil : hoveredID)
                }
            }
        }
        .padding(2.5)
        .background(.primary.opacity(0.06), in: RoundedRectangle(cornerRadius: 7.5, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 7.5, style: .continuous)
                .strokeBorder(.primary.opacity(0.07), lineWidth: 0.5)
        )
    }
}

private struct PendingActionButton: View {
    let title: String
    let tint: Color?
    let action: () -> Void
    @State private var hovered = false

    var body: some View {
        Button(action: action) {
            Text(title)
                .font(.system(size: 11, weight: .medium))
                .foregroundStyle(tint ?? .primary)
                .frame(maxWidth: .infinity)
                .padding(.vertical, 4.5)
                .background(
                    (tint ?? .primary).opacity(hovered ? 0.18 : 0.10),
                    in: RoundedRectangle(cornerRadius: 6, style: .continuous)
                )
                .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .onHover { hovered = $0 }
    }
}

private struct FooterButton: View {
    let title: String
    let systemImage: String
    let action: () -> Void
    @State private var hovered = false

    var body: some View {
        Button(action: action) {
            HStack(spacing: 4) {
                Image(systemName: systemImage)
                    .font(.system(size: 11, weight: .medium))
                Text(title)
                    .font(.system(size: 11, weight: .medium))
            }
            .foregroundStyle(hovered ? .primary : .secondary)
            .padding(.horizontal, 8)
            .padding(.vertical, 5)
            .background(
                .primary.opacity(hovered ? 0.10 : 0.05),
                in: RoundedRectangle(cornerRadius: 6, style: .continuous)
            )
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .onHover { hovered = $0 }
    }
}
