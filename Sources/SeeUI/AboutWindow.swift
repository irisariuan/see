import SwiftUI
import AppKit
import SeeDecompiler
import SeeCore

/// See's own About window (replaces the stock panel): who we are, which version, and the
/// open-source work inside. Click the icon a few times.
@MainActor
public enum AboutWindow {
    private static var window: NSWindow?

    /// See's version string (`SeeVersion`), for the app target, which can't import SeeCore.
    public static var version: String { SeeVersion.string }

    /// `egg` opens it with the surprise already out (UI scripts and screenshots).
    public static func show(egg: Bool = false) {
        if let window, !egg {
            window.makeKeyAndOrderFront(nil)
            return
        }
        window?.close()
        let host = NSHostingController(rootView: AboutView(egg: egg))
        host.sceneBridgingOptions = []
        let w = NSWindow(contentViewController: host)
        w.styleMask = [.titled, .closable, .fullSizeContentView]
        w.titlebarAppearsTransparent = true
        w.titleVisibility = .hidden
        w.title = "About See"
        w.isMovableByWindowBackground = true
        w.isReleasedWhenClosed = false
        w.center()
        window = w
        w.makeKeyAndOrderFront(nil)
    }
}

struct AboutInfo {
    static var version: String { SeeVersion.string }

    /// One line for bug reports.
    static var report: String {
        let os = ProcessInfo.processInfo.operatingSystemVersion
        #if arch(arm64)
        let arch = "arm64"
        #else
        let arch = "x86_64"
        #endif
        return "See \(version) · macOS \(os.majorVersion).\(os.minorVersion).\(os.patchVersion) · \(arch)"
    }

    struct Component: Identifiable {
        var name: String
        var role: String
        var license: String
        var url: String
        var id: String { name }
    }

    static let components: [Component] = [
        .init(name: "Ghidra", role: "Decompiler and SLEIGH processor specifications (12.2)", license: "Apache-2.0", url: "https://github.com/NationalSecurityAgency/ghidra"),
        .init(name: "MCP Swift SDK", role: "Model Context Protocol server for agents", license: "Apache-2.0 / MIT", url: "https://github.com/modelcontextprotocol/swift-sdk"),
        .init(name: "EventSource", role: "Server-sent events for MCP", license: "MIT", url: "https://github.com/mattt/EventSource"),
        .init(name: "SwiftNIO", role: "Networking for the MCP and team servers", license: "Apache-2.0", url: "https://github.com/apple/swift-nio"),
        .init(name: "Swift Argument Parser", role: "The see command-line tool", license: "Apache-2.0", url: "https://github.com/apple/swift-argument-parser"),
        .init(name: "Swift Collections", role: "Data structures", license: "Apache-2.0", url: "https://github.com/apple/swift-collections"),
        .init(name: "Swift Atomics · Log · System", role: "Runtime support", license: "Apache-2.0", url: "https://github.com/apple"),
    ]
}

struct AboutView: View {
    @State private var taps = 0
    @State private var egg: Bool

    init(egg: Bool = false) { _egg = State(initialValue: egg) }
    @State private var wiggle = 0.0
    @State private var copied = false

    var body: some View {
        VStack(spacing: 0) {
            header
                .padding(.top, 36).padding(.bottom, 20)
            Divider()
            Group {
                if egg {
                    SelfDisassembly { withAnimation(.snappy) { egg = false; taps = 0 } }
                        .transition(.asymmetric(insertion: .push(from: .bottom), removal: .push(from: .top)))
                } else {
                    credits
                        .transition(.asymmetric(insertion: .push(from: .top), removal: .push(from: .bottom)))
                }
            }
            .frame(height: 300)
            .clipped()
            Divider()
            footer.padding(.horizontal, 20).padding(.vertical, 12)
        }
        .frame(width: 480)
        .background(Color(nsColor: .windowBackgroundColor))
    }

    private var header: some View {
        VStack(spacing: 6) {
            Image(nsImage: NSApp.applicationIconImage)
                .resizable()
                .frame(width: 104, height: 104)
                .rotationEffect(.degrees(wiggle))
                .rotation3DEffect(.degrees(egg ? 360 : 0), axis: (x: 0, y: 1, z: 0))
                .shadow(color: .black.opacity(0.25), radius: 10, y: 4)
                .onTapGesture(perform: tapIcon)
                .accessibilityLabel("See")
                .accessibilityAddTraits(.isButton)
            Text("See")
                .font(.system(size: 30, weight: .bold, design: .rounded))
            Text("A native disassembler and decompiler for macOS")
                .font(.callout)
                .foregroundStyle(.secondary)
            Text(AboutInfo.version)
                .font(.caption.monospacedDigit())
                .foregroundStyle(.tertiary)
                .textSelection(.enabled)
                .padding(.top, 2)
        }
    }

    private var credits: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 10) {
                Text("Built on open source")
                    .font(.headline)
                    .padding(.bottom, 2)
                ForEach(AboutInfo.components) { c in
                    HStack(alignment: .firstTextBaseline) {
                        VStack(alignment: .leading, spacing: 1) {
                            Link(c.name, destination: URL(string: c.url)!)
                                .font(.callout.weight(.medium))
                            Text(c.role).font(.caption).foregroundStyle(.secondary)
                        }
                        Spacer()
                        Text(c.license)
                            .font(.caption2.monospaced())
                            .foregroundStyle(.secondary)
                            .padding(.horizontal, 6).padding(.vertical, 2)
                            .background(.quaternary, in: Capsule())
                    }
                }
            }
            .padding(20)
        }
    }

    private var footer: some View {
        HStack {
            Text("Ghidra © National Security Agency, Apache License 2.0")
                .font(.caption2)
                .foregroundStyle(.tertiary)
                .lineLimit(2)
            Spacer()
            Button(copied ? "Copied" : "Copy Version Info") {
                NSPasteboard.general.clearContents()
                NSPasteboard.general.setString(AboutInfo.report, forType: .string)
                copied = true
                Task { try? await Task.sleep(for: .seconds(1.5)); copied = false }
            }
            .controlSize(.small)
        }
    }

    /// Seven clicks, like a build number: the icon wobbles harder on the way, then the window
    /// disassembles itself.
    private func tapIcon() {
        guard !egg else { return }
        taps += 1
        let strength = Double(min(taps, 6)) * 2.5
        withAnimation(.spring(response: 0.12, dampingFraction: 0.2)) { wiggle = taps.isMultiple(of: 2) ? strength : -strength }
        Task {
            try? await Task.sleep(for: .milliseconds(140))
            withAnimation(.spring(response: 0.3, dampingFraction: 0.5)) { wiggle = 0 }
        }
        if taps >= 7 {
            NSSound(named: "Pop")?.play()
            withAnimation(.spring(response: 0.6, dampingFraction: 0.8)) { egg = true }
        }
    }
}

/// The easter egg: the About window's own "function", disassembled line by line, then
/// decompiled. Tokens use the theme colours, like a real listing.
private struct SelfDisassembly: View {
    var onClose: () -> Void

    private static let listing: [(addr: String, bytes: String, mnemonic: String, operands: String, comment: String?)] = [
        ("100000a0c", "fd7bbfa9", "stp", "x29, x30, [sp, #-0x10]!", nil),
        ("100000a10", "fd030091", "mov", "x29, sp", nil),
        ("100000a14", "00000090", "adrp", "x0, l_str@PAGE", nil),
        ("100000a18", "00c01891", "add", "x0, x0, l_str@PAGEOFF", "; \"made with curiosity\""),
        ("100000a1c", "3f000094", "bl", "_puts", nil),
        ("100000a20", "e0030032", "mov", "w0, #0x5ee", "; see?"),
        ("100000a24", "fd7bc1a8", "ldp", "x29, x30, [sp], #0x10", nil),
        ("100000a28", "c0035fd6", "ret", "", nil),
    ]

    @State private var shown = 0
    @State private var decompiled = false

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack {
                Label("_about_see", systemImage: "f.cursive")
                    .font(.headline.monospaced())
                Spacer()
                Button("Back", systemImage: "chevron.up", action: onClose)
                    .labelStyle(.iconOnly)
                    .buttonStyle(.borderless)
                    .help("Back to the credits")
            }
            .padding(.horizontal, 20).padding(.top, 14).padding(.bottom, 8)

            VStack(alignment: .leading, spacing: 3) {
                ForEach(Array(Self.listing.prefix(shown).enumerated()), id: \.offset) { _, l in
                    HStack(spacing: 0) {
                        Text(l.addr).foregroundStyle(.secondary).frame(width: 82, alignment: .leading)
                        Text(l.bytes).foregroundStyle(.tertiary).frame(width: 72, alignment: .leading)
                        Text(l.mnemonic).foregroundStyle(Theme.color(.keyword)).frame(width: 44, alignment: .leading)
                        Text(l.operands).layoutPriority(1)
                        // Long comments truncate, as in the listing.
                        if let c = l.comment { Text("  " + c).foregroundStyle(Theme.color(.comment)).truncationMode(.tail) }
                    }
                    .lineLimit(1)
                    .transition(.move(edge: .leading).combined(with: .opacity))
                }
            }
            .font(.system(size: 11, design: .monospaced))
            .padding(.horizontal, 20)

            if decompiled {
                VStack(alignment: .leading, spacing: 2) {
                    (Text("int ").foregroundStyle(Theme.color(.type))
                     + Text("about_see").foregroundStyle(Theme.color(.function))
                     + Text("(void) {"))
                    (Text("    puts").foregroundStyle(Theme.color(.function))
                     + Text("(") + Text("\"made with curiosity\"").foregroundStyle(Theme.color(.constant)) + Text(");"))
                    (Text("    return ") + Text("0x5ee").foregroundStyle(Theme.color(.constant))
                     + Text(";") + Text("  // see?").foregroundStyle(Theme.color(.comment)))
                    Text("}")
                }
                .font(.system(size: 12, design: .monospaced))
                .padding(12)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(.quaternary.opacity(0.5), in: RoundedRectangle(cornerRadius: 8))
                .padding(.horizontal, 20).padding(.top, 12)
                .transition(.scale(scale: 0.96, anchor: .top).combined(with: .opacity))
            }
            Spacer(minLength: 0)
        }
        .task {
            for i in 1...Self.listing.count {
                try? await Task.sleep(for: .milliseconds(110))
                withAnimation(.snappy(duration: 0.18)) { shown = i }
            }
            try? await Task.sleep(for: .milliseconds(450))
            withAnimation(.spring(response: 0.4, dampingFraction: 0.8)) { decompiled = true }
        }
    }
}
