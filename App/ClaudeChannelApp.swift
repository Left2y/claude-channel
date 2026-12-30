import SwiftUI
import AppKit

@main
struct ClaudeChannelApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) var delegate

    init() {
        if CommandLine.arguments.contains("--selftest") {
            let r = ChannelStore.callSync(["checks", "--json"])
            if let rep = ChannelStore.decodeJSON(r.text, CheckReport.self, label: "CheckReport") {
                for it in rep.items {
                    print("[\(it.state)] \(securityCheckTitles[it.key] ?? it.title) — \(it.detail)")
                }
                if let error = rep.error { print(error) }
                exit(r.code == 0 && rep.passed ? 0 : 1)
            }
            print("checks decode FAILED:\n\(r.errorText)")
            exit(2)
        }
    }

    var body: some Scene {
        Window("Claude 专属通道", id: "main") {
            ContentView()
        }
        .windowResizability(.contentMinSize)
    }
}

final class AppDelegate: NSObject, NSApplicationDelegate {
    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.regular)
        NSApp.activate(ignoringOtherApps: true)
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.25) {
            guard let w = NSApp.windows.first else { return }
            var f = w.frame
            f.size = NSSize(width: 860, height: 660)
            w.setFrame(f, display: true)
            w.center()
            w.makeKeyAndOrderFront(nil)
        }
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        true
    }
}
