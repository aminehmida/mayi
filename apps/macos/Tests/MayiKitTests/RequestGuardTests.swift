import AppKit
import SwiftUI
import Testing

@testable import MayiKit

/// A request that has only just appeared cannot be allowed: a click meant for
/// the prompt before it, or the second half of a double-click, would allow it
/// unread. Denying is never held back.
@MainActor
@Suite struct RequestGuardTests {
    let prompt = PromptInfo(
        runId: 1,
        request: RequestInfo(
            command: "gh pr list", site: nil, fields: [], cwd: "/Users/amine/Sources/mayi", reason: "List open PRs",
            agent: "claude-code", session: "ppid:4821", host: "Mac", requester: "local", remote: false),
        secrets: [PromptSecret(name: "GITHUB_TOKEN", level: 3, needsApproval: true)])

    @Test func justShownCannotBeAllowedButCanBeDenied() async throws {
        #expect(requestGuardDelay >= .milliseconds(700), "long enough to outlast a double-click")
        var choices: [ApprovalChoice] = []
        let (panel, hosting) = show(ApprovalView(prompt: prompt, guardDelay: .seconds(60)) { choices.append($0) })
        defer { panel.close() }
        try await eventually { sessionMenu(in: hosting) != nil }
        doubleClick(allowOnce(in: panel), in: panel)
        #expect(sessionMenu(in: hosting)?.isEnabled == false)
        click(deny(in: panel), in: panel)
        #expect(choices == [.deny])
    }

    @Test func allowedOnceTheDelayHasPassed() async throws {
        var choices: [ApprovalChoice] = []
        let shown = Date()
        let (panel, hosting) = show(ApprovalView(prompt: prompt, guardDelay: .milliseconds(300)) { choices.append($0) })
        defer { panel.close() }
        try await eventually {
            click(allowOnce(in: panel), in: panel)
            return !choices.isEmpty
        }
        #expect(choices == [.once])
        #expect(Date().timeIntervalSince(shown) >= 0.3)
        #expect(sessionMenu(in: hosting)?.isEnabled == true)
    }

    /// The next prompt, shown where the last one was, waits again from the
    /// start: its own identity keeps the last one's state from carrying over.
    @Test func nextPromptWaitsAgain() async throws {
        var choices: [ApprovalChoice] = []
        let (panel, hosting) = show(
            ApprovalView(prompt: prompt, guardDelay: .zero) { choices.append($0) }.id(UUID()))
        defer { panel.close() }
        try await eventually { sessionMenu(in: hosting)?.isEnabled == true }
        hosting.rootView = AnyView(
            ApprovalView(prompt: prompt, guardDelay: .seconds(60)) { choices.append($0) }.id(UUID()))
        try await eventually { sessionMenu(in: hosting)?.isEnabled == false }
        click(allowOnce(in: panel), in: panel)
        click(deny(in: panel), in: panel)
        #expect(choices == [.deny])
    }

    /// The AWS sign-in panel's controls wait too.
    @Test func guardedRequestWaits() async throws {
        let content = { Menu("Sign In") { Button("Now") {} } }
        let (held, heldView) = show(GuardedRequest(delay: .seconds(60), content: content))
        let (released, releasedView) = show(GuardedRequest(delay: .milliseconds(300), content: content))
        defer {
            held.close()
            released.close()
        }
        try await eventually {
            button("Sign In", in: heldView) != nil && button("Sign In", in: releasedView)?.isEnabled == true
        }
        #expect(button("Sign In", in: heldView)?.isEnabled == false)
    }

    /// The view in a panel made as the app makes its prompts.
    private func show<V: View>(_ view: V) -> (NSPanel, NSHostingView<AnyView>) {
        _ = NSApplication.shared
        let hosting = NSHostingView(rootView: AnyView(view))
        let panel = floatingPanel(titled: true)
        panel.contentView = hosting
        panel.setContentSize(hosting.fittingSize)
        panel.orderFrontRegardless()
        return (panel, hosting)
    }

    /// "Allow Once" and "Deny" end the bottom row, inside the 20-point padding.
    private func allowOnce(in panel: NSPanel) -> NSPoint {
        NSPoint(x: (panel.contentView?.bounds.width ?? 0) - 32, y: 28)
    }

    private func deny(in panel: NSPanel) -> NSPoint { NSPoint(x: 32, y: 28) }

    /// "Allow for This Session", the one allowing control AppKit draws.
    private func sessionMenu(in view: NSView) -> NSButton? { button("Allow for This Session", in: view) }

    private func button(_ title: String, in view: NSView) -> NSButton? {
        if let button = view as? NSButton, button.title == title { return button }
        return view.subviews.lazy.compactMap { button(title, in: $0) }.first
    }

    private func click(_ point: NSPoint, in window: NSWindow, count: Int = 1) {
        for type in [NSEvent.EventType.leftMouseDown, .leftMouseUp] {
            let event = NSEvent.mouseEvent(
                with: type, location: point, modifierFlags: [], timestamp: ProcessInfo.processInfo.systemUptime,
                windowNumber: window.windowNumber, context: nil, eventNumber: 0, clickCount: count, pressure: 1)!
            window.sendEvent(event)
        }
    }

    private func doubleClick(_ point: NSPoint, in window: NSWindow) {
        click(point, in: window)
        click(point, in: window, count: 2)
    }
}
