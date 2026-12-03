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

    /// A level 4 request has one way to allow, "Continue with Touch ID", held
    /// back like the others, which answers once: no session choice is offered.
    @Test func levelFourOffersOneHeldBackWayToAllow() async throws {
        let biometric = PromptInfo(
            runId: 3, request: prompt.request, secrets: [PromptSecret(name: "PROD_DB", level: 4, needsApproval: true)])
        var choices: [ApprovalChoice] = []
        let (held, heldHosting) = show(ApprovalView(prompt: biometric, guardDelay: .seconds(60)) { choices.append($0) })
        defer { held.close() }
        try await Task.sleep(for: .milliseconds(300))
        heldHosting.layoutSubtreeIfNeeded()
        #expect(sessionMenu(in: heldHosting) == nil)
        doubleClick(allowOnce(in: held), in: held)
        #expect(choices.isEmpty, "held back")

        let shown = Date()
        let (ready, _) = show(ApprovalView(prompt: biometric, guardDelay: .milliseconds(300)) { choices.append($0) })
        defer { ready.close() }
        try await eventually {
            click(allowOnce(in: ready), in: ready)
            return !choices.isEmpty
        }
        #expect(choices == [.once])
        #expect(Date().timeIntervalSince(shown) >= 0.3)
    }

    /// On the AWS sign-in panel, "Not Now" answers at once, as Deny does.
    @Test func signInAgainCanBeDeclinedAtOnce() async throws {
        let model = AppModel(presence: FixedPresence())
        var answers: [Bool] = []
        model.enqueueSignIn(id: UUID(), needed: signInNeeded) { answers.append($0) }
        let (panel, _) = show(
            AwsSignInAgainView(model: model, pending: model.pendingSignIns[0], guardDelay: .seconds(60)))
        defer { panel.close() }
        try await eventually {
            click(deny(in: panel), in: panel)
            return !answers.isEmpty
        }
        #expect(answers == [false])
    }

    /// "Sign In with AWS" is held back. It opens AWS's sign-in, so it is
    /// compared as drawn rather than clicked: only it looks different.
    @Test func signInAgainHoldsBackSigningIn() async throws {
        let model = AppModel(presence: FixedPresence())
        model.enqueueSignIn(id: UUID(), needed: signInNeeded) { _ in }
        let pending = model.pendingSignIns[0]
        let (held, heldView) = show(AwsSignInAgainView(model: model, pending: pending, guardDelay: .seconds(60)))
        let (ready, readyView) = show(AwsSignInAgainView(model: model, pending: pending, guardDelay: .zero))
        defer {
            held.close()
            ready.close()
        }
        try await Task.sleep(for: .milliseconds(300))
        let notNow = NSRect(x: 24, y: 22, width: 60, height: 14)
        let signIn = NSRect(x: heldView.bounds.width - 120, y: 22, width: 96, height: 14)
        let notNowSame = pixels(of: heldView, in: notNow) == pixels(of: readyView, in: notNow)
        let signInSame = pixels(of: heldView, in: signIn) == pixels(of: readyView, in: signIn)
        #expect(notNowSame, "Not Now is not held back")
        #expect(!signInSame, "Sign In with AWS is held back")
    }

    private var signInNeeded: AwsSignInNeededInfo {
        AwsSignInNeededInfo(
            runId: 2,
            request: RequestInfo(
                command: "aws s3 ls --profile mawaqit-production-ro", site: nil, fields: [],
                cwd: "/Users/amine/Sources/mayi", reason: "List the buckets", agent: "claude-code",
                session: "ppid:4821", host: "Mac", requester: "local", remote: false),
            name: "mawaqit", startUrl: "https://example.awsapps.com/start", region: "eu-west-1")
    }

    /// The colours of `rect`, in points from the bottom left, as `view` draws it.
    private func pixels(of view: NSView, in rect: NSRect) -> [NSColor?] {
        view.layoutSubtreeIfNeeded()
        guard let bitmap = view.bitmapImageRepForCachingDisplay(in: view.bounds) else { return [] }
        view.cacheDisplay(in: view.bounds, to: bitmap)
        let scale = CGFloat(bitmap.pixelsWide) / view.bounds.width
        return (Int(rect.minY * scale)..<Int(rect.maxY * scale)).flatMap { y in
            (Int(rect.minX * scale)..<Int(rect.maxX * scale)).map { x in
                bitmap.colorAt(x: x, y: bitmap.pixelsHigh - 1 - y)
            }
        }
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
