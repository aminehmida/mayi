import Foundation
import Testing

@testable import MayiKit

/// A second device joining the Mac's vault and the two staying in sync, with
/// both ends driven through the same model the windows use.
@MainActor
@Suite(.serialized) struct DevicesTests {
    func model(_ dir: URL, _ name: String, keys: TestKeys, presence: Bool = true) throws -> AppModel {
        let model = AppModel(presence: FixedPresence(present: presence))
        try model.start(
            keys: keys,
            paths: MayiPaths(
                home: dir.appendingPathComponent(name), socket: dir.appendingPathComponent("\(name).sock").path,
                port: 0, advertise: ["127.0.0.1"]),
            deviceName: name)
        return model
    }

    @Test func addingADeviceNeedsTheOwner() async throws {
        let absent = try model(try scratch(), "mac", keys: TestKeys(), presence: false)
        #expect(await absent.startEnrolment() == "Adding a device needs you to confirm, with Touch ID or your password.")
        #expect(absent.enrolmentToken == nil)
    }

    @Test func aSecondDeviceJoinsAndStaysInSync() async throws {
        let dir = try scratch()
        let macKeys = TestKeys()
        let mac = try model(dir, "mac", keys: macKeys)
        #expect(mac.saveSecret(name: "L1", level: 1, values: ["value": "one"], allow: [], maxGrantSecs: 60) == nil)
        #expect(mac.saveSecret(name: "L4", level: 4, values: ["value": "four"], allow: [], maxGrantSecs: 60) == nil)
        #expect(mac.devices.map(\.name) == ["mac"])

        #expect(await mac.startEnrolment() == nil)
        let token = try #require(mac.enrolmentToken)
        #expect(token.hasPrefix("mayid1."))

        // The new device redeems the token off the main thread, as an app would.
        let phoneKeys = TestKeys()
        let phoneHome = dir.appendingPathComponent("phone")
        try FileManager.default.createDirectory(at: phoneHome, withIntermediateDirectories: true)
        let vaultPath = phoneHome.appendingPathComponent("vault.db").path
        try await Task.detached {
            try joinVault(vaultPath: vaultPath, deviceName: "phone", keys: phoneKeys, token: token)
        }.value
        #expect(macKeys.prompts == ["Add phone as a device of this vault"], "sharing the level 4 key asks the Mac's owner once")
        try await eventually { mac.lastDeviceAdded == "phone" }
        #expect(mac.enrolmentToken == nil)

        let phone = try model(dir, "phone", keys: phoneKeys)
        #expect(phone.secrets.map(\.name) == ["L1", "L4"])
        #expect(phone.devices.map(\.name) == ["mac", "phone"])

        // A change on the phone reaches the Mac without anyone asking twice.
        #expect(phone.saveSecret(name: "FROM_PHONE", level: 2, values: ["value": "p"], allow: [], maxGrantSecs: 60) == nil)
        try await eventually { mac.secrets.contains { $0.name == "FROM_PHONE" } }
        // And the Mac now knows where the phone is, so it can start a sync too.
        #expect(mac.saveSecret(name: "FROM_MAC", level: 1, values: ["value": "m"], allow: [], maxGrantSecs: 60) == nil)
        try await eventually { phone.secrets.contains { $0.name == "FROM_MAC" } }

        // The phone can serve its own requests for a level 4 secret written on the Mac.
        async let result = mayi(
            ["run", "-s", "L4", "-r", "on the phone", "--", "sh", "-c", "echo ${#L4}"],
            socket: dir.appendingPathComponent("phone.sock").path)
        try await eventually { phone.pending.count == 1 }
        phone.answer(phone.pending[0].id, .once)
        #expect(try await result.out == "4\n")
        #expect(phoneKeys.prompts.last == "Unlock L4 for the command you allowed")

        #expect(mac.removeDevice(id: phone.devices.first { $0.thisDevice }!.id) == nil)
        #expect(mac.devices.first { $0.name == "phone" }?.removed == true)
        #expect(mac.rotationAdvice == "Rotate these secrets, which phone could read: FROM_MAC, FROM_PHONE, L1, L4.")
    }

    /// The other way round: a new Mac shows a code in its setup window, and
    /// the device that has the vault adds it.
    @Test func aNewMacShowsACodeAndTheDeviceWithTheVaultAddsIt() async throws {
        let dir = try scratch()
        let phoneKeys = TestKeys()
        let phone = try model(dir, "phone", keys: phoneKeys)
        #expect(phone.saveSecret(name: "L1", level: 1, values: ["value": "one"], allow: [], maxGrantSecs: 60) == nil)
        #expect(phone.saveSecret(name: "L4", level: 4, values: ["value": "four"], allow: [], maxGrantSecs: 60) == nil)

        let macKeys = TestKeys()
        let macPaths = MayiPaths(
            home: dir.appendingPathComponent("mac"), socket: dir.appendingPathComponent("mac.sock").path, port: 0,
            advertise: ["127.0.0.1"])
        var outcome: Bool?
        let welcome = WelcomeModel(paths: macPaths, keys: macKeys, deviceName: "mac") { created in outcome = created }
        welcome.start()
        let code = try #require(welcome.code)
        #expect(code.hasPrefix("mayij1."))
        #expect(!FileManager.default.fileExists(atPath: macPaths.vault.path), "nothing is created before a choice")

        // A code from the new device is not an invitation, and the reverse.
        #expect(await phone.addDevice(code: "mayid1.AAAA") != nil)
        #expect(await phone.addDevice(code: code) == nil)
        try await eventually { outcome == false }
        #expect(phoneKeys.prompts == ["Add mac as a device of this vault"], "sharing level 4 keys asks the phone's owner")
        #expect(Set(phone.devices.map(\.name)) == ["mac", "phone"])

        let mac = AppModel(presence: FixedPresence())
        try mac.start(keys: macKeys, paths: macPaths, deviceName: "mac")
        #expect(mac.secrets.map(\.name) == ["L1", "L4"])
        #expect(!mac.vaultIsEmpty)
        async let result = mayi(
            ["run", "-s", "L4", "-r", "on the new Mac", "--", "sh", "-c", "echo ${#L4}"], socket: macPaths.socket)
        try await eventually { mac.pending.count == 1 }
        mac.answer(mac.pending[0].id, .once)
        #expect(try await result.out == "4\n")
    }

    @Test func anEmptyVaultCanBeSetAsideToJoinAnother() throws {
        let dir = try scratch()
        let mac = try model(dir, "mac", keys: TestKeys())
        #expect(mac.vaultIsEmpty)
        #expect(mac.setAsideEmptyVault() == nil)
        let files = try FileManager.default.contentsOfDirectory(atPath: dir.appendingPathComponent("mac").path)
        #expect(!files.contains("vault.db"))
        #expect(files.contains { $0.hasPrefix("set-aside-") && $0.hasSuffix("-vault.db") }, "\(files)")

        let full = try model(dir, "full", keys: TestKeys())
        #expect(full.saveSecret(name: "T", level: 1, values: ["value": "x"], allow: [], maxGrantSecs: 60) == nil)
        #expect(!full.vaultIsEmpty)
        #expect(full.setAsideEmptyVault() == "This vault holds secrets or other devices, so Mayi will not replace it.")
        #expect(FileManager.default.fileExists(atPath: dir.appendingPathComponent("full/vault.db").path))
    }

    /// Two devices that removed each other reconnect, and each keeps what
    /// only it had.
    @Test func devicesThatRemovedEachOtherReconnect() async throws {
        let dir = try scratch()
        let mac = try model(dir, "mac", keys: TestKeys())
        #expect(mac.saveSecret(name: "OLD", level: 1, values: ["value": "o"], allow: [], maxGrantSecs: 60) == nil)
        #expect(await mac.startEnrolment() == nil)
        let first = try #require(mac.enrolmentToken)
        let phoneKeys = TestKeys()
        let home = dir.appendingPathComponent("phone")
        try FileManager.default.createDirectory(at: home, withIntermediateDirectories: true)
        let path = home.appendingPathComponent("vault.db").path
        try await Task.detached { try joinVault(vaultPath: path, deviceName: "phone", keys: phoneKeys, token: first) }.value
        let phone = try model(dir, "phone", keys: phoneKeys)
        #expect(mac.removeDevice(id: try #require(phone.devices.first { $0.thisDevice }).id) == nil)
        #expect(phone.removeDevice(id: try #require(mac.devices.first { $0.thisDevice }).id) == nil)
        #expect(mac.saveSecret(name: "M", level: 4, values: ["value": "m"], allow: [], maxGrantSecs: 60) == nil)
        #expect(phone.saveSecret(name: "P", level: 4, values: ["value": "p"], allow: [], maxGrantSecs: 60) == nil)

        #expect(await mac.startEnrolment() == nil)
        #expect(await phone.prepareJoin(token: try #require(mac.enrolmentToken)) == nil)
        let join = try #require(phone.pendingJoin)
        #expect(join.sameVault())
        #expect(join.lines() == ["1 secret added to this device: M", "1 secret added to mac: P"])
        #expect(await phone.finishJoin() == nil)
        #expect(phone.pendingJoin == nil)
        #expect(phone.secrets.map(\.name) == ["M", "OLD", "P"])
        try await eventually { mac.secrets.map(\.name) == ["M", "OLD", "P"] }
        #expect(!phone.devices.contains { $0.removed } && !mac.devices.contains { $0.removed })
    }

    /// Another vault takes this one's place at the next start, with the
    /// secrets of both.
    @Test func joiningAnotherVaultBringsTheSecrets() async throws {
        let dir = try scratch()
        let mac = try model(dir, "mac", keys: TestKeys())
        #expect(mac.saveSecret(name: "T", level: 1, values: ["value": "a"], allow: [], maxGrantSecs: 60) == nil)
        let keys = TestKeys()
        let other = try model(dir, "other", keys: keys)
        #expect(other.saveSecret(name: "T", level: 1, values: ["value": "b"], allow: [], maxGrantSecs: 60) == nil)
        var restarted = false
        other.onRestart = { restarted = true }
        #expect(await mac.startEnrolment() == nil)
        #expect(await other.prepareJoin(token: try #require(mac.enrolmentToken)) == nil)
        #expect(other.pendingJoin?.sameVault() == false)
        #expect(await other.finishJoin() == nil)
        #expect(restarted)
        let paths = MayiPaths(
            home: dir.appendingPathComponent("other"), socket: dir.appendingPathComponent("again.sock").path, port: 0,
            advertise: ["127.0.0.1"])
        let again = AppModel(presence: FixedPresence())
        try again.start(keys: keys, paths: paths, deviceName: "other")
        #expect(again.secrets.map(\.name) == ["T", "T-other"])
        try await eventually { mac.secrets.map(\.name) == ["T", "T-other"] }
    }

    /// A Mac removed from its other devices still has a vault: it is set
    /// aside only once the owner confirms, and kept.
    @Test func aVaultInUseIsSetAsideOnlyByItsOwner() async throws {
        let dir = try scratch()
        let stranger = try model(dir, "stranger", keys: TestKeys(), presence: false)
        #expect(stranger.saveSecret(name: "T", level: 1, values: ["value": "x"], allow: [], maxGrantSecs: 60) == nil)
        #expect(await stranger.setAsideVault()?.contains("needs you to confirm") == true)
        #expect(FileManager.default.fileExists(atPath: dir.appendingPathComponent("stranger/vault.db").path))

        let owner = try model(dir, "owner", keys: TestKeys())
        #expect(owner.saveSecret(name: "T", level: 1, values: ["value": "x"], allow: [], maxGrantSecs: 60) == nil)
        #expect(await owner.setAsideVault() == nil)
        let files = try FileManager.default.contentsOfDirectory(atPath: dir.appendingPathComponent("owner").path)
        #expect(!files.contains("vault.db"))
        #expect(files.contains { $0.hasPrefix("set-aside-") && $0.hasSuffix("-vault.db") }, "\(files)")
        #expect(DevicesView.joinMessage(empty: false).contains("do not come along"))
    }

    /// Removing asks first, in words that fit: a removed recovery key keeps
    /// the vault key it was given, so it is not called harmless.
    @Test func removingADeviceOrTheRecoveryKeySaysWhatHappens() {
        let phone = DeviceInfo(
            id: "p", name: "Pixel", addresses: [], port: 0, removed: false, thisDevice: false, recovery: false,
            agentsAcl: nil)
        #expect(DevicesView.removeTitle(phone) == "Remove Pixel?")
        #expect(DevicesView.removeMessage(phone).contains("marked to be replaced"))
        let key = DeviceInfo(
            id: "r", name: "Recovery key", addresses: [], port: 0, removed: false, thisDevice: false, recovery: true,
            agentsAcl: nil)
        #expect(DevicesView.removeTitle(key) == "Remove the recovery key?")
        #expect(DevicesView.removeMessage(key).contains("it still opens the rest of the vault"))
    }

    @Test func aRecoveryKeyRestoresAMacWhoseKeysChanged() async throws {
        let dir = try scratch()
        let mac = try model(dir, "mac", keys: TestKeys())
        #expect(mac.saveSecret(name: "L4", level: 4, values: ["value": "four"], allow: [], maxGrantSecs: 60) == nil)
        #expect(await mac.createRecoveryKey() == nil)
        let key = try #require(mac.recoveryKey)
        #expect(key.hasPrefix("mayi-recovery1."))
        #expect(mac.devices.contains { $0.recovery })
        mac.forgetRecoveryKey()
        #expect(mac.recoveryKey == nil)

        // New fingerprints: the old biometric key is gone for good.
        let vaultPath = dir.appendingPathComponent("mac/vault.db").path
        let newKeys = TestKeys()
        #expect(throws: MayiError.self) {
            _ = try VaultDevice.open(vaultPath: vaultPath, deviceName: "mac", keys: newKeys, ui: SilentUi())
        }
        try recoverVault(vaultPath: vaultPath, deviceName: "mac", keys: newKeys, recoveryKey: key)
        let restored = try VaultDevice.open(
            vaultPath: vaultPath, deviceName: "mac", keys: newKeys, ui: SilentUi(answer: .once))
        try restored.serve(socketPath: dir.appendingPathComponent("r.sock").path)
        let result = try await mayi(
            ["run", "-s", "L4", "-r", "after recovery", "--", "sh", "-c", "echo ${#L4}"],
            socket: dir.appendingPathComponent("r.sock").path)
        #expect(result.out == "4\n")
    }
}
