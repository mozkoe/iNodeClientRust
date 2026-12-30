#if PROFILE_TEST
  import AppKit
  import Foundation

  private final class TestPreferences: ProfilePreferences {
    var bytes: Data?
    var record: GatewayFingerprint?
    func fingerprint(for gateway: String) throws -> GatewayFingerprint? { record }
    func data(forKey key: String) -> Data? { bytes }
    func set(_ value: Any?, forKey key: String) { bytes = value as? Data }
  }

  private final class TestVault: ProfileVault {
    var entries: [UUID: (String, String)] = [:]
    var locked = false
    var reads = 0
    func read(id: UUID, account: String) throws -> String {
      reads += 1
      guard let pair = entries[id], pair.0 == account else { return "" }
      return pair.1
    }
    func write(id: UUID, account: String, password: String) throws {
      if locked { throw CocoaError(.fileWriteNoPermission) }
      entries[id] = (account, password)
    }
    func delete(id: UUID) throws {
      if locked { throw CocoaError(.fileWriteNoPermission) }
      entries[id] = nil
    }
  }

  @main
  @MainActor
  private struct ProfileTests {
    static func main() async throws {
      precondition(LanguageStore.shared.language == "en")
      LanguageStore.shared.select("zh-Hans")
      try LocalConfigTests.run()
      certificateChecks()
      connectionLogChecks()
      validation()
      try persistence()
      try verificationSettings()
      try savedProfiles()
      try rotatedVaultIdentity()
      LanguageStore.shared.select("en")
      try await ClientTests.run()
      print("Profile validation, mock vault isolation, deletion and saved settings passed.")
    }

    static func certificateChecks() {
      var profile = VPNProfile()
      precondition(profile.serverVerification == .disabled && profile.pin.isEmpty)
      profile.pin = String(repeating: "cd", count: 32)
      precondition(profile.serverVerification == .pinned)
      profile.pin = ""
      precondition(profile.serverVerification == .system)
      let disabledMode = try! profile.usingVerification(.disabled, originalPin: "")
      precondition(disabledMode.serverVerification == .disabled && disabledMode.pin.isEmpty)
      let dates = Engine.formatValidity("CERT_DATES 0 86400")
      precondition(dates?.contains("1970-01-01 至 1970-01-02") == true)
      for invalid in [
        "CERT_VALID", "CERT_DATES 10 1", "CERT_DATES 0 1 extra", "CERT_DATES -1 253402300800",
        "CERT_DATES x y",
      ] {
        precondition(Engine.formatValidity(invalid) == nil)
      }
      let observed = String(repeating: "ab", count: 32)
      let grouped = Array(repeating: "AB", count: 32).joined(separator: ":")
      let prior = String(repeating: "cd", count: 32)
      let event = "CERT_SHA256 " + observed
      precondition(Engine.parseFingerprint(event) == observed)
      precondition(Engine.parseFingerprint(event.uppercased()) == observed)
      for invalid in [
        observed, "CERT_SHA256 " + grouped, event + " ", " " + event, event + "\n",
        String(event.dropLast()), String(event.dropLast()) + "g", "CERT_SHA256  " + observed,
      ] {
        precondition(Engine.parseFingerprint(invalid) == nil)
      }

      profile.gateway = "vpn.example.org:8443"
      profile.username = "demo"
      profile.domain = "example"
      profile.savePassword = true
      profile.tls12Only = false
      profile.pin = prior
      let target = CertificateReview.Target(profile)
      let review = CertificateReview(
        target: target, observed: observed, dates: nil, failure: Engine.errors["TRUST"]!)
      precondition(!review.unchanged && target.priorPin == prior)
      for invalid in [
        "", " \n", prior, grouped + ":", String(observed.dropLast()), "a " + observed.dropFirst(2),
      ] {
        precondition(review.candidate(invalid) == nil)
      }
      guard let check = review.candidate(" \(grouped)\n") else { preconditionFailure() }
      precondition(check.id == profile.id && check.gateway == profile.gateway && !check.tls12Only)
      precondition(check.pin == observed && check.serverVerification == .pinned)
      precondition(check.username.isEmpty && check.domain.isEmpty && !check.savePassword)
      let same = CertificateReview(
        target: target, observed: prior, dates: nil, failure: Engine.errors["TRUST"]!)
      precondition(same.unchanged && same.candidate(prior) == nil)

      func result(_ current: VPNProfile, checked: Bool, returned: String?) -> String? {
        review.verifiedPin(input: grouped, checked: checked, returned: returned, current: current)
      }
      precondition(result(profile, checked: false, returned: observed) == nil)
      precondition(result(profile, checked: false, returned: nil) == nil)  // Cancelled
      precondition(result(profile, checked: true, returned: nil) == nil)
      precondition(result(profile, checked: true, returned: prior) == nil)
      precondition(
        review.verifiedPin(input: prior, checked: true, returned: observed, current: profile) == nil
      )
      for change in [
        { (p: inout VPNProfile) in p.id = UUID() }, { $0.gateway = "vpn.example.org:443" },
        { $0.tls12Only.toggle() }, { $0.pin = "" },
      ] {
        var changed = profile
        change(&changed)
        precondition(result(changed, checked: true, returned: observed) == nil)
      }
      precondition(result(profile, checked: true, returned: observed) == observed)
      precondition(profile.pin == prior)
      print("Certificate parsing, independent pin matching and recheck isolation passed.")
    }

    static func connectionLogChecks() {
      let user = "demo@example.invalid"
      var log = ConnectionLog(username: user)
      for event in [
        "DISCOVERING", "AUTHENTICATING", "HANDSHAKE", "CONFIGURING", "VPN_IPV4 192.0.2.3",
      ] {
        log.receive(event)
      }
      precondition(log.address == nil)
      log.receive("ONLINE")
      precondition(log.address == "192.0.2.3")
      precondition(log.entries.count == 7 && log.entries.last?.kind == .success)
      precondition(log.entries.last!.text.contains("连接时间"))
      precondition(log.entries[1].text == "查询成功。" && log.entries[3].text == "身份验证成功。")
      precondition(!log.entries.contains { $0.text.contains(user) })
      log.receive("RECONNECTING")
      precondition(log.entries.last!.text.contains("断联时间"))
      precondition(log.address == nil)
      log.receive("CONFIGURING")
      log.receive("VPN_IPV4 192.0.2.4")
      log.receive("ONLINE")
      precondition(
        log.address == "192.0.2.4" && log.entries.last!.text.contains("已恢复")
          && log.entries.last!.text.contains("连接时间"))
      log.receive("CLOSING")
      log.recordDisconnected()
      precondition(log.entries.last!.text.contains("断联时间"))
      precondition(log.address == nil)
      // Starting a second session preserves the previous session with a separator,
      // and starting a third session retains only the immediately preceding session.
      let second = ConnectionLog(username: user, previous: log.currentSessionEntries)
      precondition(
        second.entries.contains { $0.messageKey == "log.newSession" }
          && second.entries.contains { $0.text.contains("192.0.2.4") })
      var secondActive = second
      secondActive.receive("DISCOVERING")
      secondActive.receive("VPN_IPV4 192.0.2.5")
      secondActive.receive("ONLINE")
      let third = ConnectionLog(username: user, previous: secondActive.currentSessionEntries)
      precondition(
        !third.entries.contains { $0.text.contains("192.0.2.4") }
          && third.entries.contains { $0.text.contains("192.0.2.5") })
      let encoded = ConnectionLog.encodeEntries(secondActive.currentSessionEntries)!
      let decoded = ConnectionLog.decodeEntries(encoded)
      precondition(
        decoded.count == secondActive.currentSessionEntries.count
          && decoded.last?.text.contains("192.0.2.5") == true)
      let count = log.entries.count
      for input in [
        "CERT_SHA256 test", "VPN_IPV4 192.0.2.1 extra", "VPN_IPV4 999.0.1.1", "unknown",
      ] {
        log.receive(input)
      }
      precondition(log.entries.count == count)
      log.receive("ONLINE")
      precondition(log.address == nil)
      for _ in 0..<205 { log.receive("RECONNECTING") }
      precondition(log.entries.count == 200 && Set(log.entries.map(\.id)).count == 200)
      var probe = ConnectionLog(checkOnly: true)
      probe.receive("DISCOVERING")
      probe.receive("CERT_VALID")
      precondition(probe.entries.allSatisfy { $0.text.contains("证书") } && probe.address == nil)
      var unverifiedProbe = ConnectionLog(checkOnly: true)
      unverifiedProbe.receive("DISCOVERING")
      unverifiedProbe.receive("CERT_UNVERIFIED")
      precondition(
        unverifiedProbe.entries.count == 2
          && unverifiedProbe.entries.last?.kind == .progress
          && unverifiedProbe.entries.last?.text == L("log.certificateUnverified")
          && unverifiedProbe.address == nil)

      let privateBoard = NSPasteboard.withUniqueName()
      defer { privateBoard.releaseGlobally() }
      let error = Engine.errors["CERT_LIFETIME"]!.text
      precondition(CopyMessageButton.copy(error, to: privateBoard))
      precondition(!CopyMessageButton.copy("  ", to: privateBoard))
      precondition(privateBoard.string(forType: .string) == error)
      let exported = probe.plainText
      precondition(
        exported.split(separator: "\n").count == probe.entries.count
          && exported.contains(L("log.checkingCertificate"))
          && exported.contains(L("log.certificateValid"))
          && !log.plainText.contains(user))
      precondition(CopyMessageButton.copy(exported, to: privateBoard))
      precondition(privateBoard.string(forType: .string) == exported)
      print(
        "Connection events, address changes, bounded history and private clipboard copy passed.")
    }

    static func validation() {
      var profile = VPNProfile()
      precondition(
        profile.saveUsername && !profile.savePassword && profile.reconnect && profile.tls12Only)
      for address in [
        "", ":443", "a..b:443", "x/y:443", "vpn", "192.0.2.1:0", "300.0.0.1:443",
        "vpn:65536", "vpn:443\n", "vp n:443", "https://vpn:443", "u@vpn:443", "-vpn:1",
      ] {
        profile.gateway = address
        precondition(profile.validationError != nil)
      }
      profile.gateway = "vpn.example.org:8443"
      profile.pin = Array(repeating: "Ab", count: 32).joined(separator: ":")
      precondition(profile.validationError == nil)
      profile.pin += ":"
      precondition(profile.validationError != nil)
    }

    static func verificationSettings() throws {
      let prefs = TestPreferences()
      let vault = TestVault()
      let store = ProfileStore(preferences: prefs, vault: vault)
      var original = VPNProfile()
      original.gateway = "vpn.example.org:443"
      original.username = "demo"
      original.legacyVerifyServer = false
      original.reviewImportedGateway = true
      original.savePassword = true
      original.pin = Array(repeating: "AB", count: 32).joined(separator: ":")
      let secret = UUID().uuidString
      try store.save(original, password: secret)
      let stored = prefs.bytes
      let system = try original.usingVerification(.system, originalPin: original.pin)
      precondition(system.serverVerification == .system && system.pin.isEmpty)
      precondition(system.needsGatewayReview && system.legacyVerifyServer == false)
      let unavailable = try store.password(for: system)
      precondition(unavailable.isEmpty && vault.reads == 0)
      var draft = original
      for bad in ["", " \n", "12", String(repeating: "zz", count: 32)] {
        draft.pin = bad
        do {
          _ = try draft.usingVerification(.pinned, originalPin: original.pin)
          preconditionFailure("Missing or invalid fingerprint accepted")
        } catch let error as AppMessage {
          precondition(error.key == "settings.missingPin")
        }
      }
      draft.pin = String(repeating: "ab", count: 32)
      let unchanged = try draft.usingVerification(.pinned, originalPin: original.pin)
      let restored = try store.password(for: unchanged)
      precondition(unchanged == original && restored == secret && prefs.bytes == stored)
      draft.pin = " " + Array(repeating: "CD", count: 32).joined(separator: ":") + "\n"
      let changed = try draft.usingVerification(.pinned, originalPin: original.pin)
      precondition(changed.pin == String(repeating: "cd", count: 32))
      let isolated = try store.password(for: changed)
      precondition(isolated.isEmpty && vault.reads == 1 && prefs.bytes == stored)

      let disabled = try original.usingVerification(.disabled, originalPin: original.pin)
      precondition(
        disabled.serverVerification == .disabled && disabled.pin.isEmpty
          && !disabled.needsGatewayReview)
      let disabledTarget = disabled.verificationTarget()
      precondition(
        disabledTarget.serverVerification == .disabled && disabledTarget.pin.isEmpty
          && disabledTarget.username.isEmpty && disabledTarget.domain.isEmpty
          && !disabledTarget.savePassword && !disabledTarget.reconnect)
      var keptDisabled = disabled
      keptDisabled.pin = ""
      precondition(keptDisabled.serverVerification == .disabled)
      let disabledReads = vault.reads
      let disabledUnavailable = try store.password(for: disabled)
      precondition(disabledUnavailable.isEmpty && vault.reads == disabledReads)
      do {
        try store.save(
          disabled, password: secret, confirmedSystemLeaf: String(repeating: "ab", count: 32))
        preconditionFailure("Disabled verification accepted a confirmed system leaf")
      } catch let error as AppMessage {
        precondition(error.key == "cert.changedDuringCheck")
      }
      let disabledSecret = UUID().uuidString
      try store.save(disabled, password: disabledSecret)
      let disabledLoaded = try store.password(for: disabled)
      precondition(disabledLoaded == disabledSecret)
      let backToSystem = try disabled.usingVerification(.system, originalPin: "")
      precondition(backToSystem.serverVerification == .system && backToSystem.needsGatewayReview)
      let systemIsolated = try store.password(for: backToSystem)
      precondition(systemIsolated.isEmpty)
      print("Verification choices, draft isolation and legacy Keychain identity passed.")
    }

    static func persistence() throws {
      let preferences = TestPreferences()
      let vault = TestVault()
      let store = ProfileStore(preferences: preferences, vault: vault)
      var first = VPNProfile()
      first.gateway = "192.0.2.5:443"
      first.username = "café"
      first.domain = "main"
      first.savePassword = true
      let example = UUID().uuidString
      try store.save(first, password: example)
      let json = String(decoding: preferences.bytes!, as: UTF8.self)
      precondition(!json.contains(example))
      let reloaded = ProfileStore(preferences: preferences, vault: vault)
      precondition(reloaded.profiles == [first])
      let original = try reloaded.password(for: first)
      precondition(original == example)
      let reads = vault.reads
      for (field, value) in [
        (\VPNProfile.username, "other"), (\.username, "cafe\u{301}"),
        (\.gateway, "192.0.2.6:443"), (\.domain, "other"),
        (\.pin, String(repeating: "a", count: 64)),
      ] {
        var changed = first
        changed[keyPath: field] = value
        let result = try store.password(for: changed)
        precondition(result.isEmpty)
        do {
          try store.save(changed, password: "")
          preconditionFailure()
        } catch {}
      }
      precondition(vault.reads == reads)
      var second = first
      second.id = UUID()
      second.username = "second"
      try store.save(second, password: UUID().uuidString)
      precondition(store.profiles.count == 2 && vault.entries.count == 2)
      var edited = first
      edited.domain = "other"
      vault.locked = true
      do {
        try store.save(edited, password: UUID().uuidString)
        preconditionFailure()
      } catch {}
      do {
        try store.remove(first)
        preconditionFailure()
      } catch {}
      precondition(store.profiles == [first, second])
      let rollback = try JSONDecoder().decode([VPNProfile].self, from: preferences.bytes!)
      precondition(rollback == [first, second])
      vault.locked = false
      try store.save(edited, password: UUID().uuidString)
      let old = try store.password(for: first)
      precondition(old.isEmpty)
      edited.saveUsername = false
      try store.save(edited, password: example)
      precondition(store.profiles[0].username.isEmpty && !store.profiles[0].savePassword)
      precondition(vault.entries[first.id] == nil)
      try store.remove(second)
      precondition(store.profiles.count == 1 && vault.entries.isEmpty)
    }

    static func rotatedVaultIdentity() throws {
      let preferences = TestPreferences()
      let vault = TestVault()
      let store = ProfileStore(preferences: preferences, vault: vault)
      var profile = VPNProfile()
      profile.gateway = "vpn.example.org:443"
      profile.username = "one"
      profile.savePassword = true
      profile = try profile.usingVerification(.system, originalPin: "")
      let first = String(repeating: "ab", count: 32)
      let second = String(repeating: "cd", count: 32)
      let value = UUID().uuidString
      try store.save(profile, password: value)
      preferences.record = GatewayFingerprint(sha256: first, systemVerified: false)
      let unchanged = try store.password(for: profile)
      precondition(unchanged == value)
      preferences.record = GatewayFingerprint(sha256: first, systemVerified: true)
      let stale = try store.password(for: profile)
      precondition(stale.isEmpty)
      try store.save(profile, password: value, confirmedSystemLeaf: first)
      var other = profile
      other.id = UUID()
      other.username = "two"
      try store.save(other, password: value, confirmedSystemLeaf: first)
      let fresh = try store.password(for: profile)
      precondition(fresh == value)
      preferences.record = GatewayFingerprint(sha256: second, systemVerified: true)
      let reloaded = ProfileStore(preferences: preferences, vault: vault)
      for p in [profile, other] {
        let password = try reloaded.password(for: p)
        precondition(password.isEmpty)
      }
      do {
        try reloaded.save(profile, password: value, confirmedSystemLeaf: first)
        preconditionFailure("Stale login replaced a rotated credential")
      } catch let error as AppMessage { precondition(error.key == "cert.changedDuringCheck") }
      try reloaded.save(profile, password: value, confirmedSystemLeaf: second)
      let active = try reloaded.password(for: profile)
      precondition(active == value)
      print("System fingerprint rotation isolates saved accounts across relaunches.")
    }

    static func savedProfiles() throws {
      let preferences = TestPreferences()
      let vault = TestVault()
      var unconfirmed = VPNProfile()
      unconfirmed.gateway = "vpn.example.org:443"
      unconfirmed.reviewImportedGateway = true
      unconfirmed = try unconfirmed.usingVerification(.system, originalPin: "")
      var pinned = unconfirmed
      pinned.id = UUID()
      pinned.legacyVerifyServer = false
      pinned.pin = String(repeating: "ab", count: 32)
      let bytes = try JSONEncoder().encode([unconfirmed, pinned])
      preferences.bytes = bytes
      let store = ProfileStore(preferences: preferences, vault: vault)
      precondition(store.loadFailure == nil && store.profiles == [unconfirmed, pinned])
      precondition(store.profiles[0].needsGatewayReview && !store.profiles[1].needsGatewayReview)
      precondition(preferences.bytes == bytes && vault.reads == 0 && vault.entries.isEmpty)
    }
  }
#endif
