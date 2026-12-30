#if PROFILE_TEST
  import Darwin
  import Foundation

  enum LocalConfigTests {
    private static let key = "VPNProfiles.v1"
    private static let manager = FileManager.default
    private static let empty = Data("[]".utf8)

    static func run() throws {
      let target = URL(fileURLWithPath: manager.currentDirectoryPath).appending(path: "target")
      let root = target.appending(path: "config-test-" + UUID().uuidString)
      try manager.createDirectory(at: root, withIntermediateDirectories: false)
      defer { try? manager.removeItem(at: root) }
      var profile = VPNProfile()
      profile.gateway = "vpn.example.org:443"
      profile.username = "示例"
      profile.savePassword = true
      let original = try JSONEncoder().encode([profile])
      try migration(root.appending(path: "migration"), profile, original)
      try oldSchema(root.appending(path: "old"), original)
      try conflicts(root.appending(path: "windows"), original)
      try malformed(root.appending(path: "invalid"), profile, original)
      try permissions(root.appending(path: "permissions"), original)
      try fingerprints(root.appending(path: "fingerprints"))
      print("Local config migration, validation, file permissions and conflict tests passed.")
    }

    private static func fingerprints(_ dir: URL) throws {
      let file = dir.appending(path: "gateway-fingerprints.json")
      let config = dir.appending(path: "config.cfg")
      let gateway = "VPN.example.org:00443"
      let alias = "vpn.example.org:443"
      let other = "vpn.example.org:444"
      let seen = GatewayFingerprint(
        sha256: String(repeating: "01", count: 32), systemVerified: false)
      let known = GatewayFingerprint(sha256: seen.sha256, systemVerified: true)
      let renewed = GatewayFingerprint(
        sha256: String(repeating: "ab", count: 32), systemVerified: true)
      func openStore() -> LocalConfig {
        LocalConfig(directory: dir) { preconditionFailure("Unexpected preference access") }
      }
      let store = openStore()
      let first = try store.fingerprint(for: gateway)
      precondition(first == nil && !manager.fileExists(atPath: file.path))
      for bad in ["", "host", "a@host:443", "host:0", "host:65536", "127.0.0.1:443", "host:443/"] {
        rejected { _ = try store.fingerprint(for: bad) }
        rejected { try store.saveFingerprint(seen, for: bad, replacing: nil) }
      }
      for bad in ["", String(seen.sha256.dropLast()), String(repeating: "g", count: 64)] {
        let broken = GatewayFingerprint(sha256: bad, systemVerified: false)
        rejected { try store.saveFingerprint(broken, for: gateway, replacing: nil) }
      }
      try store.saveFingerprint(seen, for: gateway, replacing: first)
      let fileMode = try mode(file)
      let dirMode = try mode(dir)
      let names = try manager.contentsOfDirectory(atPath: dir.path)
      precondition(fileMode == 0o600 && dirMode == 0o700 && names == [file.lastPathComponent])
      let bytes = try Data(contentsOf: file)
      let json = try JSONSerialization.jsonObject(with: bytes) as! [String: [String: Any]]
      precondition(json.count == 1 && json.keys.first!.count == 64)
      precondition(Set(json.values.first!.keys) == ["sha256", "systemVerified"])
      precondition(!String(decoding: bytes, as: UTF8.self).contains("example.org"))

      let parallel = openStore()
      let saved = try parallel.fingerprint(for: alias)
      let absent = try parallel.fingerprint(for: other)
      precondition(saved == seen && absent == nil)
      let untouched = Data("unrelated config".utf8)
      try untouched.write(to: config)
      try store.saveFingerprint(known, for: gateway, replacing: seen)
      rejected { try parallel.saveFingerprint(renewed, for: alias, replacing: saved) }
      rejected { try parallel.saveFingerprint(seen, for: alias, replacing: nil) }
      rejected { try parallel.saveFingerprint(seen, for: alias, replacing: known) }
      try parallel.saveFingerprint(seen, for: other, replacing: absent)
      try store.saveFingerprint(renewed, for: gateway, replacing: known)
      rejected { try store.saveFingerprint(seen, for: gateway, replacing: renewed) }
      let actual = try openStore().fingerprint(for: alias)
      let separate = try store.fingerprint(for: other)
      let retained = try Data(contentsOf: config)
      precondition(actual == renewed && separate == seen && retained == untouched)

      func checkBlocked() {
        rejected { _ = try store.fingerprint(for: alias) }
        rejected { try store.saveFingerprint(known, for: gateway, replacing: renewed) }
      }
      let good = try Data(contentsOf: file)
      let lock = open(dir.path, O_DIRECTORY | O_RDONLY)
      precondition(lock >= 0 && flock(lock, LOCK_EX | LOCK_NB) == 0)
      checkBlocked()
      close(lock)
      precondition(chmod(file.path, 0o640) == 0)
      checkBlocked()
      precondition(chmod(file.path, 0o600) == 0)
      let text = String(decoding: good, as: UTF8.self)
      for bad in [
        Data("{".utf8), Data(repeating: 0, count: 1024 * 1024 + 1),
        Data(text.replacingOccurrences(of: seen.sha256, with: "invalid").utf8),
        Data(text.replacingOccurrences(of: "\"sha256\":", with: "\"extra\":0,\"sha256\":").utf8),
        Data(text.replacingOccurrences(of: "true", with: "false,\"systemVerified\":true").utf8),
      ] {
        try bad.write(to: file)
        checkBlocked()
        let after = try Data(contentsOf: file)
        precondition(after == bad)
      }
      try good.write(to: file)
      let target = dir.appending(path: "original")
      try manager.linkItem(at: file, to: target)
      checkBlocked()
      try manager.removeItem(at: file)
      try manager.createSymbolicLink(at: file, withDestinationURL: target)
      checkBlocked()
      let original = try Data(contentsOf: target)
      precondition(original == good)
    }

    private static func oldSchema(_ dir: URL, _ current: Data) throws {
      var old = try JSONSerialization.jsonObject(with: current) as! [[String: Any]]
      old[0]["serverVerification"] = nil
      old[0]["reviewImportedGateway"] = nil
      old[0]["requiresPin"] = true
      let source = try JSONSerialization.data(withJSONObject: old)
      let store = LocalConfig(directory: dir) { source }
      let migrated = try store.data(forKey: key)!
      var profile = try JSONDecoder().decode([VPNProfile].self, from: migrated)[0]
      precondition(profile.needsGatewayReview && profile.serverVerification == .system)
      let json = try String(contentsOf: dir.appending(path: "config.cfg"), encoding: .utf8)
      precondition(!json.contains("requiresPin") && json.contains("reviewImportedGateway"))
      profile.legacyVerifyServer = false
      profile.pin = String(repeating: "12", count: 32)
      try store.set(JSONEncoder().encode([profile]), forKey: key)
      let reloaded = LocalConfig(directory: dir) { preconditionFailure("Unexpected migration") }
      let data = try reloaded.data(forKey: key)!
      let pinned = try JSONDecoder().decode([VPNProfile].self, from: data)[0]
      precondition(pinned.serverVerification == .pinned && pinned.legacyVerifyServer == false)
      precondition(pinned == profile && !pinned.needsGatewayReview)
      let disabled = try pinned.usingVerification(.disabled, originalPin: pinned.pin)
      try reloaded.set(JSONEncoder().encode([disabled]), forKey: key)
      let disabledJSON = try String(contentsOf: dir.appending(path: "config.cfg"), encoding: .utf8)
      precondition(disabledJSON.contains("\"serverVerification\" : \"disabled\""))
      let reloadedDisabled = LocalConfig(directory: dir) {
        preconditionFailure("Unexpected migration")
      }
      let disabledData = try reloadedDisabled.data(forKey: key)!
      let decodedDisabled = try JSONDecoder().decode([VPNProfile].self, from: disabledData)[0]
      precondition(
        decodedDisabled == disabled && decodedDisabled.serverVerification == .disabled
          && decodedDisabled.pin.isEmpty && !decodedDisabled.needsGatewayReview)
    }

    private static func rejected(_ body: () throws -> Void) {
      do {
        try body()
        preconditionFailure("Expected local config operation to fail.")
      } catch {}
    }

    private static func mode(_ file: URL) throws -> Int {
      let attributes = try manager.attributesOfItem(atPath: file.path)
      return attributes[.posixPermissions] as? Int ?? -1
    }

    private static func migration(_ dir: URL, _ profile: VPNProfile, _ source: Data) throws {
      let file = dir.appending(path: "config.cfg")
      var calls = 0
      func openStore() -> LocalConfig {
        LocalConfig(directory: dir) {
          calls += 1
          return source
        }
      }
      let first = openStore()
      let imported = try first.data(forKey: key)!
      let decoded = try JSONDecoder().decode([VPNProfile].self, from: imported)
      let json = try String(contentsOf: file, encoding: .utf8)
      let fileMode = try mode(file)
      let dirMode = try mode(dir)
      precondition(decoded == [profile] && fileMode == 0o600 && dirMode == 0o700)
      precondition(json.contains("\"version\" : 1") && json.contains("\"profiles\" : ["))
      precondition(
        json.contains("示例") && !json.contains("\"password\"") && !json.contains("cookie"))
      _ = try openStore().data(forKey: key)
      try first.set(empty, forKey: key)
      let afterSave = try openStore().data(forKey: key)
      precondition(afterSave == empty && calls == 1)
      try manager.removeItem(at: file)
      let afterDelete = try openStore().data(forKey: key)
      precondition(afterDelete == nil && calls == 1)
    }

    private static func conflicts(_ dir: URL, _ original: Data) throws {
      let file = dir.appending(path: "config.cfg")
      let first = LocalConfig(directory: dir) { nil }
      let second = LocalConfig(directory: dir) { nil }
      let initial = try first.data(forKey: key)
      let parallel = try second.data(forKey: key)
      precondition(initial == nil && parallel == nil && !manager.fileExists(atPath: file.path))
      try first.set(original, forKey: key)
      rejected { try second.set(empty, forKey: key) }
      let third = LocalConfig(directory: dir) { nil }
      _ = try third.data(forKey: key)
      try first.set(empty, forKey: key)
      rejected { try third.set(original, forKey: key) }
      let external = Data("{\"profiles\":[],\"version\":1}".utf8)
      try external.write(to: file)
      rejected { try first.set(original, forKey: key) }
      let retained = try Data(contentsOf: file)
      let contents = try manager.contentsOfDirectory(atPath: dir.path)
      precondition(retained == external && contents == ["config.cfg"])
    }

    private static func malformed(_ dir: URL, _ profile: VPNProfile, _ original: Data) throws {
      let file = dir.appending(path: "config.cfg")
      let rows = try JSONSerialization.jsonObject(with: original) as! [[String: Any]]
      var cases = [
        try JSONEncoder().encode([VPNProfile()]), try JSONEncoder().encode([profile, profile]),
      ]
      for unknown in ["password", "privateKey", "cookie"] {
        var data = rows
        data[0][unknown] = "discard"
        cases.append(try JSONSerialization.data(withJSONObject: data))
      }
      for (method, pin) in [
        ("invalid", ""), ("pinned", ""), ("system", String(repeating: "ab", count: 32)),
        ("disabled", String(repeating: "ab", count: 32)),
      ] {
        var data = rows
        data[0]["serverVerification"] = method
        data[0]["pin"] = pin
        cases.append(try JSONSerialization.data(withJSONObject: data))
      }
      for bytes in cases {
        let store = LocalConfig(directory: dir) { bytes }
        rejected { _ = try store.data(forKey: key) }
        rejected { try store.set(original, forKey: key) }
        precondition(!manager.fileExists(atPath: file.path))
      }
      let clean = LocalConfig(directory: dir) { nil }
      _ = try clean.data(forKey: key)
      try clean.set(original, forKey: key)
      for bytes in [
        Data("{".utf8), Data("{\"version\":2,\"profiles\":[]}".utf8),
        Data("{\"version\":1,\"profiles\":[],\"secret\":true}".utf8),
        Data(repeating: 32, count: 1024 * 1024 + 1),
      ] {
        try bytes.write(to: file)
        let store = LocalConfig(directory: dir) { preconditionFailure("Unexpected fallback") }
        rejected { _ = try store.data(forKey: key) }
        rejected { try store.set(original, forKey: key) }
        let retained = try Data(contentsOf: file)
        precondition(retained == bytes)
      }
    }

    private static func permissions(_ dir: URL, _ original: Data) throws {
      let file = dir.appending(path: "config.cfg")
      let saved = dir.appending(path: "other")
      let store = LocalConfig(directory: dir) { nil }
      _ = try store.data(forKey: key)
      try store.set(original, forKey: key)
      let before = try Data(contentsOf: file)
      func checkBlocked(_ location: URL) {
        let blocked = LocalConfig(directory: location) { nil }
        rejected { _ = try blocked.data(forKey: key) }
        rejected { try blocked.set(empty, forKey: key) }
      }
      precondition(chmod(file.path, 0o660) == 0)
      checkBlocked(dir)
      precondition(chmod(file.path, 0o600) == 0 && chmod(dir.path, 0o770) == 0)
      checkBlocked(dir)
      precondition(chmod(dir.path, 0o700) == 0)
      try manager.linkItem(at: file, to: saved)
      checkBlocked(dir)
      try manager.removeItem(at: file)
      try manager.createSymbolicLink(at: file, withDestinationURL: saved)
      checkBlocked(dir)
      rejected { try store.set(empty, forKey: key) }
      let retained = try Data(contentsOf: saved)
      precondition(retained == before)
      try manager.removeItem(at: file)
      let link = dir.deletingLastPathComponent().appending(path: "linked")
      try manager.createSymbolicLink(at: link, withDestinationURL: dir)
      checkBlocked(link)
      checkBlocked(link.appending(path: "nested"))
    }
  }
#endif
