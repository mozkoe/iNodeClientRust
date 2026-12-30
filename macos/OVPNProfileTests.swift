#if PROFILE_TEST
  import Foundation

  @MainActor
  enum OVPNProfileTests {
    private static func reject(_ file: URL, _ expected: OVPNProfile.Failure) throws {
      do {
        _ = try OVPNProfile.inspect(file)
        preconditionFailure("Unsafe or malformed OpenVPN profile accepted")
      } catch let failure as OVPNProfile.Failure {
        precondition(failure == expected)
      }
    }

    static func run() throws {
      let manager = FileManager.default
      let dir = URL(fileURLWithPath: manager.currentDirectoryPath)
        .appending(path: "target/ovpn-test-\(UUID().uuidString)")
      try manager.createDirectory(at: dir, withIntermediateDirectories: false)
      defer { try? manager.removeItem(at: dir) }
      let file = dir.appending(path: "sample.OVPN")
      func fixture(_ content: String) throws {
        try Data(content.utf8).write(to: file)
      }

      let base =
        "client\ndev tun\nremote 127.0.0.1\nremote-cert-tls server\n<ca>\nfixture\n</ca>\nauth-user-pass\n"
      for proto in ["udp4", "tcp4-client", "tcp-client"] {
        let lines = [
          "client", "dev tun", "proto \(proto)", "remote 127.0.0.1 8443",
          "remote-cert-tls server", "verify-x509-name \"Example Server\" name",
          "tls-version-min 1.2", "data-ciphers AES-256-GCM:AES-128-GCM",
          "<ca>", "fixture", "</ca>", "<cert>", "fixture", "</cert>",
          "<key>", "remote not-a-gateway.invalid 443", "</key>",
        ]
        try fixture(lines.joined(separator: "\r\n"))
        let result = try OVPNProfile.inspect(file)
        precondition(result.remote == "127.0.0.1:8443" && result.remoteCount == 1)
        precondition(result.transport == (proto == "udp4" ? "UDP" : "TCP"))
        precondition(!result.requiresCredentials)
      }

      try fixture(
        """
        \u{feff}# fixture
        client
        dev tun
        remote-cert-tls server
        auth-user-pass
         ; another comment
        remote\t"vpn.example.org"  # default port follows
        remote 'other.example.org' 443 tcp-client
        port 1195
        proto udp ; preferred transport
        route 192.0.2.0 255.255.255.0
        <ca>
        fixture
        remote hidden.example.org
        </ca>
        """)
      let many = try OVPNProfile.inspect(file)
      precondition(
        many.remoteCount == 2 && many.remote == "vpn.example.org:1195" && many.transport == "UDP")
      precondition(many.requiresCredentials)
      try fixture(base)
      let defaults = try OVPNProfile.inspect(file)
      precondition(defaults.remote == "127.0.0.1:1194" && defaults.transport == "UDP")

      for directive in [
        "config other.ovpn", "--config \"other.ovpn\"", "script-security 2", "up example",
        "route-pre-down example", "plugin example", "management 127.0.0.1 5555",
        "management-external-key", "auth-user-pass credentials.txt", "askpass example",
        "http-proxy example.org 8080", "socks-proxy example.org", "log example",
        "setenv opt up example", "tls-verify example", "tls-crypt-v2-verify example",
        "key other.key", "ignore-unknown-option up", "provider example", "cd .",
        "<auth-user-pass>\nplaceholder\nplaceholder\n</auth-user-pass>", "ca ca.pem",
        "remote-cert-tls client", "verify-client-cert none", "peer-fingerprint AA:BB",
        "cipher none", "auth none", "data-ciphers AES-256-GCM:none", "<connection>",
        "rport 1195", "--rport 1195", "fragment 1300", "persist-remote-ip",
      ] {
        try fixture(base + directive)
        try reject(file, .unsafe)
      }
      for malformed in [
        "", "client", "client\nremote", base + "remote a.invalid 0", base + "port 65536",
        base + "remote 300.0.0.1", base + "remote x@y", base + "remote \"bad",
        base + "<ca>\n</cert>", base + "<key>\nfixture", base + "remote example\0.org",
        base + "<ca>\n</ca>extra\nup example\n</ca>", base + "verb 0\rup example",
      ] {
        try fixture(malformed)
        try reject(file, .invalid)
      }
      for unsupported in [
        "remote example.org", base + "proto tcp-server", base + "dev tap",
        base + "<cert>\nfixture\n</cert>", base + "<key>\nfixture\n</key>",
        base.replacingOccurrences(of: "client\n", with: ""),
        base.replacingOccurrences(of: "dev tun\n", with: ""),
        base.replacingOccurrences(of: "remote-cert-tls server\n", with: ""),
        base.replacingOccurrences(of: "auth-user-pass\n", with: ""),
        base.replacingOccurrences(of: "<ca>\nfixture\n</ca>\n", with: ""),
      ] {
        try fixture(unsupported)
        try reject(file, .unsupported)
      }
      for directive in [
        "redirect-gateway def1", "redirect-private", "route-ipv6 ::/0", "ifconfig-ipv6 ::1",
        "proto udp6", "remote 2001:db8::1 9443 tcp6-client", "route 0.0.0.0 0.0.0.0",
        "route 128.0.0.0 128.0.0.0", "route 192.0.2.0 255.0.255.0",
      ] {
        try fixture(base + directive)
        try reject(file, .routes)
      }
      try persistence(file, base)
      for ending in ["", "\n", "\r\n"] {
        let line = "#" + String(repeating: "x", count: 511 - ending.utf8.count)
        try fixture(base + line + ending)
        _ = try OVPNProfile.inspect(file)
        try fixture(base + line + "x" + ending)
        try reject(file, .invalid)
      }
      var limit = Data(base.utf8)
      limit.append(Data(repeating: 10, count: 256 * 1024 - limit.count))
      try limit.write(to: file)
      _ = try OVPNProfile.inspect(file)
      limit.append(10)
      try limit.write(to: file)
      try reject(file, .invalid)
      try fixture(base)
      let link = dir.appending(path: "link.ovpn")
      try manager.createSymbolicLink(at: link, withDestinationURL: file)
      try reject(link, .unsafe)
      let folder = dir.appending(path: "folder.ovpn")
      try manager.createDirectory(at: folder, withIntermediateDirectories: false)
      try reject(folder, .unsafe)
      try reject(file.deletingPathExtension().appendingPathExtension("txt"), .invalid)
      let hardLink = dir.appending(path: "duplicate.ovpn")
      try manager.linkItem(at: file, to: hardLink)
      try reject(hardLink, .unsafe)
      print("Offline OpenVPN preview, directive policy and file safety tests passed.")
    }

    private static func persistence(_ file: URL, _ base: String) throws {
      let suite = "ovpn-tests-" + UUID().uuidString
      let prefs = UserDefaults(suiteName: suite)!
      defer { prefs.removePersistentDomain(forName: suite) }
      let item = OpenVPN(defaults: prefs)
      precondition(!item.selected && item.reconnect && item.current == nil && item.name.isEmpty)
      var changes = 0
      item.changed = { changes += 1 }
      item.selectProtocol(true)
      item.selectProtocol(true)
      precondition(changes == 1)
      let marker = UUID().uuidString
      let cert = "<cert>\nfixture\n</cert>\n<key>\n\(marker)\n</key>\n"
      let original = base + cert
      try Data(original.utf8).write(to: file)
      let first = try item.prepareImport(file)
      precondition(item.current == nil && prefs.data(forKey: "OpenVPNProfiles.v1") == nil)
      precondition(first.request.config == original && first.request.password.isEmpty)
      first.releaseRequest()
      try item.commitImport(first)
      precondition(item.current?.requiresCredentials == true && item.name == "sample")
      precondition(item.profiles.count == 1)
      do {
        _ = try item.request()
        preconditionFailure()
      } catch OVPNProfile.Failure.credentials {}
      let user = UUID().uuidString
      let secret = UUID().uuidString
      item.username = user
      item.password = secret
      item.reconnect = false
      let check = try item.request(checkOnly: true, useDaemon: true)
      precondition(check.username.isEmpty && check.password.isEmpty && !check.useDaemon)
      let request = try item.request(useDaemon: true)
      precondition(
        request.username == user && request.password == secret && !request.reconnect
          && request.useDaemon)
      precondition(request.config == original && !String(reflecting: request).contains(secret))
      let domain = prefs.persistentDomain(forName: suite)!
      precondition(
        Set(domain.keys) == [
          "VPNProtocol", "OpenVPNProfiles.v1", "OpenVPNSelectedProfile.v1", "OpenVPNReconnect",
        ])
      let data = domain["OpenVPNProfiles.v1"] as! Data
      let savedEntries =
        try PropertyListSerialization.propertyList(from: data, format: nil) as! [[String: Any]]
      precondition(savedEntries.count == 1)
      let reference = savedEntries[0]
      precondition(Set(reference.keys) == ["id", "name", "path", "digest"])
      precondition(
        reference["path"] as? String == file.path && (reference["digest"] as? Data)?.count == 32
          && reference["name"] as? String == "sample")
      for value in [user, secret, marker, original] {
        precondition(data.range(of: Data(value.utf8)) == nil)
      }
      let restored = OpenVPN(defaults: prefs)
      precondition(
        !restored.reconnect && restored.selected && restored.current?.remote == "127.0.0.1:1194")
      precondition(
        restored.username.isEmpty && restored.password.isEmpty && restored.restoreError == nil)

      let replacement = file.deletingLastPathComponent().appending(path: "next.ovpn")
      let updated = original.replacingOccurrences(of: "127.0.0.1", with: "vpn.example")
      try Data(updated.utf8).write(to: replacement)
      let before = changes
      func unchanged() {
        precondition(changes == before && item.name == "sample" && item.restoreError == nil)
        precondition(item.username == user && item.password == secret)
        precondition(item.current?.remote == "127.0.0.1:1194")
        precondition(prefs.data(forKey: "OpenVPNProfiles.v1") == data)
      }
      func rejectCommit(_ candidate: OpenVPN.ImportCandidate) throws {
        do {
          try item.commitImport(candidate)
          preconditionFailure("Committed an expired or changed import")
        } catch OVPNProfile.Failure.changed {}
        precondition(candidate.request.config.isEmpty)
      }
      try rejectCommit(first)
      // The UI cancels the pending candidate for a failed or cancelled Core check.
      let cancelled = try item.prepareImport(replacement)
      precondition(cancelled.request.config == updated)
      precondition(cancelled.request.username.isEmpty && cancelled.request.password.isEmpty)
      unchanged()
      item.cancelImport(cancelled)
      try rejectCommit(cancelled)
      unchanged()
      let superseded = try item.prepareImport(replacement)
      let changed = try item.prepareImport(replacement)
      try rejectCommit(superseded)
      item.cancelImport(superseded)
      try Data((updated + "# replaced").utf8).write(to: replacement)
      try rejectCommit(changed)
      try Data(updated.utf8).write(to: replacement)
      try rejectCommit(changed)
      unchanged()
      let missing = try item.prepareImport(replacement)
      try FileManager.default.removeItem(at: replacement)
      try rejectCommit(missing)
      unchanged()
      try Data((updated + "rport 443\n").utf8).write(to: replacement)
      do {
        _ = try item.prepareImport(replacement)
        preconditionFailure("Prepared an unsupported profile")
      } catch OVPNProfile.Failure.unsafe {}
      unchanged()
      item.username = "another"
      precondition(item.password.isEmpty)
      item.password = secret
      let switched = try item.prepareImport(file)
      item.selectProtocol(false)
      try rejectCommit(switched)
      precondition(item.password.isEmpty && !OpenVPN(defaults: prefs).selected)
      item.selectProtocol(true)
      item.password = secret
      try Data((original + "# modified").utf8).write(to: file)
      do {
        _ = try item.request()
        preconditionFailure()
      } catch OVPNProfile.Failure.changed {}
      precondition(item.password.isEmpty && item.current == nil && item.restoreError != nil)
      try item.commitImport(item.prepareImport(file))
      try Data(original.utf8).write(to: file)
      let rejected = OpenVPN(defaults: prefs)
      precondition(rejected.current == nil && rejected.restoreError?.key == "ovpnData.changed")
      let certOnly = original.replacingOccurrences(of: "auth-user-pass\n", with: "")
      try Data(certOnly.utf8).write(to: file)
      item.password = secret
      let certificate = try item.prepareImport(file)
      precondition(item.password == secret)
      try item.commitImport(certificate)
      precondition(certificate.request.config.isEmpty)
      precondition(item.password.isEmpty && item.username.isEmpty)
      item.username = user
      item.password = secret
      let withoutCredentials = try item.request()
      precondition(withoutCredentials.username.isEmpty && withoutCredentials.password.isEmpty)
      let forgotten = try item.prepareImport(file)
      precondition(!item.useManual)
      item.setManual(true)
      precondition(item.requiresCredentials && item.password.isEmpty && item.username.isEmpty)
      item.password = UUID().uuidString
      item.setManual(false)
      precondition(!item.requiresCredentials && item.password.isEmpty && !item.useManual)
      item.forget()
      precondition(item.useManual && item.requiresCredentials)
      try rejectCommit(forgotten)
      precondition(
        item.current == nil && item.username.isEmpty && item.password.isEmpty && item.name.isEmpty)
      precondition(
        OpenVPN(defaults: prefs).current == nil && FileManager.default.fileExists(atPath: file.path)
      )

      // Multi-profile OpenVPN import, switching, renaming, and selective deletion.
      try Data(original.utf8).write(to: file)
      try Data(updated.utf8).write(to: replacement)
      try item.commitImport(item.prepareImport(file))
      let firstID = item.selectedProfileID!
      try item.commitImport(item.prepareImport(replacement))
      let secondID = item.selectedProfileID!
      precondition(firstID != secondID && item.profiles.count == 2)
      precondition(item.name == "next" && item.current?.remote == "vpn.example:1194")
      try item.renameProfile(id: firstID, name: "Office OVPN")
      try item.renameProfile(id: secondID, name: "Backup OVPN")
      try item.renameProfile(id: nil, name: "Custom Manual")
      do {
        try item.renameProfile(id: firstID, name: "   ")
        preconditionFailure("Empty OpenVPN profile name accepted")
      } catch let msg as AppMessage {
        precondition(msg.key == "profile.nameRequired")
      }
      item.selectProfile(id: firstID)
      precondition(item.name == "Office OVPN" && item.current?.remote == "127.0.0.1:1194")
      let reloadedMulti = OpenVPN(defaults: prefs)
      precondition(reloadedMulti.profiles.count == 2)
      precondition(reloadedMulti.selectedProfileID == firstID && !reloadedMulti.useManual)
      precondition(reloadedMulti.name == "Office OVPN" && reloadedMulti.manualTitle == "Custom Manual")
      reloadedMulti.forget(id: firstID)
      precondition(
        reloadedMulti.profiles.count == 1 && reloadedMulti.selectedProfileID == secondID
          && reloadedMulti.name == "Backup OVPN")

      // OpenVPN saved username & Keychain password isolation/cleanup tests.
      final class MockVault: ProfileVault {
        var entries: [UUID: (account: String, password: String)] = [:]
        func read(id: UUID, account: String) throws -> String {
          guard let item = entries[id], item.account == account else { return "" }
          return item.password
        }
        func write(id: UUID, account: String, password: String) throws {
          entries[id] = (account, password)
        }
        func delete(id: UUID) throws {
          entries.removeValue(forKey: id)
        }
      }
      let credSuite = "ovpn-cred-tests-" + UUID().uuidString
      let credPrefs = UserDefaults(suiteName: credSuite)!
      defer { credPrefs.removePersistentDomain(forName: credSuite) }
      let mockVault = MockVault()
      let withCreds = OpenVPN(defaults: credPrefs, vault: mockVault)
      try withCreds.commitImport(withCreds.prepareImport(file))
      let importedID = withCreds.selectedProfileID!
      let ovpnSecret = "ovpn-secret-" + UUID().uuidString
      withCreds.username = "alice"
      withCreds.password = ovpnSecret
      withCreds.saveUsername = true
      withCreds.savePassword = true
      try withCreds.saveCredentials()
      precondition(!withCreds.hasUnsavedCredentialChanges)
      // Password never enters UserDefaults.
      let rawStored = credPrefs.data(forKey: "OpenVPNProfiles.v1")!
      precondition(rawStored.range(of: Data(ovpnSecret.utf8)) == nil)
      let reloadedCreds = OpenVPN(defaults: credPrefs, vault: mockVault)
      precondition(
        reloadedCreds.username == "alice" && reloadedCreds.saveUsername
          && reloadedCreds.savePassword)
      let loadedSecret = try reloadedCreds.loadSavedPassword()
      precondition(loadedSecret == ovpnSecret)
      // Modifying the .ovpn file invalidates and deletes the stored Keychain entry.
      try Data((original + "# changed\n").utf8).write(to: file)
      try reloadedCreds.commitImport(reloadedCreds.prepareImport(file))
      precondition(!reloadedCreds.savePassword && mockVault.entries[importedID] == nil)
      // Re-saving and forgetting removes Keychain entry cleanly.
      reloadedCreds.username = "bob"
      reloadedCreds.password = ovpnSecret
      reloadedCreds.savePassword = true
      try reloadedCreds.saveCredentials()
      precondition(mockVault.entries[importedID] != nil)
      reloadedCreds.forget(id: importedID)
      precondition(mockVault.entries[importedID] == nil)
    }
  }
#endif
