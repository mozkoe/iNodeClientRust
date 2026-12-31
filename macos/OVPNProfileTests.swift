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
      precondition(
        defaults.remote == "127.0.0.1:1194" && defaults.transport == "UDP"
          && defaults.tlsVersionMin == nil)
      try fixture(base + "tls-version-min 1.2 or-highest\n")
      let withTLS = try OVPNProfile.inspect(file)
      precondition(withTLS.tlsVersionMin == "1.2")
      try fixture(base + "tls-version-min 1.0\n")
      let withTLS10 = try OVPNProfile.inspect(file)
      precondition(withTLS10.tlsVersionMin == "1.0")
      try fixture(base + "tls-version-min 9.9\n")
      try reject(file, .invalid)

      for directive in [
        "config other.ovpn", "--config \"other.ovpn\"", "script-security 2", "up example",
        "route-pre-down example", "plugin example", "management 127.0.0.1 5555",
        "management-external-key", "auth-user-pass credentials.txt", "askpass example",
        "http-proxy example.org 8080", "socks-proxy example.org", "log example",
        "setenv opt up example", "tls-verify example", "tls-crypt-v2-verify example",
        "key other.key", "ignore-unknown-option up", "provider example", "cd .",
        "<auth-user-pass>\nplaceholder\nplaceholder\n</auth-user-pass>", "ca ca.pem",
        "remote-cert-tls client", "ns-cert-type client", "verify-client-cert none",
        "peer-fingerprint AA:BB", "cipher none", "auth none", "data-ciphers AES-256-GCM:none",
        "comp-lzo yes", "compress lz4-v2", "allow-compression yes",
        "tls-cert-profile insecure", "<connection>\nup bad\n</connection>",
        "rport 1195", "--rport 1195", "fragment 1300",
      ] {
        try fixture(base + directive)
        try reject(file, .unsafe)
      }
      for malformed in [
        "", "client", "client\nremote", base + "remote a.invalid 0", base + "port 65536",
        base + "remote 300.0.0.1", base + "remote x@y", base + "remote \"bad",
        base + "<ca>\n</cert>", base + "<key>\nfixture", base + "remote example\0.org",
        base + "<ca>\n</ca>extra\nup example\n</ca>", base + "verb 0\rup example",
        base + "<connection>\nproto tcp-client\n</connection>",
      ] {
        try fixture(malformed)
        try reject(file, .invalid)
      }
      for unsupported in [
        "remote example.org", base + "proto tcp-server", base + "dev tap",
        base + "<cert>\nfixture\n</cert>", base + "<key>\nfixture\n</key>",
        base.replacingOccurrences(of: "client\n", with: ""),
        base.replacingOccurrences(of: "dev tun\n", with: ""),
        base.replacingOccurrences(of: "auth-user-pass\n", with: ""),
        base.replacingOccurrences(of: "<ca>\nfixture\n</ca>\n", with: ""),
      ] {
        try fixture(unsupported)
        try reject(file, .unsupported)
      }
      // Common real-world directives, legacy CA-only profiles, <connection>, OTP, and encrypted keys.
      try fixture(
        """
        client
        tls-client
        dev tun
        ns-cert-type server
        mute-replay-warnings
        persist-remote-ip
        block-outside-dns
        comp-lzo no
        compress stub-v2
        allow-compression no
        tls-cert-profile legacy
        dhcp-option DNS 10.0.0.53
        setenv CLIENT_CERT 0
        setenv opt block-outside-dns
        setenv UV_ID 0123456789abcdef0123456789abcdef
        setenv UV_NAME sample-node-01
        push-peer-info
        max-routes 1000
        static-challenge "Enter Google Authenticator OTP" 1
        auth-user-pass
        <connection>
        remote primary.example.org 443 tcp-client
        connect-timeout 15
        </connection>
        <connection>
        remote backup.example.org 1194 udp
        </connection>
        <ca>
        fixture
        </ca>
        <cert>
        fixture
        </cert>
        <key>
        -----BEGIN ENCRYPTED PRIVATE KEY-----
        fixture
        -----END ENCRYPTED PRIVATE KEY-----
        </key>
        <tls-crypt>
        fixture
        </tls-crypt>
        """)
      let rich = try OVPNProfile.inspect(file)
      precondition(
        rich.remote == "primary.example.org:443" && rich.transport == "TCP"
          && rich.remoteCount == 2 && rich.requiresCredentials && rich.hasClientCertificate
          && rich.requiresPrivateKeyPassword && rich.hasTLSControlKey
          && rich.staticChallengePrompt == "Enter Google Authenticator OTP")
      // Legacy profile without remote-cert-tls (CA-only) is accepted.
      try fixture(base.replacingOccurrences(of: "remote-cert-tls server\n", with: ""))
      _ = try OVPNProfile.inspect(file)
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
      let managedDir = file.deletingLastPathComponent().appending(
        path: "managed-ovpn-\(UUID().uuidString)")
      let item = OpenVPN(defaults: prefs, profilesDirectory: managedDir)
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
      let managedPath = item.currentItem!.path
      let managedURL = URL(fileURLWithPath: managedPath, isDirectory: false)
      precondition(
        managedPath != file.path
          && managedURL.deletingLastPathComponent().standardizedFileURL.path
            == managedDir.standardizedFileURL.path
          && managedURL.lastPathComponent == "sample.ovpn")
      let attrs = try FileManager.default.attributesOfItem(atPath: managedPath)
      precondition((attrs[.posixPermissions] as? NSNumber)?.intValue == 0o600)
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
          "VPNProtocol", "OpenVPNProfiles.v1", "OpenVPNSelectedProfile.v1",
        ])
      let data = domain["OpenVPNProfiles.v1"] as! Data
      let savedEntries =
        try PropertyListSerialization.propertyList(from: data, format: nil) as! [[String: Any]]
      precondition(savedEntries.count == 1)
      let reference = savedEntries[0]
      precondition(Set(reference.keys) == ["id", "name", "path", "digest", "reconnect"])
      precondition(
        reference["path"] as? String == managedPath && (reference["digest"] as? Data)?.count == 32
          && reference["name"] as? String == "sample" && reference["reconnect"] as? Bool == false)
      for value in [user, secret, marker, original] {
        precondition(data.range(of: Data(value.utf8)) == nil)
      }
      // Modifying or deleting the original external file does not affect the managed copy.
      try Data((original + "# external edit").utf8).write(to: file)
      let restored = OpenVPN(defaults: prefs, profilesDirectory: managedDir)
      precondition(
        !restored.reconnect && restored.selected && restored.current?.remote == "127.0.0.1:1194")
      precondition(
        restored.username.isEmpty && restored.password.isEmpty && restored.restoreError == nil)
      try Data(original.utf8).write(to: file)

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
      precondition(item.password.isEmpty && !OpenVPN(defaults: prefs, profilesDirectory: managedDir).selected)
      item.selectProtocol(true)
      item.password = secret
      // Editing the managed copy directly blocks connect until explicitly reloaded,
      // while keeping the profile entry available for one-click reload.
      try Data((original + "# edited in place\n").utf8).write(to: managedURL)
      do {
        _ = try item.request()
        preconditionFailure()
      } catch OVPNProfile.Failure.changed {}
      precondition(item.password.isEmpty && item.current != nil && item.restoreError != nil)
      // Reloading the managed copy updates its digest in place without creating a duplicate file.
      let countBeforeReload = item.profiles.count
      try item.commitImport(item.prepareImport(managedURL))
      precondition(item.profiles.count == countBeforeReload && item.currentItem?.path == managedPath)
      // A tampered managed copy is rejected on cold relaunch.
      try Data(original.utf8).write(to: managedURL)
      let rejected = OpenVPN(defaults: prefs, profilesDirectory: managedDir)
      precondition(rejected.current == nil && rejected.restoreError?.key == "ovpnData.changed")
      // Reload cert-only content into the managed copy.
      let certOnly = original.replacingOccurrences(of: "auth-user-pass\n", with: "")
      try Data(certOnly.utf8).write(to: managedURL)
      item.password = secret
      let certificate = try item.prepareImport(managedURL)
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
      // Forgetting removes the managed copy while keeping the original external file intact.
      precondition(
        !FileManager.default.fileExists(atPath: managedPath)
          && FileManager.default.fileExists(atPath: file.path))
      precondition(OpenVPN(defaults: prefs, profilesDirectory: managedDir).current == nil)

      // Multi-profile OpenVPN import (including same-filename deduplication), switching, renaming, and deletion.
      try Data(original.utf8).write(to: file)
      try Data(updated.utf8).write(to: replacement)
      try item.commitImport(item.prepareImport(file))
      let firstID = item.selectedProfileID!
      let firstManagedPath = item.currentItem!.path
      try item.commitImport(item.prepareImport(file))
      let duplicateID = item.selectedProfileID!
      let duplicateManagedPath = item.currentItem!.path
      precondition(
        duplicateID != firstID && duplicateManagedPath != firstManagedPath
          && URL(fileURLWithPath: duplicateManagedPath).lastPathComponent == "sample-2.ovpn")
      item.forget(id: duplicateID)
      precondition(
        !FileManager.default.fileExists(atPath: duplicateManagedPath)
          && FileManager.default.fileExists(atPath: firstManagedPath))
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
      let reloadedMulti = OpenVPN(defaults: prefs, profilesDirectory: managedDir)
      precondition(reloadedMulti.profiles.count == 2)
      precondition(reloadedMulti.selectedProfileID == firstID && !reloadedMulti.useManual)
      precondition(reloadedMulti.name == "Office OVPN" && reloadedMulti.manualTitle == "Custom Manual")
      reloadedMulti.forget(id: firstID)
      precondition(
        reloadedMulti.profiles.count == 1 && reloadedMulti.selectedProfileID == secondID
          && reloadedMulti.name == "Backup OVPN"
          && !FileManager.default.fileExists(atPath: firstManagedPath))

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
      let credManagedDir = file.deletingLastPathComponent().appending(
        path: "managed-cred-\(UUID().uuidString)")
      let mockVault = MockVault()
      let withCreds = OpenVPN(
        defaults: credPrefs, vault: mockVault, profilesDirectory: credManagedDir)
      try withCreds.commitImport(withCreds.prepareImport(file))
      let importedID = withCreds.selectedProfileID!
      let importedManagedURL = URL(fileURLWithPath: withCreds.currentItem!.path, isDirectory: false)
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
      let reloadedCreds = OpenVPN(
        defaults: credPrefs, vault: mockVault, profilesDirectory: credManagedDir)
      precondition(
        reloadedCreds.username == "alice" && reloadedCreds.saveUsername
          && reloadedCreds.savePassword)
      let loadedSecret = try reloadedCreds.loadSavedPassword()
      precondition(loadedSecret == ovpnSecret)
      // Manual OpenVPN defaults to TCP + auto TLS; explicit changes & per-profile options persist cleanly.
      precondition(reloadedCreds.manual.tcp && reloadedCreds.manual.tlsVersion == .auto)
      reloadedCreds.setManualTransport(tcp: false)
      reloadedCreds.setManualTLSVersion(.tls13)
      reloadedCreds.setManualAuthMethod(.certificateAndCredentials)
      var manualAdv = OpenVPNAdvancedOptions()
      manualAdv.connectTimeout = 60
      manualAdv.tlsCertProfile = .legacy
      manualAdv.enableLegacyAlgorithms = true
      manualAdv.proxy = OpenVPNProxyConfig(
        enabled: true, host: "192.0.2.10", port: "8080", username: "proxyuser")
      reloadedCreds.updateManualProtocolSettings(
        serverCertName: "vpn.corp.local",
        tlsControlMode: .tlsCrypt,
        tlsKeyDirection: .one,
        cipher: .aes256gcm,
        authDigest: .sha256,
        mtu: 1380,
        keepaliveInterval: 10,
        keepaliveTimeout: 60,
        advanced: manualAdv)
      // Imported profiles default to verifying their embedded CA / peer-fingerprint.
      let defaultImportedReq = try reloadedCreds.request(checkOnly: true)
      precondition(
        reloadedCreds.currentItem?.options.serverVerification == .caCertificate
          && defaultImportedReq.disableServerCertVerify == false)
      var importedAdv = OpenVPNAdvancedOptions.importedDefault
      importedAdv.protoOverride = .tcp
      importedAdv.connectTimeout = 30
      reloadedCreds.setImportedOptions(importedAdv, for: importedID)
      reloadedCreds.setReconnect(false, for: importedID)
      reloadedCreds.setReconnect(true, for: nil)
      let manualReloaded = OpenVPN(
        defaults: credPrefs, vault: mockVault, profilesDirectory: credManagedDir)
      precondition(
        !manualReloaded.manual.tcp && manualReloaded.manual.tlsVersion == .tls13
          && manualReloaded.manual.authMethod == .certificateAndCredentials
          && manualReloaded.manual.serverCertName == "vpn.corp.local"
          && manualReloaded.manual.tlsControlMode == .tlsCrypt
          && manualReloaded.manual.cipher == .aes256gcm
          && manualReloaded.manual.authDigest == .sha256
          && manualReloaded.manual.mtu == 1380
          && manualReloaded.manual.keepaliveInterval == 10
          && manualReloaded.manual.keepaliveTimeout == 60
          && manualReloaded.manual.advanced == manualAdv
          && manualReloaded.manualReconnect
          && manualReloaded.currentItem?.reconnect == false
          && manualReloaded.currentItem?.effectiveTransport == "TCP"
          && manualReloaded.currentItem?.options == importedAdv)
      // Switching imported profile verification mode clears and isolates the Keychain password.
      var disabledImported = importedAdv
      disabledImported.serverVerification = .disabled
      reloadedCreds.setImportedOptions(disabledImported, for: importedID)
      let disabledImportedReq = try reloadedCreds.request(checkOnly: true)
      precondition(
        !reloadedCreds.savePassword && mockVault.entries[importedID] == nil
          && disabledImportedReq.disableServerCertVerify == true)
      // Reloading a non-active imported profile with selectAfterImport: false preserves selection.
      reloadedCreds.setManual(true)
      try Data((original + "# changed\n").utf8).write(to: importedManagedURL)
      try reloadedCreds.commitImport(
        reloadedCreds.prepareImport(importedManagedURL, options: disabledImported),
        selectAfterImport: false)
      precondition(reloadedCreds.useManual)
      reloadedCreds.selectProfile(id: importedID)
      // Modifying & reloading the managed .ovpn file invalidates and deletes any stored Keychain entry.
      reloadedCreds.username = "bob"
      reloadedCreds.password = ovpnSecret
      reloadedCreds.savePassword = true
      try reloadedCreds.saveCredentials()
      precondition(mockVault.entries[importedID] != nil)
      try Data((original + "# changed-again\n").utf8).write(to: importedManagedURL)
      try reloadedCreds.commitImport(reloadedCreds.prepareImport(importedManagedURL))
      precondition(!reloadedCreds.savePassword && mockVault.entries[importedID] == nil)
      // Re-saving and forgetting removes both Keychain entry and managed file cleanly.
      reloadedCreds.username = "bob"
      reloadedCreds.password = ovpnSecret
      reloadedCreds.savePassword = true
      try reloadedCreds.saveCredentials()
      precondition(mockVault.entries[importedID] != nil)
      // Reveal target selects the existing .ovpn file, falls back to its directory, or returns nil.
      precondition(OpenVPN.revealTarget(forPath: importedManagedURL.path) == .file(importedManagedURL))
      let missingInDir = importedManagedURL.deletingLastPathComponent().appending(path: "removed.ovpn")
      precondition(
        OpenVPN.revealTarget(forPath: missingInDir.path)
          == .directory(importedManagedURL.deletingLastPathComponent()))
      precondition(OpenVPN.revealTarget(forPath: "/nonexistent-\(UUID().uuidString)/a.ovpn") == nil)
      precondition(OpenVPN.revealTarget(forPath: "relative/a.ovpn") == nil)
      reloadedCreds.forget(id: importedID)
      precondition(
        mockVault.entries[importedID] == nil
          && !FileManager.default.fileExists(atPath: importedManagedURL.path))
    }
  }
#endif
