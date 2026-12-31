#if PROFILE_TEST
  import Foundation

  @MainActor
  enum ManualOpenVPNTests {
    private static func certificate(in directory: URL, isCA: Bool) throws -> Data {
      let config = directory.appending(path: "fixture.cnf")
      let settings = """
        [req]
        distinguished_name=dn
        [dn]
        [extensions]
        basicConstraints=critical,CA:\(isCA ? "TRUE" : "FALSE")
        keyUsage=critical,\(isCA ? "keyCertSign,cRLSign" : "digitalSignature")
        """
      try Data(settings.utf8).write(to: config)
      let process = Process()
      process.executableURL = URL(fileURLWithPath: "/usr/bin/openssl")
      process.currentDirectoryURL = directory
      process.environment = ["HOME": directory.path, "OPENSSL_CONF": config.path]
      process.arguments = [
        "req", "-new", "-x509", "-nodes", "-newkey", "rsa:2048", "-sha256", "-days", "1",
        "-subj", "/CN=Manual OpenVPN Test", "-config", config.path, "-extensions", "extensions",
        "-keyout", "/dev/null", "-outform", "DER",
      ]
      let output = Pipe()
      process.standardInput = FileHandle.nullDevice
      process.standardError = FileHandle.nullDevice
      process.standardOutput = output
      try process.run()
      let data = output.fileHandleForReading.readDataToEndOfFile()
      process.waitUntilExit()
      precondition(process.terminationStatus == 0 && !data.isEmpty)
      return data
    }

    private static func rejected<T>(_ key: String, _ operation: () throws -> T) throws {
      do {
        _ = try operation()
        preconditionFailure("Expected \(key)")
      } catch let error as AppMessage {
        precondition(error.key == key)
      }
    }

    static func run() throws {
      let files = FileManager.default
      let dir = URL(fileURLWithPath: files.currentDirectoryPath)
        .appending(path: "target/manual-openvpn-\(UUID().uuidString)")
      try files.createDirectory(at: dir, withIntermediateDirectories: false)
      defer { try? files.removeItem(at: dir) }
      var vpn = ManualOpenVPN()
      precondition(
        vpn.tcp && vpn.tlsVersion == .auto && vpn.advanced.serverVerification == .disabled)
      let user = UUID().uuidString
      let pass = UUID().uuidString
      vpn.gateway = "vpn.example.org:1194"
      // Default mode (.disabled) works without a CA certificate and sets disableServerCertVerify.
      let disabledReq = try vpn.request(username: user, password: pass, reconnect: true)
      precondition(
        disabledReq.disableServerCertVerify && !disabledReq.config.contains("<ca>")
          && !disabledReq.config.contains("remote-cert-tls"))
      // Fingerprint mode validates SHA-256 and emits peer-fingerprint without a CA.
      vpn.advanced.serverVerification = .fingerprint
      try rejected("settings.missingPin") {
        try vpn.request(username: user, password: pass, reconnect: true)
      }
      vpn.advanced.serverFingerprint = String(repeating: "ab", count: 32)
      let fpReq = try vpn.request(username: user, password: pass, reconnect: true)
      precondition(
        !fpReq.disableServerCertVerify
          && fpReq.config.contains(
            "peer-fingerprint " + Array(repeating: "AB", count: 32).joined(separator: ":")))
      // CA mode requires a valid CA certificate.
      vpn.advanced.serverVerification = .caCertificate
      try rejected("manual.caRequired") {
        try vpn.request(username: user, password: pass, reconnect: true, checkOnly: true)
      }
      let der = try certificate(in: dir, isCA: true)
      let leaf = try certificate(in: dir, isCA: false)
      let ca = """
        -----BEGIN CERTIFICATE-----
        \(der.base64EncodedString(options: [.lineLength64Characters, .endLineWithLineFeed]))
        -----END CERTIFICATE-----
        """
      let pem = Data(ca.replacingOccurrences(of: "\n", with: "\r\n").utf8)
      let profile = dir.appending(path: "generated.ovpn")
      for ext in ["pem", "CRT", "cer", "der"] {
        let file = dir.appending(path: "root.\(ext)")
        try (ext == "pem" || ext == "CRT" ? pem : der).write(to: file)
        try vpn.selectCA(file)
        precondition(vpn.caName == file.lastPathComponent)
        try files.removeItem(at: file)
        for tcp in [false, true] {
          vpn.tcp = tcp
          let request = try vpn.request(
            username: user, password: pass, reconnect: tcp, useDaemon: true)
          let check = try vpn.request(
            username: user, password: pass, reconnect: false, checkOnly: true, useDaemon: true)
          precondition(check.username.isEmpty && check.password.isEmpty && !check.useDaemon)
          precondition(
            request.username == user && request.password == pass && request.reconnect == tcp
              && request.useDaemon)
          precondition(request.config == check.config && request.config.contains(ca))
          precondition(!request.config.contains(user) && !request.config.contains(pass))
          let lines = request.config.split(separator: "\n")
          precondition(lines.contains("remote-cert-tls server"))
          precondition(!lines.contains(where: { $0.hasPrefix("verify-x509-name ") }))
          precondition(
            !lines.contains(where: { $0.hasPrefix("tls-version-min ") })
              && lines.contains("auth-user-pass"))
          try Data(request.config.utf8).write(to: profile)
          let parsed = try OVPNProfile.inspect(profile)
          precondition(parsed.remote == vpn.gateway && parsed.remoteCount == 1)
          precondition(
            parsed.requiresCredentials && parsed.transport == (tcp ? "TCP" : "UDP")
              && parsed.tlsVersionMin == nil)
        }
      }

      for invalid in [
        "", "vpn.example.org", "vpn.example.org:0", "vpn.example.org:65536", "x:1\nup x",
        "x\nremote bad.example:443", "x 443:443", "x#host:443", "x\0:443", "[::1]:443",
      ] {
        vpn.gateway = invalid
        try rejected("profile.invalidGateway") {
          try vpn.request(username: user, password: pass, reconnect: false)
        }
      }
      vpn.gateway = "192.0.2.1:443"
      let check = try vpn.request(username: "", password: "", reconnect: false, checkOnly: true)
      precondition(check.config.contains("remote 192.0.2.1 443\n"))
      for (name, password) in [
        ("", pass), ("   ", pass), (user, ""), ("user\r", pass), (user, "pass\0"),
        (user, String(repeating: "x", count: 4097)),
      ] {
        try rejected("ovpnData.credentials") {
          try vpn.request(username: name, password: password, reconnect: false)
        }
      }

      let file = dir.appending(path: "invalid.pem")
      let key = "-----BEGIN PRIVATE KEY-----\nrejected\n-----END PRIVATE KEY-----"
      for data in [
        Data(), Data(repeating: 0, count: 65537), leaf, Data(key.utf8),
        Data((ca + "\n" + key).utf8), Data((ca + "\n" + ca).utf8),
        Data((ca + "\n</ca>\nup bad").utf8), der + Data(key.utf8), der + der,
      ] {
        try data.write(to: file)
        try rejected("manual.invalidCA") { try vpn.selectCA(file) }
      }
      try pem.write(to: file)
      let symlink = dir.appending(path: "link.pem")
      try files.createSymbolicLink(at: symlink, withDestinationURL: file)
      try rejected("manual.invalidCA") { try vpn.selectCA(symlink) }
      let hardlink = dir.appending(path: "link.crt")
      try files.linkItem(at: file, to: hardlink)
      try rejected("manual.invalidCA") { try vpn.selectCA(hardlink) }
      try rejected("manual.invalidCA") { try vpn.selectCA(profile) }
      precondition(vpn.caName == "root.der")

      // Multi-auth modes (clientCertificate and certificateAndCredentials) + TLS 1.3 option.
      let clientCertFile = dir.appending(path: "client.der")
      try leaf.write(to: clientCertFile)
      let validKeyPEM =
        "-----BEGIN PRIVATE KEY-----\n\(Data(repeating: 0x42, count: 48).base64EncodedString())\n-----END PRIVATE KEY-----\n"
      let encryptedKeyPEM =
        "-----BEGIN ENCRYPTED PRIVATE KEY-----\n\(Data(repeating: 0x42, count: 48).base64EncodedString())\n-----END ENCRYPTED PRIVATE KEY-----\n"
      let keyFile = dir.appending(path: "client.key")
      let encryptedKeyFile = dir.appending(path: "encrypted.key")
      try Data(validKeyPEM.utf8).write(to: keyFile)
      try Data(encryptedKeyPEM.utf8).write(to: encryptedKeyFile)

      vpn.gateway = "vpn.example.org:1194"
      vpn.tcp = true
      vpn.tlsVersion = .tls12
      let tls12Req = try vpn.request(username: user, password: pass, reconnect: true)
      precondition(tls12Req.config.contains("tls-version-min 1.2\n"))
      vpn.tlsVersion = .tls13
      vpn.authMethod = .clientCertificate
      try rejected("manual.clientCertRequired") {
        try vpn.request(username: "", password: "", reconnect: true)
      }
      try vpn.selectClientCert(clientCertFile)
      precondition(vpn.clientCertName == "client.der" && !vpn.clientCertDigestHex.isEmpty)
      try rejected("manual.clientKeyRequired") {
        try vpn.request(username: "", password: "", reconnect: true)
      }
      // Encrypted PEM private keys are accepted and require a passphrase on connect.
      try vpn.selectClientKey(encryptedKeyFile)
      precondition(vpn.clientKeyEncrypted && vpn.needsPrivateKeyPasswordField)
      try rejected("manual.keyPasswordRequired") {
        try vpn.request(username: "", password: "", reconnect: true)
      }
      let encReq = try vpn.request(
        username: "", password: "", privateKeyPassword: "secret-key-pass", reconnect: true)
      precondition(encReq.privateKeyPassword == "secret-key-pass")
      // Unencrypted PEM key clears encrypted flag.
      try vpn.selectClientKey(keyFile)
      precondition(vpn.clientKeyName == "client.key" && !vpn.clientKeyEncrypted)

      // Optional verify-x509-name, tls-auth/tls-crypt, cipher/auth, MTU, keepalive, proxy.
      vpn.serverCertName = "vpn.corp.local"
      vpn.cipher = .aes256gcm
      vpn.authDigest = .sha256
      vpn.mtu = 1380
      vpn.keepaliveInterval = 10
      vpn.keepaliveTimeout = 60
      vpn.tlsControlMode = .tlsAuth
      vpn.tlsKeyDirection = .one
      try rejected("manual.tlsKeyRequired") {
        try vpn.request(username: "", password: "", reconnect: true)
      }
      let hexBody = (0..<16).map { _ in String(repeating: "ab", count: 16) }.joined(separator: "\n")
      let staticKeyPEM =
        "# 2048 bit OpenVPN static key\n-----BEGIN OpenVPN Static key V1-----\n\(hexBody)\n-----END OpenVPN Static key V1-----\n"
      let taFile = dir.appending(path: "ta.key")
      try Data(staticKeyPEM.utf8).write(to: taFile)
      try vpn.selectTLSKey(taFile)
      vpn.advanced.connectTimeout = 45
      vpn.advanced.tlsCertProfile = .legacy
      vpn.advanced.enableLegacyAlgorithms = true
      vpn.advanced.proxy = OpenVPNProxyConfig(
        enabled: true, host: "192.0.2.5", port: "3128", username: "puser")

      let certOnlyReq = try vpn.request(
        username: "", password: "", proxyPassword: "ppass", reconnect: true)
      precondition(
        certOnlyReq.username.isEmpty && certOnlyReq.password.isEmpty
          && certOnlyReq.config.contains("proto tcp-client\n")
          && certOnlyReq.config.contains("verify-x509-name \"vpn.corp.local\" name\n")
          && certOnlyReq.config.contains("tls-version-min 1.3\n")
          && certOnlyReq.config.contains("data-ciphers AES-256-GCM\n")
          && certOnlyReq.config.contains("auth SHA256\n")
          && certOnlyReq.config.contains("tun-mtu 1380\n")
          && certOnlyReq.config.contains("mssfix 1380\n")
          && certOnlyReq.config.contains("keepalive 10 60\n")
          && certOnlyReq.config.contains("key-direction 1\n")
          && certOnlyReq.config.contains("<tls-auth>\n")
          && !certOnlyReq.config.contains("auth-user-pass")
          && certOnlyReq.config.contains("<cert>\n") && certOnlyReq.config.contains("<key>\n")
          && certOnlyReq.connectTimeout == 45
          && certOnlyReq.tlsCertProfile == "legacy"
          && certOnlyReq.enableLegacyAlgorithms
          && certOnlyReq.proxyHost == "192.0.2.5" && certOnlyReq.proxyPort == "3128"
          && certOnlyReq.proxyUsername == "puser" && certOnlyReq.proxyPassword == "ppass")
      try Data(certOnlyReq.config.utf8).write(to: profile)
      let certOnlyParsed = try OVPNProfile.inspect(profile)
      precondition(
        certOnlyParsed.authMethod == .clientCertificate && !certOnlyParsed.requiresCredentials
          && certOnlyParsed.hasClientCertificate && certOnlyParsed.hasTLSControlKey
          && certOnlyParsed.transport == "TCP" && certOnlyParsed.tlsVersionMin == "1.3")

      // PKCS#12 (.p12) bundle loads cleanly and clears separate cert/key.
      let p12File = dir.appending(path: "client.p12")
      var fakeDer = Data([0x30, 0x82, 0x00, 0x20])
      fakeDer.append(Data(repeating: 0x11, count: 32))
      try fakeDer.write(to: p12File)
      try vpn.selectPKCS12(p12File)
      precondition(vpn.hasPKCS12 && vpn.clientCertName.isEmpty && vpn.clientKeyName.isEmpty)
      let p12Req = try vpn.request(
        username: "", password: "", privateKeyPassword: "p12-pass", reconnect: true)
      precondition(
        !p12Req.pkcs12Base64.isEmpty && p12Req.privateKeyPassword == "p12-pass"
          && !p12Req.config.contains("<cert>\n"))

      // Re-select separate cert/key for dual-auth test.
      try vpn.selectClientCert(clientCertFile)
      try vpn.selectClientKey(keyFile)
      vpn.authMethod = .certificateAndCredentials
      try rejected("ovpnData.credentials") {
        try vpn.request(username: "", password: "", reconnect: true)
      }
      let dualReq = try vpn.request(username: user, password: pass, reconnect: true)
      precondition(
        dualReq.username == user && dualReq.password == pass
          && dualReq.config.contains("auth-user-pass\n")
          && dualReq.config.contains("<cert>\n") && dualReq.config.contains("<key>\n"))
      try Data(dualReq.config.utf8).write(to: profile)
      let dualParsed = try OVPNProfile.inspect(profile)
      precondition(
        dualParsed.authMethod == .certificateAndCredentials && dualParsed.requiresCredentials
          && dualParsed.hasClientCertificate)
      print("Manual OpenVPN gateway, CA, PKCS#12, TLS control key, proxy and multi-auth tests passed.")
    }
  }
#endif
