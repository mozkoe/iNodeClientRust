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
      let user = UUID().uuidString
      let pass = UUID().uuidString
      vpn.gateway = "vpn.example.org:1194"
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
          precondition(lines.contains("verify-x509-name vpn.example.org name"))
          precondition(lines.contains("tls-version-min 1.2") && lines.contains("auth-user-pass"))
          try Data(request.config.utf8).write(to: profile)
          let parsed = try OVPNProfile.inspect(profile)
          precondition(parsed.remote == vpn.gateway && parsed.remoteCount == 1)
          precondition(parsed.requiresCredentials && parsed.transport == (tcp ? "TCP" : "UDP"))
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
      print("Manual OpenVPN gateway, CA, profile and credential tests passed.")
    }
  }
#endif
