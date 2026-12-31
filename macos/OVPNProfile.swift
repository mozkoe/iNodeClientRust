import CryptoKit
import Darwin
import Foundation

/// Public metadata only. The OpenVPN engine validates the actual PEM material.
struct OVPNProfile {
  enum Failure: Error { case invalid, unsafe, unsupported, routes, changed, credentials, missing }

  let remote: String
  let transport: String
  let tlsVersionMin: String?
  let cipher: String?
  let remoteCount: Int
  let requiresCredentials: Bool
  let hasClientCertificate: Bool
  let requiresPrivateKeyPassword: Bool
  let staticChallengePrompt: String?
  let hasTLSControlKey: Bool

  var authMethod: OpenVPNAuthMethod {
    switch (hasClientCertificate, requiresCredentials) {
    case (true, true): return .certificateAndCredentials
    case (true, false): return .clientCertificate
    case (false, _): return .credentials
    }
  }

  var tlsBannerLabel: String? {
    guard let tlsVersionMin else { return nil }
    return tlsVersionMin == "1.3" ? "TLS 1.3" : "TLS \(tlsVersionMin)+"
  }

  @MainActor var tlsVersionTitle: String {
    switch tlsVersionMin {
    case nil: return L("settings.tlsAuto")
    case "1.2": return L("settings.ovpnTLS12Plus")
    case "1.3": return L("settings.ovpnTLS13Only")
    case let ver?: return "TLS \(ver)+"
    }
  }

  static func inspect(_ url: URL) throws -> OVPNProfile {
    try withFile(url) { profile, _, _ in profile }
  }

  // Hash, parse and submit a single bounded read. Never reopen a path between
  // verification and use, or retain the client key in the profile preview.
  static func withFile<T>(
    _ url: URL, expecting digest: Data? = nil,
    _ use: (OVPNProfile, Data, ArraySlice<UInt8>) throws -> T
  ) throws -> T {
    guard url.isFileURL, (url.host ?? "").isEmpty, url.pathExtension.lowercased() == "ovpn",
      !url.path.utf8.contains(0)
    else { throw Failure.invalid }
    let fd = open(url.path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW_ANY | O_NONBLOCK)
    guard fd >= 0 else { throw Failure.unsafe }
    defer { close(fd) }
    var info = stat()
    guard fstat(fd, &info) == 0, info.st_mode & S_IFMT == S_IFREG, info.st_nlink == 1 else {
      throw Failure.unsafe
    }
    guard info.st_size > 0, info.st_size <= 256 * 1024 else { throw Failure.invalid }
    var buffer = [UInt8](repeating: 0, count: Int(info.st_size) + 1)
    defer { buffer.withUnsafeMutableBytes { _ = memset_s($0.baseAddress, $0.count, 0, $0.count) } }
    let count = buffer.withUnsafeMutableBytes { Darwin.read(fd, $0.baseAddress, $0.count) }
    guard count == info.st_size else { throw Failure.invalid }
    let bytes = buffer.prefix(count)
    let actual = Data(SHA256.hash(data: bytes))
    if let digest, digest != actual { throw Failure.changed }
    var parser = Parser()
    let content = bytes.starts(with: [0xef, 0xbb, 0xbf]) ? bytes.dropFirst(3) : bytes
    return try use(parser.inspect(content), actual, content)
  }

  private struct Parser {
    // Treat inline keys and certificates as opaque bytes. Never
    // decode a block body, recursively process it, or follow external files.
    static let inline: Set<String> = [
      "ca", "cert", "key", "extra-certs", "crl-verify", "tls-auth", "tls-crypt", "tls-crypt-v2",
    ]
    static let options: Set<String> = [
      "tls-client", "pull", "nobind", "bind", "persist-key", "persist-tun",
      "persist-remote-ip", "persist-local-ip", "resolv-retry",
      "remote-random", "remote-random-hostname", "connect-retry", "connect-retry-max",
      "connect-timeout", "server-poll-timeout", "explicit-exit-notify",
      "float", "route-nopull", "route-metric", "route-delay", "topology",
      "ifconfig", "ifconfig-nowarn", "route-gateway", "keepalive", "ping",
      "ping-restart", "ping-exit", "tun-mtu", "link-mtu", "mssfix",
      "sndbuf", "rcvbuf", "socket-flags", "fast-io", "tcp-nodelay",
      "verb", "mute", "mute-replay-warnings", "auth-nocache", "auth-retry",
      "key-direction", "verify-x509-name", "tls-version-max", "tls-cipher",
      "tls-ciphersuites", "tls-timeout", "reneg-sec", "reneg-bytes", "reneg-pkts",
      "hand-window", "block-outside-dns", "disable-occ", "opt-verify",
      "remap-usr1", "suppress-timestamps", "replay-window", "passtos", "tls-exit",
      "push-peer-info",
    ]
    static let connectionOptions: Set<String> = [
      "nobind", "bind", "connect-retry", "connect-retry-max",
      "connect-timeout", "server-poll-timeout", "explicit-exit-notify", "float",
      "mssfix", "tun-mtu", "link-mtu", "sndbuf", "rcvbuf", "socket-flags",
      "fast-io", "tcp-nodelay", "tls-timeout", "hand-window", "key-direction",
    ]

    var client = false
    var tun = false
    var credentials = false
    var keyEncrypted = false
    var hasPeerFingerprint = false
    var port: UInt16 = 1194
    var transport = "UDP"
    var tlsVersionMin: String?
    var dataCiphers: String?
    var legacyCipher: String?
    var staticChallengePrompt: String?
    var first: (host: String, port: UInt16?, transport: String?)?
    var count = 0

    mutating func inspect(_ bytes: ArraySlice<UInt8>) throws -> OVPNProfile {
      var closing: [UInt8]?
      var currentInline: String?
      var inConnection = false
      var connPort: UInt16?
      var connTransport: String?
      var connFirst: (host: String, port: UInt16?, transport: String?)?
      var connHasRemote = false
      var blocks = Set<String>()
      var hasContent = false

      for var line in bytes.split(separator: 10) {
        // Core's SplitLines counts the line ending before trimming CRLF.
        let length = line.count + (line.endIndex == bytes.endIndex ? 0 : 1)
        guard length <= 512 else { throw Failure.invalid }
        if line.last == 13 { line = line.dropLast() }
        guard !line.contains(where: { $0 < 32 && $0 != 9 }) else {
          throw Failure.invalid
        }
        while line.first == 32 || line.first == 9 { line = line.dropFirst() }
        while line.last == 32 || line.last == 9 { line = line.dropLast() }

        if inConnection {
          if line.first == 60 {
            guard line.elementsEqual("</connection>".utf8), connHasRemote else {
              throw Failure.invalid
            }
            if first == nil, let cf = connFirst {
              first = (cf.host, cf.port ?? connPort, cf.transport ?? connTransport)
            }
            inConnection = false
            connPort = nil
            connTransport = nil
            connFirst = nil
            connHasRemote = false
          } else if !line.isEmpty && line.first != 35 && line.first != 59 {
            try connectionOption(
              tokens(line), connPort: &connPort, connTransport: &connTransport,
              connFirst: &connFirst, connHasRemote: &connHasRemote)
          }
        } else if let expected = closing {
          guard line.first == 60 else {
            if !line.isEmpty {
              hasContent = true
              if currentInline == "key", let text = String(bytes: line, encoding: .ascii) {
                if text == "-----BEGIN ENCRYPTED PRIVATE KEY-----"
                  || (text.hasPrefix("Proc-Type:") && text.contains("ENCRYPTED"))
                {
                  keyEncrypted = true
                }
              }
            }
            continue
          }
          guard line.elementsEqual(expected), hasContent else { throw Failure.invalid }
          closing = nil
          currentInline = nil
        } else if line.first == 60 {
          if line.elementsEqual("<connection>".utf8) {
            inConnection = true
            connPort = nil
            connTransport = nil
            connFirst = nil
            connHasRemote = false
            continue
          }
          guard let name = Self.inline.first(where: { line.elementsEqual("<\($0)>".utf8) }) else {
            throw Failure.unsafe
          }
          guard blocks.insert(name).inserted else { throw Failure.invalid }
          hasContent = false
          currentInline = name
          closing = Array("</\(name)>".utf8)
        } else if !line.isEmpty && line.first != 35 && line.first != 59 {
          try option(tokens(line))
        }
      }
      guard closing == nil, !inConnection, let first else { throw Failure.invalid }
      guard client, tun, blocks.contains("ca") || hasPeerFingerprint,
        blocks.contains("cert") == blocks.contains("key"), credentials || blocks.contains("cert")
      else { throw Failure.unsupported }
      let hasTLSKey =
        blocks.contains("tls-auth") || blocks.contains("tls-crypt")
        || blocks.contains("tls-crypt-v2")
      return OVPNProfile(
        remote: "\(first.host):\(first.port ?? port)",
        transport: first.transport ?? transport,
        tlsVersionMin: tlsVersionMin,
        cipher: dataCiphers ?? legacyCipher,
        remoteCount: count,
        requiresCredentials: credentials,
        hasClientCertificate: blocks.contains("cert"),
        requiresPrivateKeyPassword: keyEncrypted,
        staticChallengePrompt: staticChallengePrompt,
        hasTLSControlKey: hasTLSKey)
    }

    mutating func connectionOption(
      _ fields: [String],
      connPort: inout UInt16?,
      connTransport: inout String?,
      connFirst: inout (host: String, port: UInt16?, transport: String?)?,
      connHasRemote: inout Bool
    ) throws {
      guard var name = fields.first else { return }
      if name.hasPrefix("--") { name.removeFirst(2) }
      let args = fields.dropFirst()
      switch name {
      case "remote":
        guard (1...3).contains(args.count) else { throw Failure.invalid }
        let host = try address(fields[1])
        let number = fields.count > 2 ? try portNumber(fields[2]) : nil
        let proto = fields.count > 3 ? try protocolName(fields[3]) : nil
        if connFirst == nil { connFirst = (host, number, proto) }
        connHasRemote = true
        count += 1
      case "port":
        guard args.count == 1 else { throw Failure.invalid }
        connPort = try portNumber(fields[1])
      case "proto":
        guard args.count == 1 else { throw Failure.invalid }
        connTransport = try protocolName(fields[1])
      default:
        guard Self.connectionOptions.contains(name) else { throw Failure.unsafe }
      }
    }

    mutating func option(_ fields: [String]) throws {
      guard var name = fields.first else { return }
      if name.hasPrefix("--") { name.removeFirst(2) }
      let args = fields.dropFirst()
      switch name {
      case "client":
        guard args.isEmpty else { throw Failure.invalid }
        client = true
      case "dev", "dev-type":
        guard args.elementsEqual(["tun"]) else { throw Failure.unsupported }
        if name == "dev" { tun = true }
      case "remote-cert-tls", "ns-cert-type":
        guard args.elementsEqual(["server"]) else { throw Failure.unsafe }
      case "remote":
        guard (1...3).contains(args.count) else { throw Failure.invalid }
        let host = try address(fields[1])
        let number = fields.count > 2 ? try portNumber(fields[2]) : nil
        let proto = fields.count > 3 ? try protocolName(fields[3]) : nil
        if first == nil { first = (host, number, proto) }
        count += 1
      case "port":
        guard args.count == 1 else { throw Failure.invalid }
        port = try portNumber(fields[1])
      case "proto":
        guard args.count == 1 else { throw Failure.invalid }
        transport = try protocolName(fields[1])
      case "tls-version-min":
        let allowed: Set<String> = ["1.0", "1.1", "1.2", "1.3"]
        guard (1...2).contains(args.count), allowed.contains(fields[1]),
          args.count == 1 || fields[2] == "or-highest"
        else { throw Failure.invalid }
        tlsVersionMin = fields[1]
      case "tls-cert-profile":
        guard args.count == 1, ["legacy", "preferred", "suiteb"].contains(fields[1]) else {
          throw Failure.unsafe
        }
      case "comp-lzo", "allow-compression":
        guard args.elementsEqual(["no"]) else { throw Failure.unsafe }
      case "compress":
        guard args.isEmpty
          || (args.count == 1 && ["stub", "stub-v2", "migrate"].contains(fields[1]))
        else { throw Failure.unsafe }
      case "dhcp-option":
        guard (1...3).contains(args.count) else { throw Failure.invalid }
      case "setenv":
        let allowedClientCert = args.elementsEqual(["CLIENT_CERT", "0"])
        let allowedBlockDNS = args.elementsEqual(["opt", "block-outside-dns"])
        let allowedUV: Bool = {
          guard args.count == 2 else { return false }
          let key = fields[1]
          let value = fields[2]
          return key.hasPrefix("UV_") && (4...64).contains(key.utf8.count)
            && key.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "_") })
            && !value.isEmpty && value.utf8.count <= 256
        }()
        guard allowedClientCert || allowedBlockDNS || allowedUV else { throw Failure.unsafe }
      case "max-routes":
        guard args.count == 1, fields[1].utf8.allSatisfy({ (48...57).contains($0) }),
          let limit = Int(fields[1]), (1...100_000).contains(limit)
        else { throw Failure.invalid }
      case "peer-fingerprint":
        guard args.count == 1,
          let parts = Optional(fields[1].split(separator: ":", omittingEmptySubsequences: false)),
          parts.count == 32,
          parts.allSatisfy({ $0.utf8.count == 2 && $0.allSatisfy({ $0.isASCII && $0.isHexDigit }) })
        else { throw Failure.unsafe }
        hasPeerFingerprint = true
      case "static-challenge":
        guard args.count == 2, !fields[1].isEmpty, fields[1].utf8.count <= 256,
          fields[2] == "0" || fields[2] == "1"
        else { throw Failure.invalid }
        staticChallengePrompt = fields[1]
      case "auth-user-pass":
        guard args.isEmpty else { throw Failure.unsafe }
        credentials = true
      case "auth", "cipher", "data-ciphers", "data-ciphers-fallback", "ncp-ciphers":
        guard args.count == 1 else { throw Failure.unsafe }
        let lower = fields[1].lowercased()
        guard !lower.contains("none"), !lower.contains("null"), !lower.contains("@seclevel") else {
          throw Failure.unsafe
        }
        if name == "data-ciphers" {
          dataCiphers = fields[1]
        } else if name == "cipher" {
          legacyCipher = fields[1]
        }
      case "route":
        try validateRoute(fields)
      case "redirect-gateway", "redirect-private", "route-ipv6", "ifconfig-ipv6", "tun-ipv6":
        throw Failure.routes
      case "server", "server-bridge", "tls-server", "mode": throw Failure.unsupported
      default:
        // Unrecognized directives may run commands, include other files, expose
        // credentials, or configure a management socket. Fail closed.
        guard Self.options.contains(name) else { throw Failure.unsafe }
      }
    }

    func validateRoute(_ fields: [String]) throws {
      var network = in_addr()
      guard (2...5).contains(fields.count), inet_pton(AF_INET, fields[1], &network) == 1 else {
        throw Failure.routes
      }
      if fields.count >= 3 {
        var mask = in_addr()
        guard inet_pton(AF_INET, fields[2], &mask) == 1 else { throw Failure.routes }
        let inverted = ~UInt32(bigEndian: mask.s_addr)
        // Reject /0 and the /1 pair commonly used to replace a default route.
        guard inverted < 0x7fff_ffff, inverted & (inverted + 1) == 0 else { throw Failure.routes }
      }
    }

    func protocolName(_ token: String) throws -> String {
      switch token {
      case "udp", "udp4": return "UDP"
      case "tcp", "tcp4", "tcp-client", "tcp4-client": return "TCP"
      case "udp6", "tcp6", "tcp6-client": throw Failure.routes
      default: throw Failure.unsupported
      }
    }

    func portNumber(_ value: String) throws -> UInt16 {
      guard value.utf8.allSatisfy({ (48...57).contains($0) }), let port = UInt16(value), port > 0
      else { throw Failure.invalid }
      return port
    }

    func address(_ value: String) throws -> String {
      guard !value.contains(":") else { throw Failure.routes }
      let host = value.last == "." ? value.dropLast() : value[...]
      let valid = host.split(separator: ".", omittingEmptySubsequences: false).allSatisfy { label in
        (1...63).contains(label.utf8.count) && label.first != "-" && label.last != "-"
          && label.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-") }
      }
      guard valid, !host.isEmpty, host.utf8.count <= 253 else { throw Failure.invalid }
      if host.allSatisfy({ $0.isNumber || $0 == "." }) {
        var v4 = in_addr()
        guard inet_pton(AF_INET, value, &v4) == 1 else { throw Failure.invalid }
      }
      return value
    }

    // Quoted strings are complete tokens. Comments begin at a token boundary.
    func tokens(_ line: ArraySlice<UInt8>) throws -> [String] {
      var remaining = line
      var result: [String] = []
      while let first = remaining.first {
        if first == 32 || first == 9 {
          remaining = remaining.dropFirst()
          continue
        }
        if first == 35 || first == 59 { break }
        let quoted = first == 34 || first == 39
        if quoted { remaining = remaining.dropFirst() }
        let token = remaining.prefix { quoted ? $0 != first : $0 != 32 && $0 != 9 }
        guard !token.contains(92), let value = String(bytes: token, encoding: .utf8) else {
          throw Failure.invalid
        }
        remaining = remaining.dropFirst(token.count)
        if quoted {
          guard !remaining.isEmpty else { throw Failure.invalid }
          remaining = remaining.dropFirst()
          guard remaining.isEmpty || remaining.first == 32 || remaining.first == 9 else {
            throw Failure.invalid
          }
        }
        result.append(value)
      }
      return result
    }
  }
}
