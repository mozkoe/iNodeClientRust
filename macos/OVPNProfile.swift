import CryptoKit
import Darwin
import Foundation

/// Public metadata only. The OpenVPN engine validates the actual PEM material.
struct OVPNProfile {
  enum Failure: Error { case invalid, unsafe, unsupported, routes, changed, credentials, missing }

  let remote: String
  let transport: String
  let remoteCount: Int
  let requiresCredentials: Bool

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
      "nobind", "bind", "persist-key", "persist-tun",
      "remote-random", "remote-random-hostname", "resolv-retry", "connect-retry",
      "connect-retry-max", "connect-timeout", "server-poll-timeout", "explicit-exit-notify",
      "float", "pull", "route-nopull", "topology", "keepalive", "ping", "ping-restart", "ping-exit",
      "tun-mtu", "link-mtu", "mssfix", "sndbuf", "rcvbuf", "socket-flags",
      "fast-io", "tcp-nodelay", "verb", "mute", "auth-nocache", "auth-retry",
      "key-direction", "verify-x509-name",
      "tls-version-min", "tls-version-max", "tls-cipher", "tls-ciphersuites", "tls-timeout",
      "reneg-sec", "hand-window",
    ]

    var client = false
    var tun = false
    var verifyServer = false
    var credentials = false
    var port: UInt16 = 1194
    var transport = "UDP"
    var first: (host: String, port: UInt16?, transport: String?)?
    var count = 0

    mutating func inspect(_ bytes: ArraySlice<UInt8>) throws -> OVPNProfile {
      var closing: [UInt8]?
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
        if let expected = closing {
          guard line.first == 60 else {
            if !line.isEmpty { hasContent = true }
            continue
          }
          guard line.elementsEqual(expected), hasContent else { throw Failure.invalid }
          closing = nil
        } else if line.first == 60 {
          guard let name = Self.inline.first(where: { line.elementsEqual("<\($0)>".utf8) }) else {
            throw Failure.unsafe
          }
          guard blocks.insert(name).inserted else { throw Failure.invalid }
          hasContent = false
          closing = Array("</\(name)>".utf8)
        } else if !line.isEmpty && line.first != 35 && line.first != 59 {
          try option(tokens(line))
        }
      }
      guard closing == nil, let first else { throw Failure.invalid }
      guard client, tun, verifyServer, blocks.contains("ca"),
        blocks.contains("cert") == blocks.contains("key"), credentials || blocks.contains("cert")
      else { throw Failure.unsupported }
      return OVPNProfile(
        remote: "\(first.host):\(first.port ?? port)",
        transport: first.transport ?? transport, remoteCount: count,
        requiresCredentials: credentials)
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
      case "remote-cert-tls":
        guard args.elementsEqual(["server"]) else { throw Failure.unsafe }
        verifyServer = true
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
      case "auth-user-pass":
        guard args.isEmpty else { throw Failure.unsafe }
        credentials = true
      case "auth", "cipher", "data-ciphers", "data-ciphers-fallback", "ncp-ciphers":
        guard args.count == 1, !fields[1].lowercased().contains("none"),
          !fields[1].lowercased().contains("null")
        else { throw Failure.unsafe }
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
