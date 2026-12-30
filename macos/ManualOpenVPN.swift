import CryptoKit
import Darwin
import Foundation
import Security

/// In-memory input only. Credentials travel separately from the generated profile.
struct ManualOpenVPN {
  var gateway = ""
  var tcp = false
  private(set) var caName = ""
  private var ca: Data?
  var caDigestHex: String {
    guard let ca else { return "" }
    return SHA256.hash(data: ca).map { String(format: "%02x", $0) }.joined()
  }

  mutating func selectCA(_ url: URL) throws {
    let invalid = AppMessage("manual.invalidCA")
    guard url.isFileURL, (url.host ?? "").isEmpty, !url.path.utf8.contains(0),
      ["pem", "crt", "cer", "der"].contains(url.pathExtension.lowercased())
    else { throw invalid }
    let fd = open(url.path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW_ANY | O_NONBLOCK)
    guard fd >= 0 else { throw invalid }
    defer { close(fd) }
    var info = stat()
    guard fstat(fd, &info) == 0, info.st_mode & S_IFMT == S_IFREG, info.st_nlink == 1,
      (1...65536).contains(info.st_size)
    else { throw invalid }
    var bytes = Data(count: Int(info.st_size) + 1)
    defer { bytes.resetBytes(in: 0..<bytes.count) }
    let count = bytes.withUnsafeMutableBytes { Darwin.read(fd, $0.baseAddress, $0.count) }
    guard count == info.st_size, let certificate = Self.publicCA(bytes.prefix(count)) else {
      throw invalid
    }
    ca = certificate
    caName = url.lastPathComponent
  }

  private static func publicCA(_ bytes: Data) -> Data? {
    let der: Data
    if bytes.first == 0x30 {
      der = bytes
    } else {
      guard let pem = String(data: bytes, encoding: .ascii) else { return nil }
      let lines = pem.split(whereSeparator: \.isNewline)
      guard lines.first == "-----BEGIN CERTIFICATE-----",
        lines.last == "-----END CERTIFICATE-----",
        let decoded = Data(base64Encoded: lines.dropFirst().dropLast().joined())
      else { return nil }
      der = decoded
    }
    // Security may accept trailing bytes. Require one exact certificate and
    // inspect the non-localized Basic Constraints label, not just its subject.
    guard let certificate = SecCertificateCreateWithData(nil, der as CFData),
      SecCertificateCopyData(certificate) as Data == der,
      let values = SecCertificateCopyValues(
        certificate, [kSecOIDBasicConstraints, kSecOIDKeyUsage] as CFArray, nil
      ) as? [CFString: [CFString: Any]],
      let fields = values[kSecOIDBasicConstraints]?[kSecPropertyKeyValue] as? [[CFString: Any]],
      fields.contains(where: {
        $0[kSecPropertyKeyLabel] as? String == "Certificate Authority"
          && $0[kSecPropertyKeyValue] as? String == "Yes"
      })
    else { return nil }
    if let usage = values[kSecOIDKeyUsage] {
      guard let bits = usage[kSecPropertyKeyValue] as? NSNumber,
        bits.uint32Value & SecKeyUsage.keyCertSign.rawValue != 0
      else { return nil }
    }
    return der
  }

  func request(
    username: String, password: String, reconnect: Bool, checkOnly: Bool = false,
    useDaemon: Bool = false
  ) throws -> OpenVPNRequest {
    var endpoint = VPNProfile()
    endpoint.gateway = gateway
    guard endpoint.validationError == nil, let colon = gateway.firstIndex(of: ":"),
      let port = UInt16(gateway[gateway.index(after: colon)...])
    else { throw AppMessage("profile.invalidGateway") }
    guard let ca else { throw AppMessage("manual.caRequired") }
    if !checkOnly {
      guard !username.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty, !password.isEmpty,
        [username, password].allSatisfy({
          $0.utf8.count <= 4096 && $0.rangeOfCharacter(from: .controlCharacters) == nil
        })
      else { throw AppMessage("ovpnData.credentials") }
    }
    let host = gateway[..<colon]
    let profile = """
      client
      dev tun
      proto \(tcp ? "tcp-client" : "udp")
      remote \(host) \(port)
      nobind
      remote-cert-tls server
      verify-x509-name \(host) name
      tls-version-min 1.2
      auth-user-pass
      <ca>
      -----BEGIN CERTIFICATE-----
      \(ca.base64EncodedString(options: [.lineLength64Characters, .endLineWithLineFeed]))
      -----END CERTIFICATE-----
      </ca>

      """
    return OpenVPNRequest(
      config: profile, username: checkOnly ? "" : username, password: checkOnly ? "" : password,
      reconnect: reconnect, useDaemon: !checkOnly && useDaemon)
  }
}
