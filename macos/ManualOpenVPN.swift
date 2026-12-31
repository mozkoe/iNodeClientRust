import CryptoKit
import Darwin
import Foundation
import Security

enum OpenVPNAuthMethod: String, CaseIterable, Identifiable, Codable {
  case credentials
  case clientCertificate
  case certificateAndCredentials

  var id: Self { self }
  var requiresCredentials: Bool { self != .clientCertificate }
  var requiresClientCertificate: Bool { self != .credentials }

  @MainActor var title: String {
    switch self {
    case .credentials: return L("settings.ovpnUser")
    case .clientCertificate: return L("settings.ovpnCertificate")
    case .certificateAndCredentials: return L("settings.ovpnCertAndUser")
    }
  }
}

enum OpenVPNTLSVersion: String, CaseIterable, Identifiable, Codable {
  case auto
  case tls12
  case tls13

  var id: Self { self }

  @MainActor var title: String {
    switch self {
    case .auto: return L("settings.tlsAuto")
    case .tls12: return L("settings.ovpnTLS12Plus")
    case .tls13: return L("settings.ovpnTLS13Only")
    }
  }

  var bannerLabel: String? {
    switch self {
    case .auto: return nil
    case .tls12: return "TLS 1.2+"
    case .tls13: return "TLS 1.3"
    }
  }
}

enum OpenVPNProtoOverride: String, CaseIterable, Identifiable, Codable {
  case followProfile = ""
  case tcp = "tcp"
  case udp = "udp"

  var id: Self { self }

  @MainActor func title(profileTransport: String) -> String {
    switch self {
    case .followProfile: return L("settings.ovpnProtoFollow", profileTransport)
    case .tcp: return L("settings.ovpnProtoForceTCP")
    case .udp: return L("settings.ovpnProtoForceUDP")
    }
  }

  func effectiveTransport(profileTransport: String) -> String {
    switch self {
    case .followProfile: return profileTransport
    case .tcp: return "TCP"
    case .udp: return "UDP"
    }
  }
}

enum OpenVPNTLSControlMode: String, CaseIterable, Identifiable, Codable {
  case none
  case tlsAuth = "tls-auth"
  case tlsCrypt = "tls-crypt"
  case tlsCryptV2 = "tls-crypt-v2"

  var id: Self { self }

  @MainActor var title: String {
    switch self {
    case .none: return L("settings.ovpnTLSKeyNone")
    case .tlsAuth: return "tls-auth (HMAC)"
    case .tlsCrypt: return "tls-crypt"
    case .tlsCryptV2: return "tls-crypt-v2"
    }
  }
}

enum OpenVPNKeyDirection: String, CaseIterable, Identifiable, Codable {
  case one = "1"
  case zero = "0"
  case bidirectional = ""

  var id: Self { self }

  @MainActor var title: String {
    switch self {
    case .one: return L("settings.ovpnKeyDir1")
    case .zero: return L("settings.ovpnKeyDir0")
    case .bidirectional: return L("settings.ovpnKeyDirBidirectional")
    }
  }
}

enum OpenVPNCipher: String, CaseIterable, Identifiable, Codable {
  case auto = ""
  case aes256gcm = "AES-256-GCM"
  case aes128gcm = "AES-128-GCM"
  case chacha20 = "CHACHA20-POLY1305"
  case aes256cbc = "AES-256-CBC"
  case aes128cbc = "AES-128-CBC"

  var id: Self { self }

  @MainActor var title: String {
    switch self {
    case .auto: return L("settings.ovpnAutoNegotiate")
    default: return rawValue
    }
  }
}

enum OpenVPNAuthDigest: String, CaseIterable, Identifiable, Codable {
  case auto = ""
  case sha256 = "SHA256"
  case sha512 = "SHA512"
  case sha1 = "SHA1"

  var id: Self { self }

  @MainActor var title: String {
    switch self {
    case .auto: return L("settings.ovpnAutoNegotiate")
    default: return rawValue
    }
  }
}

enum OpenVPNTLSCertProfile: String, CaseIterable, Identifiable, Codable {
  case defaultProfile = ""
  case legacy = "legacy"
  case preferred = "preferred"
  case suiteb = "suiteb"

  var id: Self { self }

  @MainActor var title: String {
    switch self {
    case .defaultProfile: return L("settings.ovpnCertProfileDefault")
    case .legacy: return L("settings.ovpnCertProfileLegacy")
    case .preferred: return L("settings.ovpnCertProfilePreferred")
    case .suiteb: return "Suite B"
    }
  }
}

struct OpenVPNProxyConfig: Codable, Equatable {
  var enabled = false
  var host = ""
  var port = ""
  var username = ""

  func validate() throws -> (host: String, port: String, username: String) {
    guard enabled else { return ("", "", "") }
    let trimmedHost = host.trimmingCharacters(in: .whitespacesAndNewlines)
    let trimmedPort = port.trimmingCharacters(in: .whitespacesAndNewlines)
    let trimmedUser = username.trimmingCharacters(in: .whitespacesAndNewlines)
    var endpoint = VPNProfile()
    endpoint.gateway = "\(trimmedHost):\(trimmedPort)"
    guard endpoint.validationError == nil, let num = UInt16(trimmedPort), num > 0 else {
      throw AppMessage("manual.invalidProxy")
    }
    if trimmedUser.utf8.count > 1024
      || trimmedUser.rangeOfCharacter(from: .controlCharacters) != nil
    {
      throw AppMessage("profile.invalidText")
    }
    return (trimmedHost, String(num), trimmedUser)
  }
}

enum OpenVPNServerVerification: String, CaseIterable, Identifiable, Codable {
  case disabled
  case caCertificate
  case fingerprint

  var id: Self { self }

  @MainActor var title: String {
    switch self {
    case .disabled: return L("settings.disableVerification")
    case .caCertificate: return L("settings.ovpnVerifyCA")
    case .fingerprint: return L("settings.ovpnVerifyFingerprint")
    }
  }

  static func colonFormattedSHA256(_ value: String) -> String? {
    guard let hex = VPNProfile.normalizedPin(value.trimmingCharacters(in: .whitespacesAndNewlines))
    else { return nil }
    var bytes: [String] = []
    bytes.reserveCapacity(32)
    var index = hex.startIndex
    for _ in 0..<32 {
      let next = hex.index(index, offsetBy: 2)
      bytes.append(String(hex[index..<next]).uppercased())
      index = next
    }
    return bytes.joined(separator: ":")
  }
}

struct OpenVPNAdvancedOptions: Codable, Equatable {
  var serverVerification: OpenVPNServerVerification = .disabled
  var serverFingerprint = ""
  var protoOverride: OpenVPNProtoOverride = .followProfile
  var connectTimeout: Int = 0
  var tlsCertProfile: OpenVPNTLSCertProfile = .defaultProfile
  var enableLegacyAlgorithms = false
  var proxy = OpenVPNProxyConfig()

  static let timeoutChoices: [Int] = [0, 15, 30, 60, 120]
  static let importedDefault = OpenVPNAdvancedOptions(serverVerification: .caCertificate)

  init(
    serverVerification: OpenVPNServerVerification = .disabled,
    serverFingerprint: String = "",
    protoOverride: OpenVPNProtoOverride = .followProfile,
    connectTimeout: Int = 0,
    tlsCertProfile: OpenVPNTLSCertProfile = .defaultProfile,
    enableLegacyAlgorithms: Bool = false,
    proxy: OpenVPNProxyConfig = OpenVPNProxyConfig()
  ) {
    self.serverVerification = serverVerification
    self.serverFingerprint = serverFingerprint
    self.protoOverride = protoOverride
    self.connectTimeout = connectTimeout
    self.tlsCertProfile = tlsCertProfile
    self.enableLegacyAlgorithms = enableLegacyAlgorithms
    self.proxy = proxy
  }

  init(from decoder: Decoder) throws {
    let c = try decoder.container(keyedBy: CodingKeys.self)
    serverVerification =
      try c.decodeIfPresent(OpenVPNServerVerification.self, forKey: .serverVerification)
      ?? .disabled
    serverFingerprint = try c.decodeIfPresent(String.self, forKey: .serverFingerprint) ?? ""
    protoOverride =
      try c.decodeIfPresent(OpenVPNProtoOverride.self, forKey: .protoOverride) ?? .followProfile
    connectTimeout = try c.decodeIfPresent(Int.self, forKey: .connectTimeout) ?? 0
    tlsCertProfile =
      try c.decodeIfPresent(OpenVPNTLSCertProfile.self, forKey: .tlsCertProfile) ?? .defaultProfile
    enableLegacyAlgorithms =
      try c.decodeIfPresent(Bool.self, forKey: .enableLegacyAlgorithms) ?? false
    proxy = try c.decodeIfPresent(OpenVPNProxyConfig.self, forKey: .proxy) ?? OpenVPNProxyConfig()
  }
}

/// In-memory input only. Credentials and private keys travel separately from saved preferences.
struct ManualOpenVPN {
  var gateway = ""
  var tcp = true
  var tlsVersion: OpenVPNTLSVersion = .auto
  var authMethod: OpenVPNAuthMethod = .credentials
  var serverCertName = ""
  var tlsControlMode: OpenVPNTLSControlMode = .none
  var tlsKeyDirection: OpenVPNKeyDirection = .one
  var cipher: OpenVPNCipher = .auto
  var authDigest: OpenVPNAuthDigest = .auto
  var mtu: Int? = nil
  var keepaliveInterval: Int? = nil
  var keepaliveTimeout: Int? = nil
  var advanced = OpenVPNAdvancedOptions()

  private(set) var caName = ""
  private var ca: Data?
  private(set) var clientCertName = ""
  private var clientCert: Data?
  private(set) var clientKeyName = ""
  private var clientKeyPEM: String?
  private(set) var clientKeyEncrypted = false
  private(set) var pkcs12Name = ""
  private var pkcs12Data: Data?
  private(set) var tlsKeyName = ""
  private var tlsKeyPEM: String?

  var hasPKCS12: Bool { pkcs12Data != nil }
  var hasCA: Bool { ca != nil }
  var hasTLSKey: Bool { tlsKeyPEM != nil }
  var needsPrivateKeyPasswordField: Bool {
    authMethod.requiresClientCertificate && (clientKeyEncrypted || hasPKCS12)
  }

  var caDigestHex: String {
    guard let ca else { return "" }
    return SHA256.hash(data: ca).map { String(format: "%02x", $0) }.joined()
  }

  var clientCertDigestHex: String {
    if let pkcs12Data {
      return SHA256.hash(data: pkcs12Data).map { String(format: "%02x", $0) }.joined()
    }
    guard let clientCert else { return "" }
    return SHA256.hash(data: clientCert).map { String(format: "%02x", $0) }.joined()
  }

  struct CADraft: Equatable {
    let name: String
    let der: Data
    var digestHex: String {
      SHA256.hash(data: der).map { String(format: "%02x", $0) }.joined()
    }
  }

  var caDraft: CADraft? {
    guard let ca else { return nil }
    return CADraft(name: caName, der: ca)
  }

  static func loadCADraft(_ url: URL) throws -> CADraft {
    let invalid = AppMessage("manual.invalidCA")
    let data = try Self.readBoundedFile(
      url, allowedExtensions: ["pem", "crt", "cer", "der"], maxBytes: 65536, failure: invalid)
    guard let certificate = Self.certificateDER(data, requireCA: true) else {
      throw invalid
    }
    return CADraft(name: url.lastPathComponent, der: certificate)
  }

  static func readCertificateFingerprintSHA256(_ url: URL) throws -> String {
    let invalid = AppMessage("settings.invalidFile")
    let data = try Self.readBoundedFile(
      url, allowedExtensions: ["pem", "crt", "cer", "der"], maxBytes: 65536, failure: invalid)
    guard let der = Self.certificateDER(data, requireCA: false) else {
      throw invalid
    }
    let hex = SHA256.hash(data: der).map { String(format: "%02x", $0) }.joined()
    return OpenVPNServerVerification.colonFormattedSHA256(hex) ?? hex
  }

  mutating func applyCADraft(_ draft: CADraft?) {
    ca = draft?.der
    caName = draft?.name ?? ""
  }

  mutating func clearCA() {
    ca = nil
    caName = ""
  }

  mutating func clearClientKeyMaterial() {
    clientCert = nil
    clientCertName = ""
    clientKeyPEM = nil
    clientKeyName = ""
    clientKeyEncrypted = false
    pkcs12Data = nil
    pkcs12Name = ""
  }

  mutating func clearTLSKeyMaterial() {
    tlsKeyPEM = nil
    tlsKeyName = ""
  }

  mutating func selectCA(_ url: URL) throws {
    let draft = try Self.loadCADraft(url)
    applyCADraft(draft)
  }

  mutating func selectClientCert(_ url: URL) throws {
    let invalid = AppMessage("manual.invalidClientCert")
    let data = try Self.readBoundedFile(
      url, allowedExtensions: ["pem", "crt", "cer", "der"], maxBytes: 65536, failure: invalid)
    guard let certificate = Self.certificateDER(data, requireCA: false) else {
      throw invalid
    }
    pkcs12Data = nil
    pkcs12Name = ""
    clientCert = certificate
    clientCertName = url.lastPathComponent
  }

  mutating func selectClientKey(_ url: URL) throws {
    let invalid = AppMessage("manual.invalidClientKey")
    let data = try Self.readBoundedFile(
      url, allowedExtensions: ["pem", "key"], maxBytes: 65536, failure: invalid)
    guard let parsed = Self.privateKeyPEM(data) else {
      throw invalid
    }
    pkcs12Data = nil
    pkcs12Name = ""
    clientKeyPEM = parsed.pem
    clientKeyEncrypted = parsed.encrypted
    clientKeyName = url.lastPathComponent
  }

  mutating func selectPKCS12(_ url: URL) throws {
    let invalid = AppMessage("manual.invalidPKCS12")
    let data = try Self.readBoundedFile(
      url, allowedExtensions: ["p12", "pfx"], maxBytes: 128 * 1024, failure: invalid)
    // ASN.1 DER SEQUENCE tag (0x30) sanity check; OpenSSL PKCS12_parse validates structure & MAC.
    guard data.first == 0x30, data.count >= 16 else {
      throw invalid
    }
    clientCert = nil
    clientCertName = ""
    clientKeyPEM = nil
    clientKeyName = ""
    clientKeyEncrypted = false
    pkcs12Data = data
    pkcs12Name = url.lastPathComponent
  }

  mutating func selectTLSKey(_ url: URL) throws {
    let invalid = AppMessage("manual.invalidTLSKey")
    let data = try Self.readBoundedFile(
      url, allowedExtensions: ["key", "pem", "txt"], maxBytes: 32768, failure: invalid)
    guard let pem = Self.tlsControlKeyPEM(data, mode: tlsControlMode) else {
      throw invalid
    }
    tlsKeyPEM = pem
    tlsKeyName = url.lastPathComponent
  }

  private static func readBoundedFile(
    _ url: URL, allowedExtensions: Set<String>, maxBytes: Int, failure: AppMessage
  ) throws -> Data {
    guard url.isFileURL, (url.host ?? "").isEmpty, !url.path.utf8.contains(0),
      allowedExtensions.contains(url.pathExtension.lowercased())
    else { throw failure }
    let fd = open(url.path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW_ANY | O_NONBLOCK)
    guard fd >= 0 else { throw failure }
    defer { close(fd) }
    var info = stat()
    guard fstat(fd, &info) == 0, info.st_mode & S_IFMT == S_IFREG, info.st_nlink == 1,
      (1...Int64(maxBytes)).contains(info.st_size)
    else { throw failure }
    var buffer = [UInt8](repeating: 0, count: Int(info.st_size) + 1)
    defer { buffer.withUnsafeMutableBytes { _ = memset_s($0.baseAddress, $0.count, 0, $0.count) } }
    let count = buffer.withUnsafeMutableBytes { Darwin.read(fd, $0.baseAddress, $0.count) }
    guard count == info.st_size else { throw failure }
    return Data(buffer.prefix(count))
  }

  private static func certificateDER(_ bytes: Data, requireCA: Bool) -> Data? {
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
    // Security may accept trailing bytes. Require one exact certificate.
    guard let certificate = SecCertificateCreateWithData(nil, der as CFData),
      SecCertificateCopyData(certificate) as Data == der
    else { return nil }
    if requireCA {
      guard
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
    }
    return der
  }

  private static func privateKeyPEM(_ bytes: Data) -> (pem: String, encrypted: Bool)? {
    guard let raw = String(data: bytes, encoding: .ascii) else { return nil }
    let allowedPairs: [(String, String, Bool)] = [
      ("-----BEGIN PRIVATE KEY-----", "-----END PRIVATE KEY-----", false),
      ("-----BEGIN RSA PRIVATE KEY-----", "-----END RSA PRIVATE KEY-----", false),
      ("-----BEGIN EC PRIVATE KEY-----", "-----END EC PRIVATE KEY-----", false),
      ("-----BEGIN ENCRYPTED PRIVATE KEY-----", "-----END ENCRYPTED PRIVATE KEY-----", true),
    ]
    let lines = raw.split(omittingEmptySubsequences: false, whereSeparator: \.isNewline)
      .map { $0.trimmingCharacters(in: .whitespaces) }
      .filter { !$0.isEmpty }
    guard lines.count >= 3,
      let header = lines.first,
      let footer = lines.last,
      let match = allowedPairs.first(where: { $0.0 == header && $0.1 == footer })
    else { return nil }
    var bodyLines = Array(lines.dropFirst().dropLast())
    var headerMeta: [String] = []
    var encrypted = match.2
    if !encrypted && bodyLines.first?.hasPrefix("Proc-Type:") == true {
      let proc = bodyLines.removeFirst()
      guard proc.contains("ENCRYPTED"), proc.utf8.count <= 128,
        let dek = bodyLines.first, dek.hasPrefix("DEK-Info:"), dek.utf8.count <= 128
      else { return nil }
      headerMeta.append(proc)
      headerMeta.append(bodyLines.removeFirst())
      encrypted = true
    }
    guard !bodyLines.isEmpty,
      bodyLines.allSatisfy({ line in
        !line.isEmpty && line.utf8.count <= 128 && !line.contains(":") && !line.contains("-----")
      }),
      let decoded = Data(base64Encoded: bodyLines.joined()),
      !decoded.isEmpty
    else { return nil }
    var output = [header]
    if !headerMeta.isEmpty {
      output.append(contentsOf: headerMeta)
      output.append("")
    }
    output.append(contentsOf: bodyLines)
    output.append(footer)
    return (output.joined(separator: "\n"), encrypted)
  }

  private static func tlsControlKeyPEM(_ bytes: Data, mode: OpenVPNTLSControlMode) -> String? {
    guard let raw = String(data: bytes, encoding: .ascii) else { return nil }
    let lines = raw.split(omittingEmptySubsequences: false, whereSeparator: \.isNewline)
      .map { $0.trimmingCharacters(in: .whitespaces) }
      .filter { !$0.isEmpty && !$0.hasPrefix("#") && !$0.hasPrefix(";") }
    guard lines.count >= 3, let header = lines.first, let footer = lines.last else { return nil }
    let body = Array(lines.dropFirst().dropLast())
    if mode == .tlsCryptV2 {
      guard header == "-----BEGIN OpenVPN tls-crypt-v2 client key-----",
        footer == "-----END OpenVPN tls-crypt-v2 client key-----",
        body.allSatisfy({ !$0.contains("-----") && $0.utf8.count <= 128 }),
        let decoded = Data(base64Encoded: body.joined()), !decoded.isEmpty
      else { return nil }
      return ([header] + body + [footer]).joined(separator: "\n")
    }
    guard header == "-----BEGIN OpenVPN Static key V1-----",
      footer == "-----END OpenVPN Static key V1-----",
      body.allSatisfy({ line in
        !line.isEmpty && line.utf8.count <= 64
          && line.allSatisfy({ $0.isASCII && $0.isHexDigit })
      }),
      body.joined().count == 512
    else { return nil }
    return ([header] + body + [footer]).joined(separator: "\n")
  }

  func request(
    username: String, password: String, privateKeyPassword: String = "",
    proxyPassword: String = "", reconnect: Bool, checkOnly: Bool = false,
    useDaemon: Bool = false
  ) throws -> OpenVPNRequest {
    var endpoint = VPNProfile()
    endpoint.gateway = gateway
    guard endpoint.validationError == nil, let colon = gateway.firstIndex(of: ":"),
      let port = UInt16(gateway[gateway.index(after: colon)...])
    else { throw AppMessage("profile.invalidGateway") }
    let formattedFingerprint: String?
    switch advanced.serverVerification {
    case .disabled:
      formattedFingerprint = nil
    case .caCertificate:
      if ca == nil && !(authMethod.requiresClientCertificate && hasPKCS12) {
        throw AppMessage("manual.caRequired")
      }
      formattedFingerprint = nil
    case .fingerprint:
      guard let fp = OpenVPNServerVerification.colonFormattedSHA256(advanced.serverFingerprint)
      else { throw AppMessage("settings.missingPin") }
      formattedFingerprint = fp
    }
    if authMethod.requiresClientCertificate && !hasPKCS12 {
      guard clientCert != nil else { throw AppMessage("manual.clientCertRequired") }
      guard clientKeyPEM != nil else { throw AppMessage("manual.clientKeyRequired") }
    }
    if tlsControlMode != .none && tlsKeyPEM == nil {
      throw AppMessage("manual.tlsKeyRequired")
    }
    let trimmedCertName = serverCertName.trimmingCharacters(in: .whitespacesAndNewlines)
    if !trimmedCertName.isEmpty {
      guard trimmedCertName.utf8.count <= 253,
        !trimmedCertName.contains("\""), !trimmedCertName.contains("\\"),
        trimmedCertName.rangeOfCharacter(from: .controlCharacters) == nil
      else { throw AppMessage("profile.invalidText") }
    }
    if let mtu, !(1200...1400).contains(mtu) {
      throw AppMessage("manual.invalidMTU")
    }
    if keepaliveInterval != nil || keepaliveTimeout != nil {
      guard let interval = keepaliveInterval, let timeout = keepaliveTimeout,
        (5...300).contains(interval), (15...900).contains(timeout), timeout > interval
      else { throw AppMessage("manual.invalidKeepalive") }
    }
    let proxy = try advanced.proxy.validate()
    if !proxyPassword.isEmpty
      && (proxyPassword.utf8.count > 4096
        || proxyPassword.rangeOfCharacter(from: .controlCharacters) != nil)
    {
      throw AppMessage("profile.invalidText")
    }
    if !privateKeyPassword.isEmpty
      && (privateKeyPassword.utf8.count > 4096
        || privateKeyPassword.rangeOfCharacter(from: .controlCharacters) != nil)
    {
      throw AppMessage("profile.invalidText")
    }
    if !checkOnly && authMethod.requiresClientCertificate && clientKeyEncrypted
      && privateKeyPassword.isEmpty
    {
      throw AppMessage("manual.keyPasswordRequired")
    }
    let needsCredentials = authMethod.requiresCredentials && !checkOnly
    if needsCredentials {
      guard !username.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty, !password.isEmpty,
        [username, password].allSatisfy({
          $0.utf8.count <= 4096 && $0.rangeOfCharacter(from: .controlCharacters) == nil
        })
      else { throw AppMessage("ovpnData.credentials") }
    }
    let host = gateway[..<colon]
    var lines = [
      "client",
      "dev tun",
      "proto \(tcp ? "tcp-client" : "udp")",
      "remote \(host) \(port)",
      "nobind",
    ]
    if advanced.serverVerification == .caCertificate {
      lines.append("remote-cert-tls server")
    }
    if let formattedFingerprint {
      lines.append("peer-fingerprint \(formattedFingerprint)")
    }
    if advanced.serverVerification != .disabled && !trimmedCertName.isEmpty {
      lines.append("verify-x509-name \"\(trimmedCertName)\" name")
    }
    switch tlsVersion {
    case .auto:
      break
    case .tls12:
      lines.append("tls-version-min 1.2")
    case .tls13:
      lines.append("tls-version-min 1.3")
    }
    if cipher != .auto {
      lines.append("data-ciphers \(cipher.rawValue)")
      lines.append("cipher \(cipher.rawValue)")
    }
    if authDigest != .auto {
      lines.append("auth \(authDigest.rawValue)")
    }
    if let mtu {
      lines.append("tun-mtu \(mtu)")
      lines.append("mssfix \(mtu)")
    }
    if let interval = keepaliveInterval, let timeout = keepaliveTimeout {
      lines.append("keepalive \(interval) \(timeout)")
    }
    if authMethod.requiresCredentials {
      lines.append("auth-user-pass")
    }
    if tlsControlMode == .tlsAuth && !tlsKeyDirection.rawValue.isEmpty {
      lines.append("key-direction \(tlsKeyDirection.rawValue)")
    }
    if advanced.serverVerification == .caCertificate, let ca {
      lines.append("<ca>")
      lines.append("-----BEGIN CERTIFICATE-----")
      lines.append(ca.base64EncodedString(options: [.lineLength64Characters, .endLineWithLineFeed]))
      lines.append("-----END CERTIFICATE-----")
      lines.append("</ca>")
    }
    if authMethod.requiresClientCertificate && !hasPKCS12, let clientCert, let clientKeyPEM {
      lines.append("<cert>")
      lines.append("-----BEGIN CERTIFICATE-----")
      lines.append(
        clientCert.base64EncodedString(options: [.lineLength64Characters, .endLineWithLineFeed]))
      lines.append("-----END CERTIFICATE-----")
      lines.append("</cert>")
      lines.append("<key>")
      lines.append(clientKeyPEM)
      lines.append("</key>")
    }
    if tlsControlMode != .none, let tlsKeyPEM {
      lines.append("<\(tlsControlMode.rawValue)>")
      lines.append(tlsKeyPEM)
      lines.append("</\(tlsControlMode.rawValue)>")
    }
    let profile = lines.joined(separator: "\n") + "\n"
    let p12B64 =
      (authMethod.requiresClientCertificate ? pkcs12Data?.base64EncodedString() : nil) ?? ""
    return OpenVPNRequest(
      config: profile,
      username: needsCredentials ? username : "",
      password: needsCredentials ? password : "",
      privateKeyPassword: checkOnly ? "" : privateKeyPassword,
      otp: "",
      protoOverride: "",
      tlsCertProfile: advanced.tlsCertProfile.rawValue,
      proxyHost: proxy.host,
      proxyPort: proxy.port,
      proxyUsername: proxy.username,
      proxyPassword: checkOnly ? "" : proxyPassword,
      pkcs12Base64: p12B64,
      reconnect: reconnect,
      connectTimeout: advanced.connectTimeout,
      enableLegacyAlgorithms: advanced.enableLegacyAlgorithms,
      disableServerCertVerify: advanced.serverVerification == .disabled,
      useDaemon: !checkOnly && useDaemon)
  }
}
