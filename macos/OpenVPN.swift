import AppKit
import Combine
import CryptoKit
import Foundation
import Security

/// Short-lived input for the bundled engine. Neither payload nor credentials
/// belong to the stored reference, preview, diagnostics or user defaults.
struct OpenVPNRequest: Encodable, CustomStringConvertible, CustomDebugStringConvertible {
  let config: String
  let username: String
  let password: String
  let privateKeyPassword: String
  let otp: String
  let protoOverride: String
  let tlsCertProfile: String
  let proxyHost: String
  let proxyPort: String
  let proxyUsername: String
  let proxyPassword: String
  let pkcs12Base64: String
  let reconnect: Bool
  let connectTimeout: Int
  let enableLegacyAlgorithms: Bool
  let disableServerCertVerify: Bool
  let useDaemon: Bool

  init(
    config: String,
    username: String,
    password: String,
    privateKeyPassword: String = "",
    otp: String = "",
    protoOverride: String = "",
    tlsCertProfile: String = "",
    proxyHost: String = "",
    proxyPort: String = "",
    proxyUsername: String = "",
    proxyPassword: String = "",
    pkcs12Base64: String = "",
    reconnect: Bool,
    connectTimeout: Int = 0,
    enableLegacyAlgorithms: Bool = false,
    disableServerCertVerify: Bool = false,
    useDaemon: Bool = false
  ) {
    self.config = config
    self.username = username
    self.password = password
    self.privateKeyPassword = privateKeyPassword
    self.otp = otp
    self.protoOverride = protoOverride
    self.tlsCertProfile = tlsCertProfile
    self.proxyHost = proxyHost
    self.proxyPort = proxyPort
    self.proxyUsername = proxyUsername
    self.proxyPassword = proxyPassword
    self.pkcs12Base64 = pkcs12Base64
    self.reconnect = reconnect
    self.connectTimeout = connectTimeout
    self.enableLegacyAlgorithms = enableLegacyAlgorithms
    self.disableServerCertVerify = disableServerCertVerify
    self.useDaemon = useDaemon
  }

  var description: String { "OpenVPNRequest(redacted)" }
  var debugDescription: String { description }
}

enum DefaultVPNProtocol: String, CaseIterable, Identifiable {
  case h3c
  case openvpn

  var id: Self { self }
  var isOpenVPN: Bool { self == .openvpn }
  var title: String {
    switch self {
    case .h3c: return "H3C SSL"
    case .openvpn: return "OpenVPN"
    }
  }
}

struct OpenVPNProfileItem: Identifiable {
  let id: UUID
  var name: String
  let path: String
  let profile: OVPNProfile
  var reconnect: Bool
  var options: OpenVPNAdvancedOptions

  var fileName: String { URL(fileURLWithPath: path, isDirectory: false).lastPathComponent }
  var effectiveTransport: String {
    options.protoOverride.effectiveTransport(profileTransport: profile.transport)
  }
}

private struct OpenVPNKeychainVault: ProfileVault {
  private func item(_ id: UUID) -> [CFString: Any] {
    [
      kSecClass: kSecClassGenericPassword,
      kSecAttrService: "iNodeClientRust.openvpn.\(id.uuidString)",
      kSecAttrSynchronizable: false,
    ]
  }

  private func check(_ status: OSStatus) throws {
    guard status == errSecSuccess else {
      throw AppMessage("profile.keychainAccess", String(status))
    }
  }

  func read(id: UUID, account: String) throws -> String {
    var query = item(id)
    query[kSecAttrAccount] = account
    query[kSecReturnData] = true
    query[kSecMatchLimit] = kSecMatchLimitOne
    var result: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &result)
    if status == errSecItemNotFound { return "" }
    try check(status)
    guard let data = result as? Data, let value = String(data: data, encoding: .utf8) else {
      throw AppMessage("profile.keychainRead")
    }
    return value
  }

  func write(id: UUID, account: String, password: String) throws {
    let query = item(id)
    let update: [CFString: Any] = [kSecAttrAccount: account, kSecValueData: Data(password.utf8)]
    let status = SecItemUpdate(query as CFDictionary, update as CFDictionary)
    if status == errSecItemNotFound {
      let attributes = query.merging(update) { _, new in new }
      try check(SecItemAdd(attributes as CFDictionary, nil))
    } else {
      try check(status)
    }
  }

  func delete(id: UUID) throws {
    let status = SecItemDelete(item(id) as CFDictionary)
    if status != errSecItemNotFound { try check(status) }
  }
}

@MainActor
final class OpenVPN: ObservableObject {
  @Published private(set) var selected: Bool
  @Published private(set) var protocolOrder: [DefaultVPNProtocol]
  @Published private(set) var enabledProtocols: [DefaultVPNProtocol]
  var defaultProtocol: DefaultVPNProtocol { enabledProtocols.first ?? .h3c }
  var protocolTabOrder: [DefaultVPNProtocol] { enabledProtocols }
  func isProtocolEnabled(_ proto: DefaultVPNProtocol) -> Bool {
    enabledProtocols.contains(proto)
  }
  func canDisableProtocol(_ proto: DefaultVPNProtocol) -> Bool {
    !isProtocolEnabled(proto) || enabledProtocols.count > 1
  }
  @Published var manual = ManualOpenVPN()
  @Published private(set) var manualName: String
  @Published private(set) var manualReconnect: Bool
  var manualTitle: String { manualName.isEmpty ? L("ovpn.manual") : manualName }
  @Published private(set) var profiles: [OpenVPNProfileItem] = []
  @Published private(set) var selectedProfileID: UUID?
  @Published private(set) var useManual = true
  var currentItem: OpenVPNProfileItem? {
    guard !useManual, let id = selectedProfileID else { return nil }
    return profiles.first(where: { $0.id == id })
  }
  var current: OVPNProfile? {
    profiles.first(where: { $0.id == selectedProfileID })?.profile
  }
  var name: String {
    profiles.first(where: { $0.id == selectedProfileID })?.name ?? ""
  }
  var activeTitle: String {
    if useManual { return manualTitle }
    return name.isEmpty ? manualTitle : name
  }
  var activeAuthMethod: OpenVPNAuthMethod {
    useManual ? manual.authMethod : (current?.authMethod ?? .credentials)
  }
  var requiresCredentials: Bool {
    useManual ? manual.authMethod.requiresCredentials : (current?.requiresCredentials == true)
  }
  var needsPrivateKeyPasswordField: Bool {
    useManual ? manual.needsPrivateKeyPasswordField : (current?.requiresPrivateKeyPassword == true)
  }
  var staticChallengePrompt: String? {
    useManual ? nil : current?.staticChallengePrompt
  }
  var activeProxyNeedsPassword: Bool {
    let proxy = useManual ? manual.advanced.proxy : (currentItem?.options.proxy ?? OpenVPNProxyConfig())
    return proxy.enabled && !proxy.username.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
  }
  @Published private(set) var restoreError: AppMessage?
  @Published var username = "" {
    didSet {
      if !username.utf8.elementsEqual(oldValue.utf8) { password = "" }
    }
  }
  @Published var password = ""
  @Published var privateKeyPassword = ""
  @Published var otp = ""
  @Published var proxyPassword = ""
  @Published var saveUsername = true
  @Published var savePassword = false

  /// Active profile's reconnect setting (per-profile, aligned with H3C SSL).
  var reconnect: Bool {
    get {
      if let item = currentItem { return item.reconnect }
      return manualReconnect
    }
    set {
      if let id = currentItem?.id {
        setReconnect(newValue, for: id)
      } else {
        setReconnect(newValue, for: nil)
      }
    }
  }
  var changed: (() -> Void)?

  fileprivate struct Reference: Codable {
    let path: String
    let digest: Data
    var url: URL { URL(fileURLWithPath: path, isDirectory: false) }
  }

  fileprivate struct SavedEntry: Codable {
    let id: UUID
    var name: String
    let path: String
    let digest: Data
    var username: String?
    var saveUsername: Bool?
    var savePassword: Bool?
    var reconnect: Bool?
    var options: OpenVPNAdvancedOptions?
    var url: URL { URL(fileURLWithPath: path, isDirectory: false) }
  }

  private struct ManualPersistedSettings: Codable {
    var gateway: String = ""
    var serverCertName: String = ""
    var tlsControlMode: OpenVPNTLSControlMode = .none
    var tlsKeyDirection: OpenVPNKeyDirection = .one
    var cipher: OpenVPNCipher = .auto
    var authDigest: OpenVPNAuthDigest = .auto
    var mtu: Int? = nil
    var keepaliveInterval: Int? = nil
    var keepaliveTimeout: Int? = nil
    var advanced: OpenVPNAdvancedOptions = OpenVPNAdvancedOptions()

    init(
      gateway: String = "",
      serverCertName: String = "",
      tlsControlMode: OpenVPNTLSControlMode = .none,
      tlsKeyDirection: OpenVPNKeyDirection = .one,
      cipher: OpenVPNCipher = .auto,
      authDigest: OpenVPNAuthDigest = .auto,
      mtu: Int? = nil,
      keepaliveInterval: Int? = nil,
      keepaliveTimeout: Int? = nil,
      advanced: OpenVPNAdvancedOptions = OpenVPNAdvancedOptions()
    ) {
      self.gateway = gateway
      self.serverCertName = serverCertName
      self.tlsControlMode = tlsControlMode
      self.tlsKeyDirection = tlsKeyDirection
      self.cipher = cipher
      self.authDigest = authDigest
      self.mtu = mtu
      self.keepaliveInterval = keepaliveInterval
      self.keepaliveTimeout = keepaliveTimeout
      self.advanced = advanced
    }

    init(from decoder: Decoder) throws {
      let c = try decoder.container(keyedBy: CodingKeys.self)
      gateway = try c.decodeIfPresent(String.self, forKey: .gateway) ?? ""
      serverCertName = try c.decodeIfPresent(String.self, forKey: .serverCertName) ?? ""
      tlsControlMode =
        try c.decodeIfPresent(OpenVPNTLSControlMode.self, forKey: .tlsControlMode) ?? .none
      tlsKeyDirection =
        try c.decodeIfPresent(OpenVPNKeyDirection.self, forKey: .tlsKeyDirection) ?? .one
      cipher = try c.decodeIfPresent(OpenVPNCipher.self, forKey: .cipher) ?? .auto
      authDigest = try c.decodeIfPresent(OpenVPNAuthDigest.self, forKey: .authDigest) ?? .auto
      mtu = try c.decodeIfPresent(Int.self, forKey: .mtu)
      keepaliveInterval = try c.decodeIfPresent(Int.self, forKey: .keepaliveInterval)
      keepaliveTimeout = try c.decodeIfPresent(Int.self, forKey: .keepaliveTimeout)
      advanced =
        try c.decodeIfPresent(OpenVPNAdvancedOptions.self, forKey: .advanced)
        ?? OpenVPNAdvancedOptions()
    }
  }

  @MainActor
  final class ImportCandidate {
    fileprivate let reference: Reference
    private var config: String
    private let options: OpenVPNAdvancedOptions

    fileprivate init(
      _ reference: Reference, _ config: String, options: OpenVPNAdvancedOptions = .importedDefault
    ) {
      self.reference = reference
      self.config = config
      self.options = options
    }

    var request: OpenVPNRequest {
      OpenVPNRequest(
        config: config,
        username: "",
        password: "",
        tlsCertProfile: options.tlsCertProfile.rawValue,
        reconnect: false,
        enableLegacyAlgorithms: options.enableLegacyAlgorithms,
        disableServerCertVerify: options.serverVerification == .disabled)
    }

    // The child receives its own copy synchronously. Only the reference is
    // needed while waiting for Core's result.
    func releaseRequest() { config = "" }
  }

  private static let legacyReferenceKey = "OpenVPNReference.v1"
  private static let profilesKey = "OpenVPNProfiles.v1"
  private static let selectedProfileKey = "OpenVPNSelectedProfile.v1"
  private static let legacyReconnectKey = "OpenVPNReconnect"
  private static let manualNameKey = "OpenVPNManualName"
  private static let manualReconnectKey = "OpenVPNManualReconnect"
  private static let manualTCPKey = "OpenVPNManualTCP"
  private static let manualTLSVersionKey = "OpenVPNManualTLSVersion"
  private static let legacyManualTLS13Key = "OpenVPNManualTLS13Only"
  private static let manualAuthMethodKey = "OpenVPNManualAuthMethod"
  private static let manualSettingsKey = "OpenVPNManualSettings.v1"
  private static let manualUsernameKey = "OpenVPNManualUsername"
  private static let manualSaveUsernameKey = "OpenVPNManualSaveUsername"
  private static let manualSavePasswordKey = "OpenVPNManualSavePassword"
  private static let manualAccountKey = "OpenVPNManualVaultAccount"
  private static let manualVaultID = UUID(uuidString: "00000000-0000-4000-8000-000000000001")!
  private static let defaultProtocolKey = "DefaultVPNProtocol"
  private static let protocolOrderKey = "VPNProtocolOrder.v1"
  private static let enabledProtocolsKey = "EnabledVPNProtocols.v1"
  static var defaultProfilesDirectory: URL {
    LocalConfig.directoryURL.appendingPathComponent("openvpn", isDirectory: true)
  }

  private let defaults: UserDefaults?
  private let vault: ProfileVault
  let profilesDirectory: URL
  private let legacyReconnectDefault: Bool
  private var entries: [SavedEntry] = []
  private weak var pendingImport: ImportCandidate? {
    willSet { pendingImport?.releaseRequest() }
  }

  init(
    defaults: UserDefaults? = .standard,
    vault: ProfileVault? = nil,
    profilesDirectory: URL? = nil
  ) {
    self.defaults = defaults
    self.vault = vault ?? OpenVPNKeychainVault()
    self.profilesDirectory = (profilesDirectory ?? Self.defaultProfilesDirectory).standardizedFileURL
    let legacyReconnect = defaults?.object(forKey: Self.legacyReconnectKey) as? Bool ?? true
    legacyReconnectDefault = legacyReconnect
    manualReconnect =
      defaults?.object(forKey: Self.manualReconnectKey) as? Bool ?? legacyReconnect
    manualName = Self.sanitizedStoredName(defaults?.string(forKey: Self.manualNameKey)) ?? ""
    let resolvedOrder: [DefaultVPNProtocol]
    if let savedOrder = defaults?.stringArray(forKey: Self.protocolOrderKey) {
      var seen = Set<DefaultVPNProtocol>()
      var list: [DefaultVPNProtocol] = []
      for raw in savedOrder {
        if let proto = DefaultVPNProtocol(rawValue: raw), seen.insert(proto).inserted {
          list.append(proto)
        }
      }
      for proto in DefaultVPNProtocol.allCases where seen.insert(proto).inserted {
        list.append(proto)
      }
      resolvedOrder = list
    } else if let raw = defaults?.string(forKey: Self.defaultProtocolKey),
      let savedDefault = DefaultVPNProtocol(rawValue: raw)
    {
      resolvedOrder = savedDefault == .openvpn ? [.openvpn, .h3c] : [.h3c, .openvpn]
    } else {
      resolvedOrder = [.h3c, .openvpn]
    }
    let resolvedEnabled: [DefaultVPNProtocol]
    if let savedEnabled = defaults?.stringArray(forKey: Self.enabledProtocolsKey) {
      let enabledSet = Set(savedEnabled.compactMap(DefaultVPNProtocol.init(rawValue:)))
      let filtered = resolvedOrder.filter { enabledSet.contains($0) }
      resolvedEnabled = filtered.isEmpty ? [resolvedOrder.first ?? .h3c] : filtered
    } else {
      resolvedEnabled = resolvedOrder
    }
    protocolOrder = resolvedOrder
    enabledProtocols = resolvedEnabled
    let resolvedDefault = resolvedEnabled.first ?? .h3c
    if let lastUsed = defaults?.string(forKey: "VPNProtocol"),
      let lastProtocol = DefaultVPNProtocol(rawValue: lastUsed),
      resolvedEnabled.contains(lastProtocol)
    {
      selected = lastProtocol.isOpenVPN
    } else {
      selected = resolvedDefault.isOpenVPN
    }
    manual.tcp = defaults?.object(forKey: Self.manualTCPKey) as? Bool ?? true
    if let rawTLS = defaults?.string(forKey: Self.manualTLSVersionKey),
      let savedTLS = OpenVPNTLSVersion(rawValue: rawTLS)
    {
      manual.tlsVersion = savedTLS
    } else if defaults?.object(forKey: Self.legacyManualTLS13Key) as? Bool == true {
      manual.tlsVersion = .tls13
    } else {
      manual.tlsVersion = .auto
    }
    if let rawAuth = defaults?.string(forKey: Self.manualAuthMethodKey),
      let savedAuth = OpenVPNAuthMethod(rawValue: rawAuth)
    {
      manual.authMethod = savedAuth
    }
    if let data = defaults?.data(forKey: Self.manualSettingsKey),
      let saved = try? JSONDecoder().decode(ManualPersistedSettings.self, from: data)
    {
      if saved.gateway.utf8.count <= 260,
        saved.gateway.rangeOfCharacter(from: .controlCharacters) == nil
      {
        manual.gateway = saved.gateway
      }
      manual.serverCertName = saved.serverCertName
      manual.tlsControlMode = saved.tlsControlMode
      manual.tlsKeyDirection = saved.tlsKeyDirection
      manual.cipher = saved.cipher
      manual.authDigest = saved.authDigest
      manual.mtu = saved.mtu
      manual.keepaliveInterval = saved.keepaliveInterval
      manual.keepaliveTimeout = saved.keepaliveTimeout
      manual.advanced = saved.advanced
    }
    restoreSavedProfiles()
    loadActiveCredentialFields()
  }

  private func persistManualSettings() {
    let safeGateway =
      (manual.gateway.utf8.count <= 260
        && manual.gateway.rangeOfCharacter(from: .controlCharacters) == nil)
      ? manual.gateway : ""
    let payload = ManualPersistedSettings(
      gateway: safeGateway,
      serverCertName: manual.serverCertName,
      tlsControlMode: manual.tlsControlMode,
      tlsKeyDirection: manual.tlsKeyDirection,
      cipher: manual.cipher,
      authDigest: manual.authDigest,
      mtu: manual.mtu,
      keepaliveInterval: manual.keepaliveInterval,
      keepaliveTimeout: manual.keepaliveTimeout,
      advanced: manual.advanced)
    if let data = try? JSONEncoder().encode(payload) {
      defaults?.set(data, forKey: Self.manualSettingsKey)
    }
  }

  func persistManualGateway() {
    persistManualSettings()
  }

  private static func sanitizedStoredName(_ raw: String?) -> String? {
    guard let raw else { return nil }
    let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !trimmed.isEmpty, trimmed.utf8.count <= 1024,
      trimmed.rangeOfCharacter(from: .controlCharacters) == nil
    else { return nil }
    return trimmed
  }

  static func validatedName(_ raw: String) throws -> String {
    let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
    if trimmed.isEmpty { throw AppMessage("profile.nameRequired") }
    if trimmed.utf8.count > 1024 || trimmed.rangeOfCharacter(from: .controlCharacters) != nil {
      throw AppMessage("profile.invalidText")
    }
    return trimmed
  }

  private func activeEntry() -> SavedEntry? {
    guard !useManual, let id = selectedProfileID else { return nil }
    return entries.first(where: { $0.id == id })
  }

  func clearTransientSecrets() {
    password = ""
    privateKeyPassword = ""
    otp = ""
    proxyPassword = ""
  }

  private func loadActiveCredentialFields() {
    clearTransientSecrets()
    if let entry = activeEntry() {
      saveUsername = entry.saveUsername ?? true
      savePassword = saveUsername && (entry.savePassword ?? false)
      username = saveUsername ? (entry.username ?? "") : ""
    } else {
      saveUsername = defaults?.object(forKey: Self.manualSaveUsernameKey) as? Bool ?? true
      savePassword =
        saveUsername && (defaults?.object(forKey: Self.manualSavePasswordKey) as? Bool ?? false)
      username = saveUsername ? (defaults?.string(forKey: Self.manualUsernameKey) ?? "") : ""
    }
  }

  /// Changes whenever the active OpenVPN target or server-verification identity changes,
  /// ensuring in-memory Keychain passwords are cleared and re-isolated across modes.
  var vaultResetToken: String {
    if !useManual, let entry = activeEntry() {
      let mode = (entry.options ?? .importedDefault).serverVerification.rawValue
      return "imported|\(entry.id.uuidString)|\(entry.digest.base64EncodedString())|\(mode)"
    }
    let fp =
      VPNProfile.normalizedPin(
        manual.advanced.serverFingerprint.trimmingCharacters(in: .whitespacesAndNewlines))
      ?? manual.advanced.serverFingerprint
    return
      "manual|\(manual.gateway)|\(manual.tcp)|\(manual.authMethod.rawValue)|\(manual.advanced.serverVerification.rawValue)|\(manual.caDigestHex)|\(fp)|\(manual.clientCertDigestHex)"
  }

  private func currentVaultIdentity() -> (id: UUID, account: String)? {
    let user = username
    guard !user.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return nil }
    if let entry = activeEntry() {
      let digestHex = entry.digest.map { String(format: "%02x", $0) }.joined()
      let verifyMode = (entry.options ?? .importedDefault).serverVerification.rawValue
      let material = [entry.path, digestHex, verifyMode, user].joined(separator: "\0")
      let hash = Data(SHA256.hash(data: Data(material.utf8))).base64EncodedString()
      return (entry.id, hash)
    }
    guard useManual, manual.authMethod.requiresCredentials, !manual.gateway.isEmpty else {
      return nil
    }
    let verificationIdentity: String
    switch manual.advanced.serverVerification {
    case .disabled:
      verificationIdentity = "disabled"
    case .caCertificate:
      if manual.caDigestHex.isEmpty
        && !(manual.authMethod.requiresClientCertificate && manual.hasPKCS12)
      {
        return nil
      }
      verificationIdentity = "ca:" + manual.caDigestHex
    case .fingerprint:
      guard
        let normalized = VPNProfile.normalizedPin(
          manual.advanced.serverFingerprint.trimmingCharacters(in: .whitespacesAndNewlines))
      else { return nil }
      verificationIdentity = "fp:" + normalized
    }
    var parts = [manual.gateway, manual.tcp ? "tcp" : "udp", verificationIdentity, user]
    if manual.authMethod != .credentials {
      guard !manual.clientCertDigestHex.isEmpty else { return nil }
      parts.append(manual.authMethod.rawValue)
      parts.append(manual.clientCertDigestHex)
    }
    let material = parts.joined(separator: "\0")
    let hash = Data(SHA256.hash(data: Data(material.utf8))).base64EncodedString()
    return (Self.manualVaultID, hash)
  }

  private func hasSavedPasswordIdentity() -> Bool {
    guard saveUsername && savePassword, let identity = currentVaultIdentity() else { return false }
    if let entry = activeEntry() {
      return entry.saveUsername == true && entry.savePassword == true
        && (entry.username ?? "").utf8.elementsEqual(username.utf8)
    }
    let storedSaveUser = defaults?.object(forKey: Self.manualSaveUsernameKey) as? Bool ?? false
    let storedSavePass = defaults?.object(forKey: Self.manualSavePasswordKey) as? Bool ?? false
    let storedAccount = defaults?.string(forKey: Self.manualAccountKey)
    return storedSaveUser && storedSavePass && storedAccount == identity.account
  }

  var hasSavedPassword: Bool {
    requiresCredentials && hasSavedPasswordIdentity()
  }

  var hasAnySavedPassword: Bool {
    entries.contains { $0.saveUsername == true && $0.savePassword == true }
      || (defaults?.bool(forKey: Self.manualSavePasswordKey) == true)
  }

  var hasUnsavedCredentialChanges: Bool {
    guard requiresCredentials else { return false }
    if let entry = activeEntry() {
      let baseSaveUser = entry.saveUsername ?? true
      let baseSavePass = baseSaveUser && (entry.savePassword ?? false)
      let baseUser = baseSaveUser ? (entry.username ?? "") : ""
      return saveUsername != baseSaveUser || savePassword != baseSavePass
        || !username.utf8.elementsEqual(baseUser.utf8)
    }
    let baseSaveUser = defaults?.object(forKey: Self.manualSaveUsernameKey) as? Bool ?? true
    let baseSavePass =
      baseSaveUser && (defaults?.object(forKey: Self.manualSavePasswordKey) as? Bool ?? false)
    let baseUser = baseSaveUser ? (defaults?.string(forKey: Self.manualUsernameKey) ?? "") : ""
    return saveUsername != baseSaveUser || savePassword != baseSavePass
      || !username.utf8.elementsEqual(baseUser.utf8)
  }

  func loadSavedPassword() throws -> String {
    guard requiresCredentials, hasSavedPasswordIdentity(), let identity = currentVaultIdentity()
    else { return "" }
    return try vault.read(id: identity.id, account: identity.account)
  }

  func saveCredentials(passwordFromVault: Bool = false) throws {
    guard requiresCredentials else { return }
    let effectiveSavePassword = saveUsername && savePassword
    let effectiveUsername = saveUsername ? username : ""
    if effectiveUsername.utf8.count > 1024
      || effectiveUsername.rangeOfCharacter(from: .controlCharacters) != nil
    {
      throw AppMessage("profile.invalidText")
    }
    if effectiveSavePassword && effectiveUsername.trimmingCharacters(in: .whitespaces).isEmpty {
      throw AppMessage("profile.usernameRequired")
    }
    if effectiveSavePassword && !passwordFromVault && password.isEmpty
      && !hasSavedPasswordIdentity()
    {
      throw AppMessage("profile.passwordRequired")
    }
    if let entry = activeEntry(), let idx = entries.firstIndex(where: { $0.id == entry.id }) {
      let hadSavedPassword = entry.savePassword == true
      if effectiveSavePassword {
        guard let identity = currentVaultIdentity() else {
          throw AppMessage("profile.usernameRequired")
        }
        if !passwordFromVault && !password.isEmpty {
          try vault.write(id: identity.id, account: identity.account, password: password)
        }
      } else if hadSavedPassword {
        try vault.delete(id: entry.id)
      }
      entries[idx].saveUsername = saveUsername
      entries[idx].savePassword = effectiveSavePassword
      entries[idx].username = effectiveUsername.isEmpty ? nil : effectiveUsername
      if !saveUsername {
        savePassword = false
      }
      persistEntries()
      changed?()
    } else if useManual {
      let hadSavedPassword = defaults?.object(forKey: Self.manualSavePasswordKey) as? Bool ?? false
      if effectiveSavePassword {
        guard let identity = currentVaultIdentity() else {
          if manual.gateway.isEmpty {
            throw AppMessage("profile.invalidGateway")
          }
          if manual.advanced.serverVerification == .caCertificate && manual.caDigestHex.isEmpty
            && !manual.hasPKCS12
          {
            throw AppMessage("manual.caRequired")
          }
          if manual.advanced.serverVerification == .fingerprint {
            throw AppMessage("settings.missingPin")
          }
          throw AppMessage("manual.clientCertRequired")
        }
        if !passwordFromVault && !password.isEmpty {
          try vault.write(id: identity.id, account: identity.account, password: password)
        }
        defaults?.set(identity.account, forKey: Self.manualAccountKey)
      } else {
        if hadSavedPassword {
          try vault.delete(id: Self.manualVaultID)
        }
        defaults?.removeObject(forKey: Self.manualAccountKey)
      }
      defaults?.set(saveUsername, forKey: Self.manualSaveUsernameKey)
      defaults?.set(effectiveSavePassword, forKey: Self.manualSavePasswordKey)
      if effectiveUsername.isEmpty {
        defaults?.removeObject(forKey: Self.manualUsernameKey)
      } else {
        defaults?.set(effectiveUsername, forKey: Self.manualUsernameKey)
      }
      if !saveUsername {
        savePassword = false
      }
      changed?()
    }
  }

  private func restoreSavedProfiles() {
    var storedEntries: [SavedEntry] = []
    var migratedLegacy = false
    if let data = defaults?.data(forKey: Self.profilesKey) {
      do {
        storedEntries = try PropertyListDecoder().decode([SavedEntry].self, from: data)
      } catch {
        defaults?.removeObject(forKey: Self.profilesKey)
        restoreError = Self.message(for: OVPNProfile.Failure.changed)
        return
      }
    } else if let legacyData = defaults?.data(forKey: Self.legacyReferenceKey) {
      do {
        let saved = try PropertyListDecoder().decode(Reference.self, from: legacyData)
        let defaultName = saved.url.deletingPathExtension().lastPathComponent
        storedEntries = [
          SavedEntry(
            id: UUID(),
            name: defaultName.isEmpty ? "OpenVPN" : defaultName,
            path: saved.path,
            digest: saved.digest)
        ]
        migratedLegacy = true
      } catch {
        defaults?.removeObject(forKey: Self.legacyReferenceKey)
        restoreError = Self.message(for: OVPNProfile.Failure.changed)
        return
      }
    } else {
      return
    }

    var validEntries: [SavedEntry] = []
    var validItems: [OpenVPNProfileItem] = []
    var seenIDs = Set<UUID>()
    var hadFailure = false
    for var entry in storedEntries {
      guard seenIDs.insert(entry.id).inserted,
        entry.path.hasPrefix("/"),
        entry.digest.count == 32
      else {
        hadFailure = true
        continue
      }
      do {
        let profile = try OVPNProfile.withFile(entry.url, expecting: entry.digest) { value, _, _ in
          value
        }
        let fallbackName = entry.url.deletingPathExtension().lastPathComponent
        entry.name =
          Self.sanitizedStoredName(entry.name)
          ?? (fallbackName.isEmpty ? "OpenVPN" : fallbackName)
        let itemReconnect = entry.reconnect ?? legacyReconnectDefault
        let itemOptions = entry.options ?? .importedDefault
        validEntries.append(entry)
        validItems.append(
          OpenVPNProfileItem(
            id: entry.id, name: entry.name, path: entry.path, profile: profile,
            reconnect: itemReconnect, options: itemOptions))
      } catch {
        try? vault.delete(id: entry.id)
        hadFailure = true
      }
    }

    entries = validEntries
    profiles = validItems

    let savedSelection = defaults?.string(forKey: Self.selectedProfileKey)
    if savedSelection == "manual" {
      useManual = true
      selectedProfileID = validItems.first?.id
    } else if let savedSelection,
      let uuid = UUID(uuidString: savedSelection),
      validItems.contains(where: { $0.id == uuid })
    {
      selectedProfileID = uuid
      useManual = false
    } else if let first = validItems.first {
      selectedProfileID = first.id
      useManual = false
    } else {
      selectedProfileID = nil
      useManual = true
    }

    if hadFailure || migratedLegacy {
      persistEntries()
      if migratedLegacy { defaults?.removeObject(forKey: Self.legacyReferenceKey) }
    }
    if hadFailure {
      restoreError = Self.message(for: OVPNProfile.Failure.changed)
    }
  }

  private func persistEntries() {
    if entries.isEmpty {
      defaults?.removeObject(forKey: Self.profilesKey)
      defaults?.removeObject(forKey: Self.selectedProfileKey)
      defaults?.removeObject(forKey: Self.legacyReferenceKey)
      return
    }
    if let data = try? PropertyListEncoder().encode(entries) {
      defaults?.set(data, forKey: Self.profilesKey)
      defaults?.removeObject(forKey: Self.legacyReferenceKey)
    }
  }

  private func persistSelection() {
    if entries.isEmpty {
      defaults?.removeObject(forKey: Self.selectedProfileKey)
    } else if useManual {
      defaults?.set("manual", forKey: Self.selectedProfileKey)
    } else if let id = selectedProfileID {
      defaults?.set(id.uuidString, forKey: Self.selectedProfileKey)
    }
  }

  private func persistProtocolPreferences() {
    defaults?.set(protocolOrder.map(\.rawValue), forKey: Self.protocolOrderKey)
    defaults?.set(enabledProtocols.map(\.rawValue), forKey: Self.enabledProtocolsKey)
    defaults?.set(defaultProtocol.rawValue, forKey: Self.defaultProtocolKey)
  }

  func selectProtocol(_ value: Bool) {
    let target: DefaultVPNProtocol = value ? .openvpn : .h3c
    guard enabledProtocols.contains(target), selected != value else { return }
    pendingImport = nil
    clearTransientSecrets()
    selected = value
    defaults?.set(target.rawValue, forKey: "VPNProtocol")
    changed?()
  }

  @discardableResult
  func toggleProtocol(_ proto: DefaultVPNProtocol, applyNow: Bool = false) -> Bool {
    var enabledSet = Set(enabledProtocols)
    if enabledSet.contains(proto) {
      guard enabledSet.count > 1 else { return false }
      enabledSet.remove(proto)
    } else {
      enabledSet.insert(proto)
    }
    enabledProtocols = protocolOrder.filter { enabledSet.contains($0) }
    persistProtocolPreferences()
    let current: DefaultVPNProtocol = selected ? .openvpn : .h3c
    if applyNow && !enabledSet.contains(current) {
      selectProtocol(defaultProtocol.isOpenVPN)
    } else {
      changed?()
    }
    return true
  }

  func moveProtocol(
    _ source: DefaultVPNProtocol, to target: DefaultVPNProtocol, applyNow: Bool = false
  ) {
    guard source != target,
      let fromIndex = protocolOrder.firstIndex(of: source),
      let toIndex = protocolOrder.firstIndex(of: target)
    else { return }
    let previousDefault = defaultProtocol
    var nextOrder = protocolOrder
    let moved = nextOrder.remove(at: fromIndex)
    nextOrder.insert(moved, at: toIndex)
    let enabledSet = Set(enabledProtocols)
    protocolOrder = nextOrder
    enabledProtocols = nextOrder.filter { enabledSet.contains($0) }
    persistProtocolPreferences()
    if applyNow && defaultProtocol != previousDefault {
      selectProtocol(defaultProtocol.isOpenVPN)
    } else {
      changed?()
    }
  }

  func setDefaultProtocol(_ value: DefaultVPNProtocol, applyNow: Bool = false) {
    var nextOrder = protocolOrder
    if let index = nextOrder.firstIndex(of: value) {
      nextOrder.remove(at: index)
    }
    nextOrder.insert(value, at: 0)
    var enabledSet = Set(enabledProtocols)
    enabledSet.insert(value)
    protocolOrder = nextOrder
    enabledProtocols = nextOrder.filter { enabledSet.contains($0) }
    persistProtocolPreferences()
    if applyNow {
      selectProtocol(value.isOpenVPN)
    } else {
      changed?()
    }
  }

  func ensureSelectedProtocolEnabled() {
    let current: DefaultVPNProtocol = selected ? .openvpn : .h3c
    if !enabledProtocols.contains(current) {
      selectProtocol(defaultProtocol.isOpenVPN)
    }
  }

  func setManual(_ enabled: Bool) {
    guard useManual != enabled, enabled || selectedProfileID != nil else { return }
    useManual = enabled
    loadActiveCredentialFields()
    persistSelection()
    changed?()
  }

  func selectProfile(id: UUID?) {
    if let id {
      guard profiles.contains(where: { $0.id == id }) else { return }
      guard useManual || selectedProfileID != id else { return }
      selectedProfileID = id
      useManual = false
      restoreError = nil
      loadActiveCredentialFields()
      persistSelection()
      changed?()
    } else {
      setManual(true)
    }
  }

  func setManualTransport(tcp: Bool) {
    guard manual.tcp != tcp else { return }
    manual.tcp = tcp
    defaults?.set(tcp, forKey: Self.manualTCPKey)
    changed?()
  }

  func setManualTLSVersion(_ version: OpenVPNTLSVersion) {
    guard manual.tlsVersion != version else { return }
    manual.tlsVersion = version
    defaults?.set(version.rawValue, forKey: Self.manualTLSVersionKey)
    defaults?.removeObject(forKey: Self.legacyManualTLS13Key)
    changed?()
  }

  func setManualAuthMethod(_ method: OpenVPNAuthMethod) {
    guard manual.authMethod != method else { return }
    manual.authMethod = method
    defaults?.set(method.rawValue, forKey: Self.manualAuthMethodKey)
    if !method.requiresClientCertificate {
      manual.clearClientKeyMaterial()
      privateKeyPassword = ""
    }
    if !method.requiresCredentials {
      password = ""
    }
    changed?()
  }

  func updateManualProtocolSettings(
    serverCertName: String,
    tlsControlMode: OpenVPNTLSControlMode,
    tlsKeyDirection: OpenVPNKeyDirection,
    cipher: OpenVPNCipher,
    authDigest: OpenVPNAuthDigest,
    mtu: Int?,
    keepaliveInterval: Int?,
    keepaliveTimeout: Int?,
    advanced: OpenVPNAdvancedOptions
  ) {
    let modeChanged = manual.tlsControlMode != tlsControlMode
    manual.serverCertName = serverCertName
    manual.tlsControlMode = tlsControlMode
    manual.tlsKeyDirection = tlsKeyDirection
    if modeChanged {
      manual.clearTLSKeyMaterial()
    }
    manual.cipher = cipher
    manual.authDigest = authDigest
    manual.mtu = mtu
    manual.keepaliveInterval = keepaliveInterval
    manual.keepaliveTimeout = keepaliveTimeout
    manual.advanced = advanced
    persistManualSettings()
    changed?()
  }

  func setReconnect(_ value: Bool, for id: UUID?) {
    if let id {
      guard let idx = entries.firstIndex(where: { $0.id == id }),
        let itemIdx = profiles.firstIndex(where: { $0.id == id })
      else { return }
      guard profiles[itemIdx].reconnect != value else { return }
      entries[idx].reconnect = value
      profiles[itemIdx].reconnect = value
      persistEntries()
      changed?()
    } else {
      guard manualReconnect != value else { return }
      manualReconnect = value
      defaults?.set(value, forKey: Self.manualReconnectKey)
      changed?()
    }
  }

  func applyManualCADraft(_ draft: ManualOpenVPN.CADraft?) {
    guard manual.caDraft != draft else { return }
    manual.applyCADraft(draft)
    changed?()
  }

  func setImportedOptions(_ options: OpenVPNAdvancedOptions, for id: UUID) {
    guard let idx = entries.firstIndex(where: { $0.id == id }),
      let itemIdx = profiles.firstIndex(where: { $0.id == id })
    else { return }
    guard profiles[itemIdx].options != options else { return }
    let prevVerify = (entries[idx].options ?? .importedDefault).serverVerification
    if prevVerify != options.serverVerification && entries[idx].savePassword == true {
      entries[idx].savePassword = false
      try? vault.delete(id: id)
    }
    entries[idx].options = options
    profiles[itemIdx].options = options
    if !useManual && selectedProfileID == id && prevVerify != options.serverVerification {
      savePassword = false
      password = ""
    }
    persistEntries()
    changed?()
  }

  func renameProfile(id: UUID?, name rawName: String) throws {
    let trimmed = try Self.validatedName(rawName)
    if let id {
      guard let idx = entries.firstIndex(where: { $0.id == id }),
        let itemIdx = profiles.firstIndex(where: { $0.id == id })
      else { return }
      guard !entries[idx].name.utf8.elementsEqual(trimmed.utf8) else { return }
      entries[idx].name = trimmed
      profiles[itemIdx].name = trimmed
      persistEntries()
      changed?()
    } else {
      guard !manualTitle.utf8.elementsEqual(trimmed.utf8) else { return }
      manualName = trimmed
      defaults?.set(trimmed, forKey: Self.manualNameKey)
      changed?()
    }
  }

  func connectionRequest(checkOnly: Bool, useDaemon: Bool = false) throws -> OpenVPNRequest {
    if useManual {
      return try manual.request(
        username: username,
        password: password,
        privateKeyPassword: privateKeyPassword,
        proxyPassword: proxyPassword,
        reconnect: manualReconnect,
        checkOnly: checkOnly,
        useDaemon: useDaemon)
    }
    return try request(checkOnly: checkOnly, useDaemon: useDaemon)
  }

  func prepareImport(_ url: URL, options: OpenVPNAdvancedOptions? = nil) throws -> ImportCandidate {
    pendingImport = nil
    let candidate = try OVPNProfile.withFile(url) { _, digest, bytes in
      guard let config = String(bytes: bytes, encoding: .utf8) else {
        throw OVPNProfile.Failure.invalid
      }
      return ImportCandidate(
        Reference(path: url.path, digest: digest), config, options: options ?? .importedDefault)
    }
    pendingImport = candidate
    return candidate
  }

  func cancelImport(_ candidate: ImportCandidate) {
    if pendingImport === candidate { pendingImport = nil }
  }

  private func isManagedFile(_ path: String) -> Bool {
    let fileDir = URL(fileURLWithPath: path, isDirectory: false)
      .standardizedFileURL
      .deletingLastPathComponent()
    return fileDir.path == profilesDirectory.path
  }

  private static func sanitizedFileStem(_ raw: String) -> String {
    let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
    var scalars: [UnicodeScalar] = []
    for scalar in trimmed.unicodeScalars {
      if scalar.value < 32 || scalar.value == 127 || scalar == "/" || scalar == ":"
        || scalar == "\\"
      {
        continue
      }
      scalars.append(scalar)
    }
    var stem = String(String.UnicodeScalarView(scalars))
      .trimmingCharacters(in: CharacterSet(charactersIn: ". "))
    while stem.utf8.count > 64 {
      stem.removeLast()
    }
    stem = stem.trimmingCharacters(in: CharacterSet(charactersIn: ". "))
    return stem.isEmpty ? "openvpn" : stem
  }

  private func openManagedDirectoryFD() throws -> Int32 {
    let dirFlags = O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW_ANY
    let parentURL = profilesDirectory.deletingLastPathComponent()
    let name = profilesDirectory.lastPathComponent
    guard !name.isEmpty, name != ".", name != "..", !name.contains("/") else {
      throw OVPNProfile.Failure.unsafe
    }
    if profilesDirectory.path == Self.defaultProfilesDirectory.path {
      _ = try LocalConfig().ensureDirectory()
    } else {
      try FileManager.default.createDirectory(
        at: parentURL, withIntermediateDirectories: true,
        attributes: [.posixPermissions: 0o700])
    }
    let parentFD = open(parentURL.path, dirFlags)
    guard parentFD >= 0 else { throw OVPNProfile.Failure.unsafe }
    defer { close(parentFD) }
    guard mkdirat(parentFD, name, 0o700) == 0 || errno == EEXIST else {
      throw OVPNProfile.Failure.unsafe
    }
    let fd = openat(parentFD, name, dirFlags)
    guard fd >= 0 else { throw OVPNProfile.Failure.unsafe }
    var info = stat()
    guard fstat(fd, &info) == 0,
      info.st_mode & S_IFMT == S_IFDIR,
      info.st_uid == geteuid(),
      info.st_mode & 0o7777 == 0o700
    else {
      close(fd)
      throw OVPNProfile.Failure.unsafe
    }
    return fd
  }

  private func storeManagedCopy(
    from sourceURL: URL, expectedDigest: Data
  ) throws -> (profile: OVPNProfile, path: String, digest: Data, createdNewFile: Bool) {
    if isManagedFile(sourceURL.path) {
      let profile = try OVPNProfile.withFile(sourceURL, expecting: expectedDigest) { value, _, _ in
        value
      }
      return (profile, sourceURL.standardizedFileURL.path, expectedDigest, false)
    }

    var buffer: [UInt8] = try OVPNProfile.withFile(
      sourceURL, expecting: expectedDigest
    ) { _, _, content in
      Array(content)
    }
    defer {
      buffer.withUnsafeMutableBytes { _ = memset_s($0.baseAddress, $0.count, 0, $0.count) }
    }
    let managedDigest = Data(SHA256.hash(data: buffer))
    let dirFD = try openManagedDirectoryFD()
    defer { close(dirFD) }

    let stem = Self.sanitizedFileStem(sourceURL.deletingPathExtension().lastPathComponent)
    for index in 1...999 {
      let filename = index == 1 ? "\(stem).ovpn" : "\(stem)-\(index).ovpn"
      let fd = openat(
        dirFD, filename, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0o600)
      if fd < 0 {
        if errno == EEXIST { continue }
        throw OVPNProfile.Failure.unsafe
      }
      var written = 0
      var failed = false
      buffer.withUnsafeBytes { raw in
        guard let base = raw.baseAddress else { return }
        while written < buffer.count {
          let n = Darwin.write(fd, base.advanced(by: written), buffer.count - written)
          if n <= 0 {
            if n < 0 && errno == EINTR { continue }
            failed = true
            break
          }
          written += n
        }
      }
      if !failed {
        _ = fsync(fd)
      }
      close(fd)
      if failed {
        unlinkat(dirFD, filename, 0)
        throw OVPNProfile.Failure.unsafe
      }
      let destURL = profilesDirectory.appendingPathComponent(filename, isDirectory: false)
      do {
        let verified = try OVPNProfile.withFile(destURL, expecting: managedDigest) { value, _, _ in
          value
        }
        return (verified, destURL.path, managedDigest, true)
      } catch {
        unlinkat(dirFD, filename, 0)
        throw OVPNProfile.Failure.unsafe
      }
    }
    throw OVPNProfile.Failure.unsafe
  }

  private func removeManagedFileIfUnreferenced(_ path: String, keeping remaining: [SavedEntry]) {
    guard isManagedFile(path), !remaining.contains(where: { $0.path == path }) else { return }
    let filename = URL(fileURLWithPath: path, isDirectory: false).lastPathComponent
    guard !filename.isEmpty, filename != ".", filename != "..", !filename.contains("/") else {
      return
    }
    guard let dirFD = try? openManagedDirectoryFD() else { return }
    defer { close(dirFD) }
    _ = unlinkat(dirFD, filename, 0)
  }

  // Called only after the signed engine finishes a successful Core preflight.
  // A stale result or file change must leave the user's previous selection intact.
  func commitImport(_ candidate: ImportCandidate, selectAfterImport: Bool = true) throws {
    guard pendingImport === candidate else { throw OVPNProfile.Failure.changed }
    pendingImport = nil
    let saved = candidate.reference
    let stored: (profile: OVPNProfile, path: String, digest: Data, createdNewFile: Bool)
    do {
      stored = try storeManagedCopy(from: saved.url, expectedDigest: saved.digest)
    } catch {
      throw OVPNProfile.Failure.changed
    }

    var nextEntries = entries
    var nextProfiles = profiles
    let targetID: UUID
    if let idx = nextEntries.firstIndex(where: { $0.path == stored.path }) {
      let existing = nextEntries[idx]
      let digestChanged = existing.digest != stored.digest
      if digestChanged && existing.savePassword == true {
        try? vault.delete(id: existing.id)
      }
      let itemReconnect = existing.reconnect ?? legacyReconnectDefault
      let itemOptions = existing.options ?? .importedDefault
      let updated = SavedEntry(
        id: existing.id, name: existing.name, path: stored.path, digest: stored.digest,
        username: existing.username, saveUsername: existing.saveUsername,
        savePassword: digestChanged ? false : existing.savePassword,
        reconnect: existing.reconnect, options: existing.options)
      nextEntries[idx] = updated
      if let itemIdx = nextProfiles.firstIndex(where: { $0.id == existing.id }) {
        nextProfiles[itemIdx] = OpenVPNProfileItem(
          id: existing.id, name: existing.name, path: stored.path, profile: stored.profile,
          reconnect: itemReconnect, options: itemOptions)
      }
      targetID = existing.id
    } else {
      let baseName = saved.url.deletingPathExtension().lastPathComponent
      let entry = SavedEntry(
        id: UUID(),
        name: baseName.isEmpty ? "OpenVPN" : baseName,
        path: stored.path,
        digest: stored.digest)
      nextEntries.append(entry)
      nextProfiles.append(
        OpenVPNProfileItem(
          id: entry.id, name: entry.name, path: stored.path, profile: stored.profile,
          reconnect: legacyReconnectDefault, options: .importedDefault))
      targetID = entry.id
    }

    do {
      let data = try PropertyListEncoder().encode(nextEntries)
      defaults?.set(data, forKey: Self.profilesKey)
      defaults?.removeObject(forKey: Self.legacyReferenceKey)
    } catch {
      if stored.createdNewFile {
        removeManagedFileIfUnreferenced(stored.path, keeping: entries)
      }
      throw error
    }
    entries = nextEntries
    profiles = nextProfiles
    if selectAfterImport {
      selectedProfileID = targetID
      useManual = false
    }
    restoreError = nil
    if selectAfterImport || (!useManual && selectedProfileID == targetID) {
      loadActiveCredentialFields()
    }
    persistSelection()
    changed?()
  }

  func forget(id: UUID? = nil) {
    pendingImport = nil
    let target = id ?? selectedProfileID
    guard let target else {
      useManual = true
      loadActiveCredentialFields()
      restoreError = nil
      changed?()
      return
    }
    let removedPaths = entries.filter { $0.id == target }.map(\.path)
    try? vault.delete(id: target)
    entries.removeAll { $0.id == target }
    profiles.removeAll { $0.id == target }
    for path in removedPaths {
      removeManagedFileIfUnreferenced(path, keeping: entries)
    }
    if selectedProfileID == target {
      if let first = profiles.first {
        selectedProfileID = first.id
        useManual = false
      } else {
        selectedProfileID = nil
        useManual = true
      }
    }
    loadActiveCredentialFields()
    restoreError = nil
    persistEntries()
    persistSelection()
    changed?()
  }

  func request(checkOnly: Bool = false, useDaemon: Bool = false) throws -> OpenVPNRequest {
    guard let entry = activeEntry(), let item = currentItem else {
      throw OVPNProfile.Failure.missing
    }
    let config: String
    let profile: OVPNProfile
    do {
      (profile, config) = try OVPNProfile.withFile(entry.url, expecting: entry.digest) {
        value, _, bytes in
        guard let text = String(bytes: bytes, encoding: .utf8) else {
          throw OVPNProfile.Failure.invalid
        }
        return (value, text)
      }
    } catch {
      let editedManagedFile =
        isManagedFile(entry.path) && FileManager.default.fileExists(atPath: entry.path)
      if !editedManagedFile {
        try? vault.delete(id: entry.id)
        entries.removeAll { $0.id == entry.id }
        profiles.removeAll { $0.id == entry.id }
        if let first = profiles.first {
          selectedProfileID = first.id
          useManual = false
        } else {
          selectedProfileID = nil
          useManual = true
        }
        persistEntries()
        persistSelection()
      }
      loadActiveCredentialFields()
      restoreError = Self.message(for: OVPNProfile.Failure.changed)
      changed?()
      throw OVPNProfile.Failure.changed
    }
    let options = item.options
    let proxy = try options.proxy.validate()
    if !proxyPassword.isEmpty
      && (proxyPassword.utf8.count > 4096
        || proxyPassword.rangeOfCharacter(from: .controlCharacters) != nil)
    {
      throw AppMessage("profile.invalidText")
    }
    if !checkOnly && profile.requiresPrivateKeyPassword {
      guard !privateKeyPassword.isEmpty,
        privateKeyPassword.utf8.count <= 4096,
        privateKeyPassword.rangeOfCharacter(from: .controlCharacters) == nil
      else { throw AppMessage("manual.keyPasswordRequired") }
    }
    let trimmedOTP = otp.trimmingCharacters(in: .whitespacesAndNewlines)
    if !checkOnly && profile.staticChallengePrompt != nil {
      guard !trimmedOTP.isEmpty,
        trimmedOTP.utf8.count <= 256,
        trimmedOTP.rangeOfCharacter(from: .controlCharacters) == nil
      else { throw AppMessage("ovpn.challengeRequired") }
    }
    let needsCredentials = profile.requiresCredentials && !checkOnly
    if needsCredentials {
      guard !username.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty, !password.isEmpty,
        [username, password].allSatisfy({
          $0.utf8.count <= 4096 && $0.rangeOfCharacter(from: .controlCharacters) == nil
        })
      else { throw OVPNProfile.Failure.credentials }
    }
    return OpenVPNRequest(
      config: config,
      username: needsCredentials ? username : "",
      password: needsCredentials ? password : "",
      privateKeyPassword: checkOnly ? "" : privateKeyPassword,
      otp: checkOnly ? "" : trimmedOTP,
      protoOverride: options.protoOverride.rawValue,
      tlsCertProfile: options.tlsCertProfile.rawValue,
      proxyHost: proxy.host,
      proxyPort: proxy.port,
      proxyUsername: proxy.username,
      proxyPassword: checkOnly ? "" : proxyPassword,
      pkcs12Base64: "",
      reconnect: item.reconnect,
      connectTimeout: options.connectTimeout,
      enableLegacyAlgorithms: options.enableLegacyAlgorithms,
      disableServerCertVerify: options.serverVerification == .disabled,
      useDaemon: !checkOnly && useDaemon)
  }

  enum RevealTarget: Equatable {
    case file(URL)
    case directory(URL)
  }

  static func revealTarget(forPath path: String) -> RevealTarget? {
    guard path.hasPrefix("/"), !path.utf8.contains(0) else { return nil }
    let url = URL(fileURLWithPath: path, isDirectory: false)
    let fm = FileManager.default
    var isDir: ObjCBool = false
    if fm.fileExists(atPath: url.path, isDirectory: &isDir), !isDir.boolValue {
      return .file(url)
    }
    let folder = url.deletingLastPathComponent()
    if fm.fileExists(atPath: folder.path, isDirectory: &isDir), isDir.boolValue {
      return .directory(folder)
    }
    return nil
  }

  @discardableResult
  static func revealFileInFinder(path: String) -> Bool {
    guard let target = revealTarget(forPath: path) else { return false }
    switch target {
    case .file(let url):
      NSWorkspace.shared.activateFileViewerSelecting([url])
      return true
    case .directory(let folder):
      return NSWorkspace.shared.open(folder)
    }
  }

  static func message(for error: Error) -> AppMessage {
    switch error {
    case OVPNProfile.Failure.invalid: return AppMessage("ovpnData.invalid")
    case OVPNProfile.Failure.unsafe: return AppMessage("ovpnData.unsafe")
    case OVPNProfile.Failure.unsupported: return AppMessage("ovpnData.unsupported")
    case OVPNProfile.Failure.routes: return AppMessage("ovpnData.routes")
    case OVPNProfile.Failure.changed: return AppMessage("ovpnData.changed")
    case OVPNProfile.Failure.credentials: return AppMessage("ovpnData.credentials")
    case OVPNProfile.Failure.missing: return AppMessage("ovpnData.missing")
    default: return AppMessage("ovpnData.invalid")
    }
  }
}
