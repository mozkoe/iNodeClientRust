import Combine
import CryptoKit
import Darwin
import Foundation
import Security

struct VPNProfile: Identifiable, Codable, Equatable {
  var id = UUID()
  var name: String
  var gateway = ""
  var username = ""
  var domain = ""
  enum ServerVerification: String, Codable {
    case system, pinned, disabled

    @MainActor var title: String {
      switch self {
      case .system: return L("settings.system")
      case .pinned: return L("settings.usePin")
      case .disabled: return L("settings.disableVerification")
      }
    }
  }
  private(set) var serverVerification: ServerVerification = .disabled
  var pin = "" {
    didSet {
      if !pin.isEmpty {
        serverVerification = .pinned
      } else if serverVerification == .pinned {
        serverVerification = .system
      }
    }
  }
  var saveUsername = true
  var savePassword = false
  var reconnect = true
  var tls12Only = true
  // Retained only for existing config.cfg files. It never changes certificate validation.
  var legacyVerifyServer: Bool?
  var reviewImportedGateway = false
  var needsGatewayReview: Bool { reviewImportedGateway && serverVerification == .system }

  init() { name = L("profile.name") }

  private enum OldKey: String, CodingKey { case requiresPin }

  init(from decoder: Decoder) throws {
    let data = try decoder.container(keyedBy: CodingKeys.self)
    let old = try decoder.container(keyedBy: OldKey.self)
    id = try data.decode(UUID.self, forKey: .id)
    name = try data.decode(String.self, forKey: .name)
    gateway = try data.decode(String.self, forKey: .gateway)
    username = try data.decode(String.self, forKey: .username)
    domain = try data.decode(String.self, forKey: .domain)
    pin = try data.decode(String.self, forKey: .pin)
    saveUsername = try data.decode(Bool.self, forKey: .saveUsername)
    savePassword = try data.decode(Bool.self, forKey: .savePassword)
    reconnect = try data.decode(Bool.self, forKey: .reconnect)
    tls12Only = try data.decode(Bool.self, forKey: .tls12Only)
    legacyVerifyServer = try data.decodeIfPresent(Bool.self, forKey: .legacyVerifyServer)
    reviewImportedGateway =
      try data.decodeIfPresent(Bool.self, forKey: .reviewImportedGateway)
      ?? old.decodeIfPresent(Bool.self, forKey: .requiresPin) ?? false
    serverVerification =
      try data.decodeIfPresent(ServerVerification.self, forKey: .serverVerification)
      ?? (pin.isEmpty ? .system : .pinned)
    let validVerification: Bool
    switch serverVerification {
    case .system, .disabled: validVerification = pin.isEmpty
    case .pinned: validVerification = !pin.isEmpty
    }
    guard validVerification,
      saveUsername || (username.isEmpty && !savePassword)
    else {
      throw AppMessage("profile.inconsistentSettings")
    }
  }

  static func normalizedPin(_ value: String) -> String? {
    let parts = value.split(separator: ":", omittingEmptySubsequences: false)
    let grouped = parts.count == 32 && parts.allSatisfy { $0.utf8.count == 2 }
    let raw = parts.count == 1 && value.utf8.count == 64
    guard (grouped || raw) && parts.joined().allSatisfy({ $0.isASCII && $0.isHexDigit }) else {
      return nil
    }
    return parts.joined().lowercased()
  }

  // Work on a copy so testing a different mode never changes the saved pin.
  func usingVerification(_ mode: ServerVerification, originalPin: String) throws -> Self {
    var candidate = self
    switch mode {
    case .system:
      candidate.pin = ""
      candidate.serverVerification = .system
    case .disabled:
      candidate.pin = ""
      candidate.serverVerification = .disabled
    case .pinned:
      guard
        let normalized = Self.normalizedPin(
          pin.trimmingCharacters(in: .whitespacesAndNewlines))
      else { throw AppMessage("settings.missingPin") }
      // Existing Keychain accounts include the exact bytes of the stored pin.
      candidate.pin = Self.normalizedPin(originalPin) == normalized ? originalPin : normalized
    }
    return candidate
  }

  func verificationTarget() -> Self {
    var target = VPNProfile()
    target.id = id
    target.gateway = gateway
    target.pin = pin
    target.serverVerification = serverVerification
    target.tls12Only = tls12Only
    target.reconnect = false
    return target
  }

  var validationError: AppMessage? {
    if name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
      return AppMessage("profile.nameRequired")
    }
    if [name, username, domain, gateway, pin].contains(where: {
      $0.utf8.count > 1024 || $0.rangeOfCharacter(from: .controlCharacters) != nil
    }) {
      return AppMessage("profile.invalidText")
    }
    if !Self.validGateway(gateway) { return AppMessage("profile.invalidGateway") }
    if !pin.isEmpty && Self.normalizedPin(pin) == nil {
      return AppMessage("profile.invalidFingerprint")
    }
    if savePassword && saveUsername && username.trimmingCharacters(in: .whitespaces).isEmpty {
      return AppMessage("profile.usernameRequired")
    }
    return nil
  }

  private static func validGateway(_ value: String) -> Bool {
    let pair = value.split(separator: ":", omittingEmptySubsequences: false)
    guard pair.count == 2, pair[1].utf8.allSatisfy({ (48...57).contains($0) }),
      let port = UInt16(pair[1]), port > 0, pair[0].utf8.count <= 253
    else { return false }
    let host = pair[0]
    if host.allSatisfy({ $0.isNumber || $0 == "." }) {
      var address = in_addr()
      guard inet_pton(AF_INET, String(host), &address) == 1 else { return false }
      let ip = UInt32(bigEndian: address.s_addr)
      return ip != 0 && ip >> 24 != 127 && ip >> 16 != 0xa9fe && ip >> 28 < 14
    }
    return host.split(separator: ".", omittingEmptySubsequences: false).allSatisfy { label in
      (1...63).contains(label.utf8.count) && label.first != "-" && label.last != "-"
        && label.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-") }
    }
  }

  // Exact bytes matter even for canonically equivalent Unicode usernames.
  // Validation excludes NUL, so a field cannot shift the identity boundary.
  fileprivate var account: String { account(confirmedLeaf: nil) }

  fileprivate func account(confirmedLeaf: String?) -> String {
    var fields = [gateway, username, domain, pin]
    switch serverVerification {
    case .system:
      if let confirmedLeaf { fields.append(confirmedLeaf) }
    case .pinned:
      break
    case .disabled:
      fields.append("disabled")
    }
    let identity = fields.joined(separator: "\0")
    return Data(SHA256.hash(data: Data(identity.utf8))).base64EncodedString()
  }
}

protocol ProfilePreferences {
  func fingerprint(for gateway: String) throws -> GatewayFingerprint?
  func data(forKey key: String) throws -> Data?
  func set(_ value: Any?, forKey key: String) throws
}

protocol ProfileVault {
  func read(id: UUID, account: String) throws -> String
  func write(id: UUID, account: String, password: String) throws
  func delete(id: UUID) throws
}

private struct KeychainVault: ProfileVault {
  // One item per profile. A single SecItemUpdate replaces both the identity
  // and the password, so a failed change leaves the previous pair intact.
  private func item(_ id: UUID) -> [CFString: Any] {
    [
      kSecClass: kSecClassGenericPassword,
      kSecAttrService: "iNodeClientRust.vpn.\(id.uuidString)",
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

/// Tracks explicit user opt-in for macOS Keychain access so the app never
/// requests Keychain permission automatically on first launch.
@MainActor
final class KeychainAuthorization: ObservableObject {
  private static let authorizedKey = "KeychainAccessAuthorized.v1"
  private let defaults: UserDefaults?
  @Published private(set) var isAuthorized: Bool

  init(defaults: UserDefaults? = .standard, migrateFromExistingSavedPasswords: Bool = false) {
    self.defaults = defaults
    if let stored = defaults?.object(forKey: Self.authorizedKey) as? Bool {
      self.isAuthorized = stored
    } else if migrateFromExistingSavedPasswords {
      self.isAuthorized = true
      defaults?.set(true, forKey: Self.authorizedKey)
    } else {
      self.isAuthorized = false
    }
  }

  func authorize() {
    guard !isAuthorized else { return }
    isAuthorized = true
    defaults?.set(true, forKey: Self.authorizedKey)
  }

  func revoke() {
    guard isAuthorized else { return }
    isAuthorized = false
    defaults?.set(false, forKey: Self.authorizedKey)
  }
}

@MainActor
final class ProfileStore: ObservableObject {
  @Published private(set) var profiles: [VPNProfile] = []
  var changed: (() -> Void)?
  private enum LoadIssue { case read, rollback }
  private var loadIssue: LoadIssue?
  var loadProblem: String? { loadFailure?.text }
  var loadFailure: AppMessage? {
    switch loadIssue {
    case .read: return AppMessage("config.readFailed")
    case .rollback: return AppMessage("config.rollbackFailed")
    case nil: return nil
    }
  }
  private let preferences: ProfilePreferences
  private let vault: ProfileVault
  private let preferenceName = "VPNProfiles.v1"

  convenience init() {
    #if PREVIEW
      let dir = URL(fileURLWithPath: "/private/tmp").appendingPathComponent(UUID().uuidString)
      self.init(
        preferences: LocalConfig(directory: dir, priorPreferences: { nil }), vault: KeychainVault())
      try? FileManager.default.removeItem(at: dir)
    #else
      self.init(preferences: LocalConfig(), vault: KeychainVault())
    #endif
  }

  init(preferences: ProfilePreferences, vault: ProfileVault) {
    self.preferences = preferences
    self.vault = vault
    do {
      guard let data = try preferences.data(forKey: preferenceName) else { return }
      let saved = try JSONDecoder().decode([VPNProfile].self, from: data)
      guard Set(saved.map(\.id)).count == saved.count,
        saved.allSatisfy({ $0.validationError == nil })
      else {
        throw AppMessage("profile.invalid")
      }
      profiles = saved
    } catch {
      loadIssue = .read
    }
  }

  private func commit(_ next: [VPNProfile], updateVault: () throws -> Void) throws {
    if let loadFailure { throw loadFailure }
    let old = try JSONEncoder().encode(profiles)
    try preferences.set(try JSONEncoder().encode(next), forKey: preferenceName)
    do {
      try updateVault()
    } catch {
      do { try preferences.set(old, forKey: preferenceName) } catch {
        loadIssue = .rollback
        throw loadFailure!
      }
      throw error
    }
    profiles = next
    changed?()
  }

  private func savedIdentity(_ profile: VPNProfile) -> Bool {
    profile.saveUsername && profile.savePassword && profile.validationError == nil
      && profiles.contains {
        $0.id == profile.id && $0.saveUsername && $0.savePassword && $0.account == profile.account
      }
  }

  func hasSavedPassword(for profile: VPNProfile) -> Bool {
    savedIdentity(profile)
  }

  var hasAnySavedPassword: Bool {
    profiles.contains { $0.saveUsername && $0.savePassword }
  }

  // A confirmed leaf is an additional Keychain identity boundary. Never
  // fall back to an older account on rotation or use an unverified record.
  private func vaultAccount(_ profile: VPNProfile, expected: String? = nil) throws -> String {
    guard profile.serverVerification == .system else {
      guard expected == nil else { throw AppMessage("cert.changedDuringCheck") }
      return profile.account
    }
    let record = try preferences.fingerprint(for: profile.gateway)
    let digest = record?.systemVerified == true ? record?.sha256 : nil
    if let expected, digest != expected { throw AppMessage("cert.changedDuringCheck") }
    return profile.account(confirmedLeaf: digest)
  }

  func password(for profile: VPNProfile) throws -> String {
    guard savedIdentity(profile) else { return "" }
    return try vault.read(id: profile.id, account: vaultAccount(profile))
  }

  func save(_ profile: VPNProfile, password: String, confirmedSystemLeaf: String? = nil) throws {
    var saved = profile
    if !saved.saveUsername {
      saved.username = ""
      saved.savePassword = false
    }
    if let error = saved.validationError { throw error }
    var next = profiles
    if let index = next.firstIndex(where: { $0.id == saved.id }) {
      next[index] = saved
    } else {
      next.append(saved)
    }
    if saved.savePassword && password.isEmpty && !savedIdentity(saved) {
      throw AppMessage("profile.passwordRequired")
    }
    let account = saved.savePassword ? try vaultAccount(saved, expected: confirmedSystemLeaf) : nil
    try commit(next) {
      if let account {
        if !password.isEmpty {
          try vault.write(id: saved.id, account: account, password: password)
        }
      } else if profiles.contains(where: { $0.id == saved.id && $0.savePassword }) {
        try vault.delete(id: saved.id)
      }
    }
  }

  func remove(_ profile: VPNProfile) throws {
    try commit(profiles.filter { $0.id != profile.id }) {
      if profiles.contains(where: { $0.id == profile.id && $0.savePassword }) {
        try vault.delete(id: profile.id)
      }
    }
  }
}
