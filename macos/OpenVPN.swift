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
  let reconnect: Bool
  let useDaemon: Bool

  init(
    config: String, username: String, password: String, reconnect: Bool, useDaemon: Bool = false
  ) {
    self.config = config
    self.username = username
    self.password = password
    self.reconnect = reconnect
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

  var fileName: String { URL(fileURLWithPath: path, isDirectory: false).lastPathComponent }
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
  @Published private(set) var defaultProtocol: DefaultVPNProtocol
  var protocolTabOrder: [DefaultVPNProtocol] {
    defaultProtocol == .openvpn ? [.openvpn, .h3c] : [.h3c, .openvpn]
  }
  @Published var manual = ManualOpenVPN()
  @Published private(set) var manualName: String
  var manualTitle: String { manualName.isEmpty ? L("ovpn.manual") : manualName }
  @Published private(set) var profiles: [OpenVPNProfileItem] = []
  @Published private(set) var selectedProfileID: UUID?
  @Published private(set) var useManual = true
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
  var requiresCredentials: Bool { useManual || current?.requiresCredentials == true }
  @Published private(set) var restoreError: AppMessage?
  @Published var username = "" {
    didSet {
      if !username.utf8.elementsEqual(oldValue.utf8) { password = "" }
    }
  }
  @Published var password = ""
  @Published var saveUsername = true
  @Published var savePassword = false
  @Published var reconnect: Bool {
    didSet { defaults?.set(reconnect, forKey: "OpenVPNReconnect") }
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
    var url: URL { URL(fileURLWithPath: path, isDirectory: false) }
  }

  @MainActor
  final class ImportCandidate {
    fileprivate let reference: Reference
    private var config: String

    fileprivate init(_ reference: Reference, _ config: String) {
      self.reference = reference
      self.config = config
    }

    var request: OpenVPNRequest {
      OpenVPNRequest(config: config, username: "", password: "", reconnect: false)
    }

    // The child receives its own copy synchronously. Only the reference is
    // needed while waiting for Core's result.
    func releaseRequest() { config = "" }
  }

  private static let legacyReferenceKey = "OpenVPNReference.v1"
  private static let profilesKey = "OpenVPNProfiles.v1"
  private static let selectedProfileKey = "OpenVPNSelectedProfile.v1"
  private static let manualNameKey = "OpenVPNManualName"
  private static let manualUsernameKey = "OpenVPNManualUsername"
  private static let manualSaveUsernameKey = "OpenVPNManualSaveUsername"
  private static let manualSavePasswordKey = "OpenVPNManualSavePassword"
  private static let manualAccountKey = "OpenVPNManualVaultAccount"
  private static let manualVaultID = UUID(uuidString: "00000000-0000-4000-8000-000000000001")!
  private static let defaultProtocolKey = "DefaultVPNProtocol"
  private let defaults: UserDefaults?
  private let vault: ProfileVault
  private var entries: [SavedEntry] = []
  private weak var pendingImport: ImportCandidate? {
    willSet { pendingImport?.releaseRequest() }
  }

  init(defaults: UserDefaults? = .standard, vault: ProfileVault? = nil) {
    self.defaults = defaults
    self.vault = vault ?? OpenVPNKeychainVault()
    reconnect = defaults?.object(forKey: "OpenVPNReconnect") as? Bool ?? true
    manualName = Self.sanitizedStoredName(defaults?.string(forKey: Self.manualNameKey)) ?? ""
    let resolvedDefault: DefaultVPNProtocol
    if let raw = defaults?.string(forKey: Self.defaultProtocolKey),
      let savedDefault = DefaultVPNProtocol(rawValue: raw)
    {
      resolvedDefault = savedDefault
    } else {
      resolvedDefault = .h3c
    }
    defaultProtocol = resolvedDefault
    if let lastUsed = defaults?.string(forKey: "VPNProtocol"),
      let lastProtocol = DefaultVPNProtocol(rawValue: lastUsed)
    {
      selected = lastProtocol.isOpenVPN
    } else {
      selected = resolvedDefault.isOpenVPN
    }
    restoreSavedProfiles()
    loadActiveCredentialFields()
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

  private func loadActiveCredentialFields() {
    password = ""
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

  private func currentVaultIdentity() -> (id: UUID, account: String)? {
    let user = username
    guard !user.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return nil }
    if let entry = activeEntry() {
      let digestHex = entry.digest.map { String(format: "%02x", $0) }.joined()
      let material = [entry.path, digestHex, user].joined(separator: "\0")
      let hash = Data(SHA256.hash(data: Data(material.utf8))).base64EncodedString()
      return (entry.id, hash)
    }
    guard useManual, !manual.gateway.isEmpty, !manual.caDigestHex.isEmpty else { return nil }
    let material = [
      manual.gateway, manual.tcp ? "tcp" : "udp", manual.caDigestHex, user,
    ].joined(separator: "\0")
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
          throw AppMessage(
            manual.gateway.isEmpty ? "profile.invalidGateway" : "manual.caRequired")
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
        validEntries.append(entry)
        validItems.append(
          OpenVPNProfileItem(
            id: entry.id, name: entry.name, path: entry.path, profile: profile))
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

  func selectProtocol(_ value: Bool) {
    guard selected != value else { return }
    pendingImport = nil
    password = ""
    selected = value
    defaults?.set(value ? "openvpn" : "h3c", forKey: "VPNProtocol")
    changed?()
  }

  func setDefaultProtocol(_ value: DefaultVPNProtocol, applyNow: Bool = false) {
    defaultProtocol = value
    defaults?.set(value.rawValue, forKey: Self.defaultProtocolKey)
    if applyNow {
      selectProtocol(value.isOpenVPN)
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
        username: username, password: password, reconnect: reconnect, checkOnly: checkOnly,
        useDaemon: useDaemon)
    }
    return try request(checkOnly: checkOnly, useDaemon: useDaemon)
  }

  func prepareImport(_ url: URL) throws -> ImportCandidate {
    pendingImport = nil
    let candidate = try OVPNProfile.withFile(url) { _, digest, bytes in
      guard let config = String(bytes: bytes, encoding: .utf8) else {
        throw OVPNProfile.Failure.invalid
      }
      return ImportCandidate(Reference(path: url.path, digest: digest), config)
    }
    pendingImport = candidate
    return candidate
  }

  func cancelImport(_ candidate: ImportCandidate) {
    if pendingImport === candidate { pendingImport = nil }
  }

  // Called only after the signed engine finishes a successful Core preflight.
  // A stale result or file change must leave the user's previous selection intact.
  func commitImport(_ candidate: ImportCandidate) throws {
    guard pendingImport === candidate else { throw OVPNProfile.Failure.changed }
    pendingImport = nil
    let saved = candidate.reference
    let profile: OVPNProfile
    do {
      profile = try OVPNProfile.withFile(saved.url, expecting: saved.digest) { value, _, _ in
        value
      }
    } catch {
      throw OVPNProfile.Failure.changed
    }

    var nextEntries = entries
    var nextProfiles = profiles
    let targetID: UUID
    if let idx = nextEntries.firstIndex(where: { $0.path == saved.path }) {
      let existing = nextEntries[idx]
      let digestChanged = existing.digest != saved.digest
      if digestChanged && existing.savePassword == true {
        try? vault.delete(id: existing.id)
      }
      let updated = SavedEntry(
        id: existing.id, name: existing.name, path: saved.path, digest: saved.digest,
        username: existing.username, saveUsername: existing.saveUsername,
        savePassword: digestChanged ? false : existing.savePassword)
      nextEntries[idx] = updated
      if let itemIdx = nextProfiles.firstIndex(where: { $0.id == existing.id }) {
        nextProfiles[itemIdx] = OpenVPNProfileItem(
          id: existing.id, name: existing.name, path: saved.path, profile: profile)
      }
      targetID = existing.id
    } else {
      let baseName = saved.url.deletingPathExtension().lastPathComponent
      let entry = SavedEntry(
        id: UUID(),
        name: baseName.isEmpty ? "OpenVPN" : baseName,
        path: saved.path,
        digest: saved.digest)
      nextEntries.append(entry)
      nextProfiles.append(
        OpenVPNProfileItem(id: entry.id, name: entry.name, path: saved.path, profile: profile))
      targetID = entry.id
    }

    let data = try PropertyListEncoder().encode(nextEntries)
    defaults?.set(data, forKey: Self.profilesKey)
    defaults?.removeObject(forKey: Self.legacyReferenceKey)
    entries = nextEntries
    profiles = nextProfiles
    selectedProfileID = targetID
    useManual = false
    restoreError = nil
    loadActiveCredentialFields()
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
    if entries.contains(where: { $0.id == target && $0.savePassword == true }) {
      try? vault.delete(id: target)
    }
    entries.removeAll { $0.id == target }
    profiles.removeAll { $0.id == target }
    if entries.isEmpty {
      selectedProfileID = nil
      useManual = true
    } else if selectedProfileID == target {
      selectedProfileID = entries.first?.id
    }
    persistEntries()
    persistSelection()
    loadActiveCredentialFields()
    restoreError = nil
    changed?()
  }

  private func discardUnavailableFile(id: UUID) {
    forget(id: id)
    restoreError = Self.message(for: OVPNProfile.Failure.changed)
  }

  func request(checkOnly: Bool = false, useDaemon: Bool = false) throws -> OpenVPNRequest {
    guard let id = selectedProfileID,
      let entry = entries.first(where: { $0.id == id })
    else { throw OVPNProfile.Failure.missing }
    do {
      return try OVPNProfile.withFile(entry.url, expecting: entry.digest) {
        profile, _, bytes in
        let needsLogin = profile.requiresCredentials && !checkOnly
        if needsLogin {
          guard !username.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
            !password.isEmpty,
            ![username, password].contains(where: {
              $0.rangeOfCharacter(from: .controlCharacters) != nil
            })
          else { throw OVPNProfile.Failure.credentials }
        }
        guard let config = String(bytes: bytes, encoding: .utf8) else {
          throw OVPNProfile.Failure.invalid
        }
        return OpenVPNRequest(
          config: config, username: needsLogin ? username : "",
          password: needsLogin ? password : "", reconnect: reconnect,
          useDaemon: !checkOnly && useDaemon)
      }
    } catch OVPNProfile.Failure.credentials {
      throw OVPNProfile.Failure.credentials
    } catch {
      discardUnavailableFile(id: id)
      throw OVPNProfile.Failure.changed
    }
  }

  static func message(for error: Error) -> AppMessage {
    switch error as? OVPNProfile.Failure {
    case .missing: return AppMessage("ovpnData.missing")
    case .credentials: return AppMessage("ovpnData.credentials")
    case .changed: return AppMessage("ovpnData.changed")
    case .unsupported: return AppMessage("ovpnData.unsupported")
    case .routes: return AppMessage("ovpnData.routes")
    case .unsafe: return AppMessage("ovpnData.unsafe")
    case .invalid, nil: return AppMessage("ovpnData.invalid")
    }
  }
}
