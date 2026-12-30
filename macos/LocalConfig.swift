import CryptoKit
import Darwin
import Foundation

/// For display and comparison only. This record never supplies a trusted pin.
struct GatewayFingerprint: Codable, Equatable {
  let sha256: String
  let systemVerified: Bool
}

/// The JSON file contains connection settings only. Credentials stay in ProfileVault.
final class LocalConfig: ProfilePreferences {
  static var fileURL: URL {
    FileManager.default.homeDirectoryForCurrentUser
      .appending(path: "Library/Application Support/iNodeClientRust/config.cfg")
  }

  static var directoryURL: URL {
    fileURL.deletingLastPathComponent()
  }

  private enum Failure {
    static let invalid = AppMessage("config.invalid")
    static let unsafe = AppMessage("config.unsafe")
    static let changed = AppMessage("config.changed")
    static let unavailable = AppMessage("config.unavailable")
  }

  private enum State {
    case initial
    case loaded(Data?)
    case failed
  }

  private struct Document: Codable {
    let version: Int
    let profiles: [VPNProfile]
  }

  private static let preference = "VPNProfiles.v1"
  private static let filename = "config.cfg"
  private static let fingerprintFile = "gateway-fingerprints.json"
  private static let lastLogFile = "last-session-log.json"
  private static let marker = ".migrated-v1"
  private static let limit = 1024 * 1024
  private static let logLimit = 128 * 1024
  private static let flags = O_CLOEXEC | O_NOFOLLOW_ANY | O_NONBLOCK
  private let directory: URL
  // Only this app's own pre-config.cfg UserDefaults data is eligible for migration.
  private let priorPreferences: () throws -> Data?
  private var state = State.initial

  convenience init() {
    self.init(directory: Self.fileURL.deletingLastPathComponent()) {
      guard let old = UserDefaults.standard.object(forKey: Self.preference) else { return nil }
      guard let bytes = old as? Data else { throw Failure.invalid }
      return bytes
    }
  }

  init(directory: URL, priorPreferences: @escaping () throws -> Data?) {
    self.directory = directory
    self.priorPreferences = priorPreferences
  }

  func ensureDirectory() throws -> URL {
    try locked { _ in directory }
  }

  func loadLastLog() -> Data? {
    try? locked { dir in
      guard let data = try read(dir, Self.lastLogFile), data.count <= Self.logLimit else {
        return nil
      }
      return data
    }
  }

  func saveLastLog(_ data: Data) {
    guard data.count <= Self.logLimit else { return }
    try? locked { dir in
      let existing = try read(dir, Self.lastLogFile)
      if existing == data { return }
      try replace(dir, data, in: Self.lastLogFile, expecting: existing)
    }
  }

  func fingerprint(for gateway: String) throws -> GatewayFingerprint? {
    let key = try Self.gatewayKey(gateway)
    return try locked { dir in
      try Self.fingerprints(read(dir, Self.fingerprintFile))[key]
    }
  }

  func saveFingerprint(
    _ record: GatewayFingerprint, for gateway: String, replacing previous: GatewayFingerprint?
  ) throws {
    let key = try Self.gatewayKey(gateway)
    guard Self.validDigest(record.sha256), previous.map({ Self.validDigest($0.sha256) }) != false,
      previous?.systemVerified != true || record.systemVerified
    else { throw Failure.invalid }
    try locked { dir in
      let file = try read(dir, Self.fingerprintFile)
      var records = try Self.fingerprints(file)
      guard records[key] == previous else { throw Failure.changed }
      guard record != previous else { return }
      records[key] = record
      let bytes = try Self.fingerprintBytes(records)
      try replace(dir, bytes, in: Self.fingerprintFile, expecting: file)
    }
  }

  private static func gatewayKey(_ gateway: String) throws -> String {
    var profile = VPNProfile()
    profile.gateway = gateway
    guard profile.validationError == nil, let colon = gateway.firstIndex(of: ":"),
      let port = UInt16(gateway[gateway.index(after: colon)...])
    else { throw Failure.invalid }
    let endpoint = gateway[..<colon].lowercased() + ":" + String(port)
    return SHA256.hash(data: Data(endpoint.utf8)).map { String(format: "%02x", $0) }.joined()
  }

  private static func validDigest(_ value: String) -> Bool {
    value.utf8.count == 64
      && value.utf8.allSatisfy { (48...57).contains($0) || (97...102).contains($0) }
  }

  private static func fingerprints(_ bytes: Data?) throws -> [String: GatewayFingerprint] {
    guard let bytes else { return [:] }
    // This app-owned file uses one canonical encoding. Reject extra or duplicate fields.
    guard let records = try? JSONDecoder().decode([String: GatewayFingerprint].self, from: bytes),
      records.allSatisfy({ validDigest($0.key) && validDigest($0.value.sha256) }),
      try fingerprintBytes(records) == bytes
    else { throw Failure.invalid }
    return records
  }

  private static func fingerprintBytes(_ records: [String: GatewayFingerprint]) throws -> Data {
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.sortedKeys]
    let bytes = try encoder.encode(records)
    guard bytes.count <= Self.limit else { throw Failure.invalid }
    return bytes
  }

  func data(forKey key: String) throws -> Data? {
    guard key == Self.preference else { throw Failure.invalid }
    do {
      return try locked { dir in
        var file = try read(dir, Self.filename)
        switch state {
        case .failed: throw Failure.changed
        case .loaded(let previous):
          guard file == previous else { throw Failure.changed }
        case .initial:
          if file == nil, try read(dir, Self.marker) == nil, let old = try priorPreferences() {
            let bytes = try encode(old)
            try replace(dir, bytes, expecting: nil)
            // Retain UserDefaults for rollback without resurrecting deleted profiles.
            let fd = openat(dir, Self.marker, Self.flags | O_WRONLY | O_CREAT | O_EXCL, 0o600)
            guard fd >= 0 else { throw Failure.unavailable }
            close(fd)
            file = bytes
          }
        }
        let result = try file.map { try JSONEncoder().encode(decode($0, wrapped: true)) }
        state = .loaded(file)
        return result
      }
    } catch {
      state = .failed
      throw error
    }
  }

  func set(_ value: Any?, forKey key: String) throws {
    guard key == Self.preference, let data = value as? Data else { throw Failure.invalid }
    guard case .loaded(let previous) = state else { throw Failure.changed }
    let bytes = try encode(data)
    try locked { try replace($0, bytes, expecting: previous) }
    state = .loaded(bytes)
  }

  private func decode(_ data: Data, wrapped: Bool) throws -> [VPNProfile] {
    guard data.count <= Self.limit, let json = try? JSONSerialization.jsonObject(with: data) else {
      throw Failure.invalid
    }
    let profiles: [VPNProfile]
    let contents: Any
    if wrapped {
      guard let object = json as? [String: Any], object.count == 2,
        let document = try? JSONDecoder().decode(Document.self, from: data), document.version == 1,
        let rows = object["profiles"]
      else { throw Failure.invalid }
      profiles = document.profiles
      contents = rows
    } else {
      guard let rows = try? JSONDecoder().decode([VPNProfile].self, from: data) else {
        throw Failure.invalid
      }
      profiles = rows
      contents = json
    }
    // Decodable otherwise silently discards unknown fields during a later save.
    let allowed: Set<String> = [
      "id", "name", "gateway", "username", "domain", "pin", "saveUsername", "savePassword",
      "reconnect", "tls12Only", "requiresPin", "reviewImportedGateway", "legacyVerifyServer",
      "serverVerification",
    ]
    guard let rows = contents as? [[String: Any]],
      rows.allSatisfy({ allowed.isSuperset(of: $0.keys) }),
      Set(profiles.map(\.id)).count == profiles.count,
      profiles.allSatisfy({ $0.validationError == nil })
    else { throw Failure.invalid }
    return profiles
  }

  private func encode(_ data: Data) throws -> Data {
    let profiles = try decode(data, wrapped: false)
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
    var bytes = try encoder.encode(Document(version: 1, profiles: profiles))
    bytes.append(10)
    guard bytes.count <= Self.limit else { throw Failure.invalid }
    return bytes
  }

  // Use the same open directory for locking, checks, creation and rename.
  private func locked<T>(_ body: (Int32) throws -> T) throws -> T {
    let flags = Self.flags | O_RDONLY | O_DIRECTORY
    let parent = open(directory.deletingLastPathComponent().path, flags)
    guard parent >= 0 else { throw Failure.unsafe }
    defer { close(parent) }
    let name = directory.lastPathComponent
    guard mkdirat(parent, name, 0o700) == 0 || errno == EEXIST else { throw Failure.unavailable }
    let dir = openat(parent, name, flags)
    guard dir >= 0 else { throw Failure.unsafe }
    defer { close(dir) }
    var stat = Darwin.stat()
    guard fstat(dir, &stat) == 0, stat.st_uid == geteuid(), stat.st_mode & 0o7777 == 0o700 else {
      throw Failure.unsafe
    }
    guard flock(dir, LOCK_EX | LOCK_NB) == 0 else { throw Failure.changed }
    return try body(dir)
  }

  private func read(_ dir: Int32, _ name: String) throws -> Data? {
    let fd = openat(dir, name, Self.flags | O_RDONLY)
    if fd < 0 && errno == ENOENT { return nil }
    guard fd >= 0 else { throw Failure.unsafe }
    defer { close(fd) }
    var info = stat()
    guard fstat(fd, &info) == 0, info.st_mode & S_IFMT == S_IFREG,
      info.st_nlink == 1, info.st_uid == geteuid(), info.st_mode & 0o7777 == 0o600
    else { throw Failure.unsafe }
    guard info.st_size <= Self.limit else { throw Failure.invalid }
    let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: false)
    let data = try handle.read(upToCount: Int(info.st_size) + 1) ?? Data()
    guard data.count == info.st_size else { throw Failure.changed }
    return data
  }

  private func replace(
    _ dir: Int32, _ data: Data, in name: String = LocalConfig.filename, expecting previous: Data?
  ) throws {
    let temp = ".tmp-" + UUID().uuidString
    let fd = openat(dir, temp, Self.flags | O_WRONLY | O_CREAT | O_EXCL, 0o600)
    guard fd >= 0 else { throw Failure.unavailable }
    defer {
      close(fd)
      unlinkat(dir, temp, 0)
    }
    let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: false)
    try handle.write(contentsOf: data)
    try handle.synchronize()
    guard try read(dir, name) == previous else { throw Failure.changed }
    let flags = previous == nil ? UInt32(RENAME_EXCL) : 0
    guard renameatx_np(dir, temp, dir, name, flags) == 0 else {
      throw errno == EEXIST ? Failure.changed : Failure.unavailable
    }
  }
}
