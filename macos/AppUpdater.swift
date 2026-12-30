import AppKit
import Combine
import CryptoKit
import Foundation

struct SemanticVersion: Comparable, Equatable, CustomStringConvertible {
  let major: Int
  let minor: Int
  let patch: Int
  let raw: String

  init?(_ string: String) {
    let trimmed = string.trimmingCharacters(in: .whitespacesAndNewlines)
    let stripped = trimmed.hasPrefix("v") || trimmed.hasPrefix("V")
      ? String(trimmed.dropFirst()) : trimmed
    let core = stripped.split(separator: "-", maxSplits: 1).first.map(String.init) ?? stripped
    let parts = core.split(separator: ".", omittingEmptySubsequences: false)
    guard parts.count == 3,
      let major = Int(parts[0]), major >= 0,
      let minor = Int(parts[1]), minor >= 0,
      let patch = Int(parts[2]), patch >= 0
    else { return nil }
    self.major = major
    self.minor = minor
    self.patch = patch
    self.raw = "\(major).\(minor).\(patch)"
  }

  var description: String { raw }

  static func < (lhs: Self, rhs: Self) -> Bool {
    if lhs.major != rhs.major { return lhs.major < rhs.major }
    if lhs.minor != rhs.minor { return lhs.minor < rhs.minor }
    return lhs.patch < rhs.patch
  }
}

struct GitHubRelease: Decodable, Equatable {
  struct Asset: Decodable, Equatable {
    let name: String
    let size: Int64
    let browserDownloadURL: String
    let digest: String?

    enum CodingKeys: String, CodingKey {
      case name, size, digest
      case browserDownloadURL = "browser_download_url"
    }

    var expectedSHA256: String? {
      guard let digest, digest.hasPrefix("sha256:") else { return nil }
      let hex = String(digest.dropFirst("sha256:".count)).lowercased()
      guard hex.utf8.count == 64, hex.allSatisfy({ $0.isASCII && $0.isHexDigit }) else {
        return nil
      }
      return hex
    }
  }

  let tagName: String
  let name: String?
  let body: String?
  let publishedAt: String?
  let htmlURL: String
  let draft: Bool?
  let prerelease: Bool?
  let assets: [Asset]

  enum CodingKeys: String, CodingKey {
    case name, body, draft, prerelease, assets
    case tagName = "tag_name"
    case publishedAt = "published_at"
    case htmlURL = "html_url"
  }
}

struct DeltaManifest: Codable, Equatable {
  struct FileEntry: Codable, Equatable {
    enum Mode: String, Codable {
      case copy
      case replace
      case bspatch
    }
    let path: String
    let mode: Mode
    let sha256: String
    let permissions: Int?
  }

  let version: Int
  let fromVersion: String
  let toVersion: String
  let arch: String
  let baseFiles: [String: String]
  let files: [FileEntry]
  let removed: [String]
}

enum UpdatePackageKind: Equatable {
  case delta
  case zip
  case dmg
}

struct UpdateCandidate: Equatable {
  let version: SemanticVersion
  let tagName: String
  let publishedAt: Date?
  let notes: String
  let releaseURL: URL
  let packageKind: UpdatePackageKind?
  let asset: GitHubRelease.Asset?
  let fallbackAsset: GitHubRelease.Asset?
  let fallbackKind: UpdatePackageKind?
}

enum AppUpdaterError: Error, Equatable {
  case invalidResponse
  case untrustedURL
  case networkFailed
  case digestMismatch
  case deltaIncompatible
  case unsafeArchive
  case invalidSignature
  case versionMismatch
  case notWritable
  case unsupportedLocation
  case applyFailed

  var message: AppMessage {
    switch self {
    case .invalidResponse: return AppMessage("update.error.invalid")
    case .untrustedURL: return AppMessage("update.error.untrusted")
    case .networkFailed: return AppMessage("update.error.network")
    case .digestMismatch: return AppMessage("update.error.checksum")
    case .deltaIncompatible: return AppMessage("update.error.delta")
    case .unsafeArchive: return AppMessage("update.error.archive")
    case .invalidSignature: return AppMessage("update.error.signature")
    case .versionMismatch: return AppMessage("update.error.version")
    case .notWritable: return AppMessage("update.error.permission")
    case .unsupportedLocation: return AppMessage("update.error.location")
    case .applyFailed: return AppMessage("update.error.apply")
    }
  }
}

@MainActor
final class AppUpdater: ObservableObject {
  enum State: Equatable {
    case idle
    case checking
    case upToDate(latestVersion: String, publishedAt: Date?)
    case available(UpdateCandidate)
    case downloading(kind: UpdatePackageKind, progress: Double, bytesReceived: Int64, totalBytes: Int64)
    case applying(stageKey: String)
    case failed(AppMessage)
  }

  nonisolated static let defaultRepositoryURL = URL(
    string: "https://github.com/mozkoe/iNodeClientRust")!
  nonisolated static let defaultLatestReleaseAPI = URL(
    string: "https://api.github.com/repos/mozkoe/iNodeClientRust/releases/latest")!
  nonisolated static let expectedBundleID = "io.github.mozkoe.iNodeClientRust"
  nonisolated private static let allowedDownloadHosts: Set<String> = [
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
    "codeload.github.com",
  ]
  nonisolated private static let maxArchiveSize: Int64 = 128 * 1024 * 1024

  @Published private(set) var state: State = .idle
  @Published private(set) var lastCheckedAt: Date?

  private let currentVersionString: String
  private let apiURL: URL
  private let fetchReleaseData: @Sendable (URL) async throws -> Data
  private var activeTask: Task<Void, Never>?

  var busy: Bool {
    switch state {
    case .checking, .downloading, .applying: return true
    default: return false
    }
  }

  var isApplying: Bool {
    if case .applying = state { return true }
    return false
  }

  static var repositoryURL: URL {
    if let raw = Bundle.main.object(forInfoDictionaryKey: "VPNRepositoryURL") as? String,
      let url = URL(string: raw), url.scheme == "https",
      url.host?.lowercased() == "github.com"
    {
      return url
    }
    return defaultRepositoryURL
  }

  static var buildDate: Date? {
    if let raw = Bundle.main.object(forInfoDictionaryKey: "VPNBuildDate") as? String,
      let date = parseISO8601(raw)
    {
      return date
    }
    if let executable = Bundle.main.executableURL,
      let attrs = try? FileManager.default.attributesOfItem(atPath: executable.path),
      let modified = attrs[.modificationDate] as? Date
    {
      return modified
    }
    return nil
  }

  static func parseISO8601(_ raw: String) -> Date? {
    let withFrac = ISO8601DateFormatter()
    withFrac.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
    if let date = withFrac.date(from: raw) { return date }
    let basic = ISO8601DateFormatter()
    basic.formatOptions = [.withInternetDateTime]
    return basic.date(from: raw)
  }

  private static let displayDateFormatter: DateFormatter = {
    let f = DateFormatter()
    f.locale = Locale(identifier: "en_US_POSIX")
    f.dateFormat = "yyyy-MM-dd HH:mm"
    return f
  }()

  static func formatDate(_ date: Date) -> String {
    displayDateFormatter.string(from: date)
  }

  static func formatByteCount(_ bytes: Int64) -> String {
    ByteCountFormatter.string(fromByteCount: max(0, bytes), countStyle: .file)
  }

  init(
    currentVersion: String =
      (Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String) ?? "0.0.0",
    apiURL: URL = AppUpdater.defaultLatestReleaseAPI,
    fetchReleaseData: (@Sendable (URL) async throws -> Data)? = nil
  ) {
    self.currentVersionString = currentVersion
    self.apiURL = apiURL
    self.fetchReleaseData =
      fetchReleaseData ?? { url in
        var request = URLRequest(url: url)
        request.timeoutInterval = 15
        request.cachePolicy = .reloadIgnoringLocalCacheData
        request.setValue("application/vnd.github+json", forHTTPHeaderField: "Accept")
        request.setValue("iNodeClientRust/\(currentVersion)", forHTTPHeaderField: "User-Agent")
        let (data, response) = try await URLSession.shared.data(for: request)
        guard let http = response as? HTTPURLResponse, http.statusCode == 200 else {
          throw AppUpdaterError.networkFailed
        }
        return data
      }
  }

  static func isTrustedDownloadURL(_ raw: String) -> URL? {
    guard let url = URL(string: raw), url.scheme?.lowercased() == "https",
      let host = url.host?.lowercased(), allowedDownloadHosts.contains(host)
    else { return nil }
    return url
  }

  static func isTrustedReleasePageURL(_ raw: String) -> URL? {
    guard let url = URL(string: raw), url.scheme?.lowercased() == "https",
      url.host?.lowercased() == "github.com",
      url.path.hasPrefix("/mozkoe/iNodeClientRust/")
    else { return nil }
    return url
  }

  static func selectCandidate(
    from release: GitHubRelease, currentVersion: String
  ) throws -> (isNewer: Bool, version: SemanticVersion, publishedAt: Date?, candidate: UpdateCandidate?) {
    guard release.draft != true, release.prerelease != true,
      let latest = SemanticVersion(release.tagName),
      let current = SemanticVersion(currentVersion),
      let releaseURL = isTrustedReleasePageURL(release.htmlURL)
    else {
      throw AppUpdaterError.invalidResponse
    }
    let publishedAt = release.publishedAt.flatMap(parseISO8601)
    guard latest > current else {
      return (false, latest, publishedAt, nil)
    }

    let deltaName = "iNodeClientRust-\(current.raw)-to-\(latest.raw)-arm64.delta.zip"
    let zipName = "iNodeClientRust-\(latest.raw)-arm64.zip"
    let dmgName = "iNodeClientRust-\(latest.raw)-arm64.dmg"

    let validAssets = release.assets.filter {
      $0.size > 0 && $0.size <= maxArchiveSize && isTrustedDownloadURL($0.browserDownloadURL) != nil
    }
    let deltaAsset = validAssets.first { $0.name == deltaName }
    let zipAsset = validAssets.first { $0.name == zipName }
    let dmgAsset = validAssets.first { $0.name == dmgName }

    let fullPair: (UpdatePackageKind, GitHubRelease.Asset)? =
      zipAsset.map { (.zip, $0) } ?? dmgAsset.map { (.dmg, $0) }

    let chosenKind: UpdatePackageKind?
    let chosenAsset: GitHubRelease.Asset?
    let fallbackKind: UpdatePackageKind?
    let fallbackAsset: GitHubRelease.Asset?

    if let deltaAsset {
      chosenKind = .delta
      chosenAsset = deltaAsset
      fallbackKind = fullPair?.0
      fallbackAsset = fullPair?.1
    } else if let fullPair {
      chosenKind = fullPair.0
      chosenAsset = fullPair.1
      fallbackKind = nil
      fallbackAsset = nil
    } else {
      chosenKind = nil
      chosenAsset = nil
      fallbackKind = nil
      fallbackAsset = nil
    }

    let notes = (release.body ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
    let candidate = UpdateCandidate(
      version: latest,
      tagName: release.tagName,
      publishedAt: publishedAt,
      notes: notes,
      releaseURL: releaseURL,
      packageKind: chosenKind,
      asset: chosenAsset,
      fallbackAsset: fallbackAsset,
      fallbackKind: fallbackKind)
    return (true, latest, publishedAt, candidate)
  }

  func checkForUpdates() {
    guard !busy else { return }
    state = .checking
    let url = apiURL
    let fetch = fetchReleaseData
    let current = currentVersionString
    activeTask = Task { [weak self] in
      do {
        let data = try await fetch(url)
        let release = try JSONDecoder().decode(GitHubRelease.self, from: data)
        let outcome = try Self.selectCandidate(from: release, currentVersion: current)
        guard !Task.isCancelled, let self else { return }
        self.lastCheckedAt = Date()
        if let candidate = outcome.candidate, outcome.isNewer {
          self.state = .available(candidate)
        } else {
          self.state = .upToDate(latestVersion: outcome.version.raw, publishedAt: outcome.publishedAt)
        }
      } catch let error as AppUpdaterError {
        guard !Task.isCancelled, let self else { return }
        self.state = .failed(error.message)
      } catch is DecodingError {
        guard !Task.isCancelled, let self else { return }
        self.state = .failed(AppUpdaterError.invalidResponse.message)
      } catch {
        guard !Task.isCancelled, let self else { return }
        self.state = .failed(AppUpdaterError.networkFailed.message)
      }
      self?.activeTask = nil
    }
  }

  func cancel() {
    guard case .downloading = state else { return }
    activeTask?.cancel()
    activeTask = nil
    state = .idle
  }

  func installUpdate(_ candidate: UpdateCandidate) {
    guard !busy else { return }
    let appURL = Bundle.main.bundleURL
    guard appURL.pathExtension == "app",
      !appURL.path.hasPrefix("/Volumes/"),
      !appURL.path.contains("/AppTranslocation/")
    else {
      state = .failed(AppUpdaterError.unsupportedLocation.message)
      return
    }
    let parentDir = appURL.deletingLastPathComponent()
    guard FileManager.default.isWritableFile(atPath: parentDir.path) else {
      state = .failed(AppUpdaterError.notWritable.message)
      return
    }
    guard let asset = candidate.asset, let kind = candidate.packageKind else {
      NSWorkspace.shared.open(candidate.releaseURL)
      return
    }

    activeTask = Task { [weak self] in
      guard let self else { return }
      do {
        let stagedApp: URL
        do {
          stagedApp = try await self.downloadAndStage(
            asset: asset, kind: kind, expectedVersion: candidate.version.raw, currentApp: appURL)
        } catch let error as AppUpdaterError {
          guard kind == .delta,
            error == .deltaIncompatible || error == .digestMismatch,
            let fallback = candidate.fallbackAsset, let fallbackKind = candidate.fallbackKind
          else {
            throw error
          }
          // If the local bundle does not match the delta base (e.g. local rebuild),
          // transparently fall back to the full verified ZIP/DMG release asset.
          stagedApp = try await self.downloadAndStage(
            asset: fallback, kind: fallbackKind, expectedVersion: candidate.version.raw,
            currentApp: appURL)
        }
        guard !Task.isCancelled else {
          try? FileManager.default.removeItem(at: stagedApp.deletingLastPathComponent())
          return
        }
        self.state = .applying(stageKey: "update.stage.replacing")
        try Self.scheduleSwapAndRelaunch(stagedApp: stagedApp, targetApp: appURL)
        NSApp.terminate(nil)
      } catch is CancellationError {
        self.state = .available(candidate)
      } catch let error as AppUpdaterError {
        self.state = .failed(error.message)
      } catch {
        self.state = .failed(AppUpdaterError.applyFailed.message)
      }
      self.activeTask = nil
    }
  }

  private func downloadAndStage(
    asset: GitHubRelease.Asset, kind: UpdatePackageKind, expectedVersion: String, currentApp: URL
  ) async throws -> URL {
    guard let url = Self.isTrustedDownloadURL(asset.browserDownloadURL) else {
      throw AppUpdaterError.untrustedURL
    }
    state = .downloading(kind: kind, progress: 0, bytesReceived: 0, totalBytes: asset.size)
    let archiveFile = try await downloadFile(
      from: url, expectedSize: asset.size, kind: kind)
    let workDir = archiveFile.deletingLastPathComponent()
    do {
      if let expectedSHA = asset.expectedSHA256 {
        state = .applying(stageKey: "update.stage.verifying")
        let actual = try await Task.detached { try Self.sha256Hex(of: archiveFile) }.value
        guard actual == expectedSHA else { throw AppUpdaterError.digestMismatch }
      }
      state = .applying(
        stageKey: kind == .delta ? "update.stage.patching" : "update.stage.extracting")
      let stagedApp = try await Task.detached {
        let app: URL
        switch kind {
        case .delta:
          app = try Self.applyDeltaArchive(
            deltaZip: archiveFile, baseApp: currentApp, workDir: workDir)
        case .zip:
          app = try Self.extractAppFromZip(zipFile: archiveFile, workDir: workDir)
        case .dmg:
          app = try Self.extractAppFromDMG(dmgFile: archiveFile, workDir: workDir)
        }
        try Self.verifyStagedApp(app, expectedVersion: expectedVersion)
        return app
      }.value
      try? FileManager.default.removeItem(at: archiveFile)
      return stagedApp
    } catch {
      try? FileManager.default.removeItem(at: workDir)
      throw error
    }
  }

  private func downloadFile(
    from url: URL, expectedSize: Int64, kind: UpdatePackageKind
  ) async throws -> URL {
    let workDir = FileManager.default.temporaryDirectory
      .appendingPathComponent("inode-update-" + UUID().uuidString, isDirectory: true)
    try FileManager.default.createDirectory(at: workDir, withIntermediateDirectories: true)
    let destination = workDir.appendingPathComponent("package.download")
    var request = URLRequest(url: url)
    request.timeoutInterval = 120
    request.setValue("iNodeClientRust/\(currentVersionString)", forHTTPHeaderField: "User-Agent")

    let (bytes, response) = try await URLSession.shared.bytes(for: request)
    guard let http = response as? HTTPURLResponse, (200...299).contains(http.statusCode) else {
      try? FileManager.default.removeItem(at: workDir)
      throw AppUpdaterError.networkFailed
    }
    let total = http.expectedContentLength > 0 ? http.expectedContentLength : expectedSize
    guard total <= Self.maxArchiveSize else {
      try? FileManager.default.removeItem(at: workDir)
      throw AppUpdaterError.unsafeArchive
    }

    FileManager.default.createFile(atPath: destination.path, contents: nil)
    let handle = try FileHandle(forWritingTo: destination)
    defer { try? handle.close() }

    var received: Int64 = 0
    var buffer = Data()
    buffer.reserveCapacity(65536)
    var lastReport = Date.distantPast

    for try await byte in bytes {
      if Task.isCancelled {
        try? FileManager.default.removeItem(at: workDir)
        throw CancellationError()
      }
      buffer.append(byte)
      if buffer.count >= 65536 {
        try handle.write(contentsOf: buffer)
        received += Int64(buffer.count)
        buffer.removeAll(keepingCapacity: true)
        if received > Self.maxArchiveSize {
          try? FileManager.default.removeItem(at: workDir)
          throw AppUpdaterError.unsafeArchive
        }
        let now = Date()
        if now.timeIntervalSince(lastReport) >= 0.08 {
          lastReport = now
          let fraction = total > 0 ? min(1.0, Double(received) / Double(total)) : 0
          state = .downloading(
            kind: kind, progress: fraction, bytesReceived: received, totalBytes: total)
        }
      }
    }
    if !buffer.isEmpty {
      try handle.write(contentsOf: buffer)
      received += Int64(buffer.count)
    }
    state = .downloading(kind: kind, progress: 1.0, bytesReceived: received, totalBytes: max(total, received))
    return destination
  }

  nonisolated static func sha256Hex(of fileURL: URL) throws -> String {
    let handle = try FileHandle(forReadingFrom: fileURL)
    defer { try? handle.close() }
    var hasher = SHA256()
    while true {
      let chunk = try handle.read(upToCount: 256 * 1024) ?? Data()
      if chunk.isEmpty { break }
      hasher.update(data: chunk)
    }
    return hasher.finalize().map { String(format: "%02x", $0) }.joined()
  }

  nonisolated static func isSafeRelativePath(_ path: String) -> Bool {
    guard !path.isEmpty, !path.hasPrefix("/"), !path.contains("\\"), !path.contains("\0") else {
      return false
    }
    let components = path.split(separator: "/", omittingEmptySubsequences: false)
    return !components.contains("") && !components.contains(".") && !components.contains("..")
  }

  nonisolated private static func runTool(_ executable: String, args: [String]) throws {
    let task = Process()
    task.executableURL = URL(fileURLWithPath: executable)
    task.arguments = args
    task.standardInput = FileHandle.nullDevice
    task.standardOutput = FileHandle.nullDevice
    task.standardError = FileHandle.nullDevice
    try task.run()
    task.waitUntilExit()
    guard task.terminationReason == .exit && task.terminationStatus == 0 else {
      throw AppUpdaterError.applyFailed
    }
  }

  nonisolated static func applyDeltaArchive(
    deltaZip: URL, baseApp: URL, workDir: URL
  ) throws -> URL {
    let fm = FileManager.default
    let unpacked = workDir.appendingPathComponent("delta-unpacked", isDirectory: true)
    try fm.createDirectory(at: unpacked, withIntermediateDirectories: true)
    try runTool("/usr/bin/ditto", args: ["-x", "-k", deltaZip.path, unpacked.path])

    let manifestURL = unpacked.appendingPathComponent("delta-manifest.json")
    guard let manifestData = try? Data(contentsOf: manifestURL),
      let manifest = try? JSONDecoder().decode(DeltaManifest.self, from: manifestData),
      manifest.version == 1, manifest.arch == "arm64", !manifest.files.isEmpty
    else {
      throw AppUpdaterError.unsafeArchive
    }

    // Verify every required base file in the currently installed app bundle.
    for (relativePath, expectedHash) in manifest.baseFiles {
      guard isSafeRelativePath(relativePath) else { throw AppUpdaterError.unsafeArchive }
      let source = baseApp.appendingPathComponent(relativePath)
      let values = try? source.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey])
      guard values?.isRegularFile == true, values?.isSymbolicLink == false,
        (try? sha256Hex(of: source)) == expectedHash
      else {
        throw AppUpdaterError.deltaIncompatible
      }
    }

    let payloadRoot = unpacked.appendingPathComponent("payload", isDirectory: true)
    let outputApp = workDir.appendingPathComponent("iNodeClientRust.app", isDirectory: true)
    try fm.createDirectory(at: outputApp, withIntermediateDirectories: true)

    for entry in manifest.files {
      guard isSafeRelativePath(entry.path) else { throw AppUpdaterError.unsafeArchive }
      let dest = outputApp.appendingPathComponent(entry.path)
      try fm.createDirectory(
        at: dest.deletingLastPathComponent(), withIntermediateDirectories: true)
      switch entry.mode {
      case .copy:
        let source = baseApp.appendingPathComponent(entry.path)
        let values = try? source.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey])
        guard values?.isRegularFile == true, values?.isSymbolicLink == false else {
          throw AppUpdaterError.deltaIncompatible
        }
        try fm.copyItem(at: source, to: dest)
      case .replace:
        let payload = payloadRoot.appendingPathComponent(entry.path)
        let values = try? payload.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey])
        guard values?.isRegularFile == true, values?.isSymbolicLink == false else {
          throw AppUpdaterError.unsafeArchive
        }
        try fm.copyItem(at: payload, to: dest)
      case .bspatch:
        let source = baseApp.appendingPathComponent(entry.path)
        let patch = payloadRoot.appendingPathComponent(entry.path + ".bspatch")
        let sVals = try? source.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey])
        let pVals = try? patch.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey])
        guard sVals?.isRegularFile == true, sVals?.isSymbolicLink == false,
          pVals?.isRegularFile == true, pVals?.isSymbolicLink == false
        else {
          throw AppUpdaterError.deltaIncompatible
        }
        try runTool("/usr/bin/bspatch", args: [source.path, dest.path, patch.path])
      }
      if let permissions = entry.permissions {
        try fm.setAttributes([.posixPermissions: permissions], ofItemAtPath: dest.path)
      }
      guard try sha256Hex(of: dest) == entry.sha256 else {
        throw AppUpdaterError.digestMismatch
      }
    }
    try? fm.removeItem(at: unpacked)
    return outputApp
  }

  nonisolated private static func extractAppFromZip(zipFile: URL, workDir: URL) throws -> URL {
    let fm = FileManager.default
    let unpacked = workDir.appendingPathComponent("zip-unpacked", isDirectory: true)
    try fm.createDirectory(at: unpacked, withIntermediateDirectories: true)
    try runTool("/usr/bin/ditto", args: ["-x", "-k", zipFile.path, unpacked.path])
    let candidate = unpacked.appendingPathComponent("iNodeClientRust.app", isDirectory: true)
    guard fm.fileExists(atPath: candidate.path) else { throw AppUpdaterError.unsafeArchive }
    let output = workDir.appendingPathComponent("iNodeClientRust.app", isDirectory: true)
    try fm.moveItem(at: candidate, to: output)
    try? fm.removeItem(at: unpacked)
    return output
  }

  nonisolated private static func extractAppFromDMG(dmgFile: URL, workDir: URL) throws -> URL {
    let fm = FileManager.default
    let mountPoint = workDir.appendingPathComponent("dmg-mount", isDirectory: true)
    try fm.createDirectory(at: mountPoint, withIntermediateDirectories: true)
    try runTool(
      "/usr/bin/hdiutil",
      args: ["attach", "-nobrowse", "-readonly", "-quiet", "-mountpoint", mountPoint.path, dmgFile.path]
    )
    defer {
      try? runTool("/usr/bin/hdiutil", args: ["detach", "-quiet", mountPoint.path])
    }
    let mountedApp = mountPoint.appendingPathComponent("iNodeClientRust.app", isDirectory: true)
    guard fm.fileExists(atPath: mountedApp.path) else { throw AppUpdaterError.unsafeArchive }
    let output = workDir.appendingPathComponent("iNodeClientRust.app", isDirectory: true)
    try runTool("/usr/bin/ditto", args: [mountedApp.path, output.path])
    return output
  }

  nonisolated private static func verifyStagedApp(_ app: URL, expectedVersion: String) throws {
    do {
      try runTool("/usr/bin/codesign", args: ["--verify", "--deep", "--strict", app.path])
    } catch {
      throw AppUpdaterError.invalidSignature
    }
    let plistURL = app.appendingPathComponent("Contents/Info.plist")
    guard let data = try? Data(contentsOf: plistURL),
      let plist = try? PropertyListSerialization.propertyList(from: data, format: nil)
        as? [String: Any],
      let bundleID = plist["CFBundleIdentifier"] as? String, bundleID == expectedBundleID,
      let version = plist["CFBundleShortVersionString"] as? String,
      SemanticVersion(version) == SemanticVersion(expectedVersion)
    else {
      throw AppUpdaterError.versionMismatch
    }
  }

  nonisolated private static func scheduleSwapAndRelaunch(
    stagedApp: URL, targetApp: URL
  ) throws {
    let parent = targetApp.deletingLastPathComponent()
    let siblingStage = parent.appendingPathComponent(
      ".iNodeClientRust-update-\(ProcessInfo.processInfo.processIdentifier)-\(UUID().uuidString.prefix(8))",
      isDirectory: true)
    let fm = FileManager.default
    try fm.createDirectory(at: siblingStage, withIntermediateDirectories: true)
    let readyApp = siblingStage.appendingPathComponent("iNodeClientRust.app", isDirectory: true)
    try runTool("/usr/bin/ditto", args: [stagedApp.path, readyApp.path])
    try? fm.removeItem(at: stagedApp.deletingLastPathComponent())

    // Fixed script; all paths and PID are passed strictly as positional arguments.
    let script = """
      set -eu
      pid="$1"
      ready="$2"
      target="$3"
      stage="$4"
      backup="${target}.backup.$$"
      i=0
      while /bin/kill -0 "$pid" 2>/dev/null && [ "$i" -lt 100 ]; do
        /bin/sleep 0.1
        i=$((i + 1))
      done
      if [ -e "$target" ]; then
        /bin/mv "$target" "$backup"
      fi
      if /bin/mv "$ready" "$target"; then
        /bin/rm -rf "$backup" "$stage"
        /usr/bin/open "$target"
      else
        if [ -e "$backup" ] && [ ! -e "$target" ]; then
          /bin/mv "$backup" "$target" || true
        fi
        /bin/rm -rf "$stage"
        exit 1
      fi
      """
    let launcher = Process()
    launcher.executableURL = URL(fileURLWithPath: "/bin/sh")
    launcher.arguments = [
      "-c", script, "inode-updater",
      String(ProcessInfo.processInfo.processIdentifier),
      readyApp.path, targetApp.path, siblingStage.path,
    ]
    launcher.standardInput = FileHandle.nullDevice
    launcher.standardOutput = FileHandle.nullDevice
    launcher.standardError = FileHandle.nullDevice
    try launcher.run()
  }
}
