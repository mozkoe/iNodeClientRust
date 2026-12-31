import Combine
import Foundation
import Security
import ServiceManagement

enum TunnelAuthorizationMode: String, CaseIterable, Identifiable {
  case manual
  case daemon

  var id: Self { self }
}

enum TunnelDaemonCommand: String, Sendable {
  case status = "__utun-daemon-status"
  case install = "__utun-daemon-install"
  case uninstall = "__utun-daemon-uninstall"
}

enum TunnelDaemonStatus: Equatable {
  case checking
  case notInstalled
  case installed
  case needsUpdate
  case unavailable

  static func parse(_ text: String) -> Self {
    switch text {
    case "INSTALLED": return .installed
    case "NEEDS_UPDATE": return .needsUpdate
    case "NOT_INSTALLED": return .notInstalled
    default: return .unavailable
    }
  }

  var symbol: String {
    switch self {
    case .installed: return "checkmark.shield.fill"
    case .needsUpdate, .unavailable: return "exclamationmark.triangle.fill"
    case .notInstalled, .checking: return "lock.shield"
    }
  }

  var statusText: String {
    switch self {
    case .installed: return L("settings.authStatusInstalled")
    case .needsUpdate: return L("settings.authStatusNeedsUpdate")
    case .notInstalled: return L("settings.authStatusNotInstalled")
    case .checking: return L("settings.authStatusChecking")
    case .unavailable: return L("settings.authStatusUnavailable")
    }
  }
}

struct TunnelDaemonDetails: Equatable {
  let status: TunnelDaemonStatus
  let installedVersion: String?
  let targetVersion: String?
  let installedHash: String?
  let targetHash: String?

  static func parse(_ text: String, fallbackTargetVersion: String? = nil) -> Self {
    let lines = text.split(whereSeparator: \.isNewline).map {
      String($0).trimmingCharacters(in: .whitespaces)
    }
    guard let first = lines.first, !first.isEmpty else {
      return Self(
        status: .unavailable, installedVersion: nil, targetVersion: fallbackTargetVersion,
        installedHash: nil, targetHash: nil)
    }
    let status = TunnelDaemonStatus.parse(first)
    var installedVersion: String?
    var targetVersion: String?
    var installedHash: String?
    var targetHash: String?
    for line in lines.dropFirst() {
      guard let space = line.firstIndex(of: " ") else { continue }
      let key = line[..<space]
      let value = line[line.index(after: space)...].trimmingCharacters(in: .whitespaces)
      guard !value.isEmpty else { continue }
      switch key {
      case "INSTALLED_VERSION": installedVersion = value
      case "TARGET_VERSION": targetVersion = value
      case "INSTALLED_HASH": installedHash = value
      case "TARGET_HASH": targetHash = value
      default: break
      }
    }
    let resolvedTarget = targetVersion ?? fallbackTargetVersion
    if status == .installed && installedVersion == nil {
      installedVersion = resolvedTarget
    }
    return Self(
      status: status, installedVersion: installedVersion, targetVersion: resolvedTarget,
      installedHash: installedHash, targetHash: targetHash)
  }
}

@MainActor
final class TunnelAuthorization: ObservableObject {
  typealias HelperRunner = @Sendable (TunnelDaemonCommand) -> (status: Int32, output: String)

  private static let modeKey = "TunnelAuthorizationMode"
  private static let dismissedUpdateKey = "DismissedDaemonUpdateSignature.v1"
  private let defaults: UserDefaults?
  private let runner: HelperRunner
  private let bundledServiceVersion: String?
  private var refreshGeneration = 0
  private var dismissedUpdateSignature: String?

  @Published private(set) var mode: TunnelAuthorizationMode?
  @Published private(set) var daemonStatus: TunnelDaemonStatus = .checking
  @Published private(set) var installedVersion: String?
  @Published private(set) var targetVersion: String?
  @Published private(set) var installedHash: String?
  @Published private(set) var targetHash: String?
  @Published private(set) var busy = false
  @Published private(set) var notice: AppMessage?
  @Published private(set) var isError = false
  @Published var showingUpdatePrompt = false
  var onIdle: (() -> Void)?

  var hasChosenMode: Bool { mode != nil }
  var needsModeChoice: Bool { mode == nil }
  var useDaemon: Bool { mode == .daemon }
  var hasServiceUpdate: Bool { daemonStatus == .needsUpdate }

  private var updateSignature: String? {
    guard daemonStatus == .needsUpdate else { return nil }
    let installed = installedVersion ?? "unknown"
    let installedDigest = installedHash ?? "unknown"
    let target = targetVersion ?? bundledServiceVersion ?? "unknown"
    let targetDigest = targetHash ?? "unknown"
    return "\(installed)#\(installedDigest)->\(target)#\(targetDigest)"
  }

  private var showHashDiff: Bool {
    daemonStatus == .needsUpdate && installedVersion != nil && installedVersion == targetVersion
      && installedHash != nil && targetHash != nil && installedHash != targetHash
  }

  var installedVersionText: String {
    switch daemonStatus {
    case .notInstalled:
      return L("settings.authVersionNotInstalled")
    case .checking:
      return "—"
    case .installed, .needsUpdate, .unavailable:
      guard let installedVersion else { return L("settings.authVersionUnknown") }
      if showHashDiff, let installedHash {
        return "\(installedVersion) (\(installedHash))"
      }
      return installedVersion
    }
  }

  var targetVersionText: String {
    guard let version = targetVersion ?? bundledServiceVersion else { return "—" }
    if showHashDiff, let targetHash {
      return "\(version) (\(targetHash))"
    }
    return version
  }

  init(
    defaults: UserDefaults? = .standard,
    serviceVersion: String? = Bundle.main.object(forInfoDictionaryKey: "VPNServiceVersion")
      as? String,
    runner: HelperRunner? = nil
  ) {
    self.defaults = defaults
    self.bundledServiceVersion = serviceVersion
    self.targetVersion = serviceVersion
    self.dismissedUpdateSignature = defaults?.string(forKey: Self.dismissedUpdateKey)
    self.runner = runner ?? { Self.defaultRunner($0) }
    if let raw = defaults?.string(forKey: Self.modeKey),
      let saved = TunnelAuthorizationMode(rawValue: raw)
    {
      mode = saved
    } else {
      mode = nil
    }
  }

  func selectMode(_ next: TunnelAuthorizationMode) {
    guard !busy, mode != next else { return }
    clearNotice()
    mode = next
    defaults?.set(next.rawValue, forKey: Self.modeKey)
  }

  func dismissUpdatePrompt() {
    showingUpdatePrompt = false
    if let signature = updateSignature {
      dismissedUpdateSignature = signature
      defaults?.set(signature, forKey: Self.dismissedUpdateKey)
    }
  }

  func clearNotice() {
    notice = nil
    isError = false
  }

  private func applyDetails(_ result: (status: Int32, output: String)) {
    guard result.status == 0 else {
      daemonStatus = .unavailable
      installedVersion = nil
      installedHash = nil
      showingUpdatePrompt = false
      return
    }
    let details = TunnelDaemonDetails.parse(
      result.output, fallbackTargetVersion: bundledServiceVersion)
    daemonStatus = details.status
    installedVersion = details.installedVersion
    targetVersion = details.targetVersion
    installedHash = details.installedHash
    targetHash = details.targetHash
    if mode == nil && (details.status == .installed || details.status == .needsUpdate) {
      mode = .daemon
      defaults?.set(TunnelAuthorizationMode.daemon.rawValue, forKey: Self.modeKey)
    }
    if details.status == .needsUpdate {
      if let signature = updateSignature, signature != dismissedUpdateSignature {
        showingUpdatePrompt = true
      }
    } else {
      showingUpdatePrompt = false
      if dismissedUpdateSignature != nil {
        dismissedUpdateSignature = nil
        defaults?.removeObject(forKey: Self.dismissedUpdateKey)
      }
    }
  }

  func refreshStatus() {
    guard !busy else { return }
    refreshGeneration += 1
    let generation = refreshGeneration
    if daemonStatus == .unavailable { daemonStatus = .checking }
    let run = runner
    Task { [weak self] in
      let result = await Self.dispatch(run, .status)
      guard let self, !self.busy, self.refreshGeneration == generation else { return }
      self.applyDetails(result)
    }
  }

  func installDaemon() {
    runAction(
      command: .install, expectedOutput: "INSTALLED", successStatus: .installed,
      successMode: .daemon, successKey: "settings.authInstalled",
      failureKey: "settings.authInstallFailed")
  }

  func uninstallDaemon() {
    runAction(
      command: .uninstall, expectedOutput: "NOT_INSTALLED", successStatus: .notInstalled,
      successMode: .manual, successKey: "settings.authUninstalled",
      failureKey: "settings.authUninstallFailed")
  }

  private func runAction(
    command: TunnelDaemonCommand, expectedOutput: String, successStatus: TunnelDaemonStatus,
    successMode: TunnelAuthorizationMode, successKey: String, failureKey: String
  ) {
    guard !busy else { return }
    refreshGeneration += 1
    busy = true
    clearNotice()
    let run = runner
    Task { [weak self] in
      let outcome = await Self.dispatch(run, command)
      let succeeded = outcome.status == 0 && outcome.output == expectedOutput
      let cancelled = outcome.status == 0 && outcome.output == "CANCELLED"
      let updatedStatus: (status: Int32, output: String)? =
        succeeded ? nil : await Self.dispatch(run, .status)
      guard let self else { return }
      self.busy = false
      if succeeded {
        self.daemonStatus = successStatus
        if successStatus == .installed {
          self.installedVersion = self.targetVersion ?? self.bundledServiceVersion
          self.installedHash = self.targetHash
        } else {
          self.installedVersion = nil
          self.installedHash = nil
        }
        self.showingUpdatePrompt = false
        self.dismissedUpdateSignature = nil
        self.defaults?.removeObject(forKey: Self.dismissedUpdateKey)
        self.mode = successMode
        self.defaults?.set(successMode.rawValue, forKey: Self.modeKey)
        self.notice = AppMessage(successKey)
        self.isError = false
      } else {
        if let updatedStatus {
          self.applyDetails(updatedStatus)
        }
        if cancelled {
          self.clearNotice()
        } else {
          self.notice = AppMessage(failureKey)
          self.isError = true
        }
      }
      let finish = self.onIdle
      self.onIdle = nil
      finish?()
    }
  }

  // Blocking Process/osascript waits can last up to 2 minutes; keep them off
  // Swift Concurrency's cooperative thread pool.
  private static func dispatch(
    _ run: @escaping HelperRunner, _ command: TunnelDaemonCommand
  ) async -> (status: Int32, output: String) {
    await withCheckedContinuation { continuation in
      DispatchQueue.global(qos: .userInitiated).async {
        continuation.resume(returning: run(command))
      }
    }
  }

  nonisolated private static func defaultRunner(_ command: TunnelDaemonCommand) -> (
    status: Int32, output: String
  ) {
    guard let hash = Bundle.main.object(forInfoDictionaryKey: "VPNEngineCDHash") as? String,
      hash.utf8.count == 40, hash.allSatisfy({ $0.isASCII && $0.isHexDigit })
    else { return (-1, "") }
    let engine = Bundle.main.bundleURL.appendingPathComponent("Contents/Helpers/inode-rs")
    guard let values = try? engine.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey]),
      values.isRegularFile == true, values.isSymbolicLink == false
    else { return (-1, "") }
    let flags = SecCSFlags(rawValue: 0)
    var staticCode: SecStaticCode?
    var requirement: SecRequirement?
    let rule = "cdhash H\"\(hash)\"" as CFString
    guard SecStaticCodeCreateWithPath(engine as CFURL, flags, &staticCode) == errSecSuccess,
      let staticCode,
      SecRequirementCreateWithString(rule, flags, &requirement) == errSecSuccess,
      let requirement,
      SecStaticCodeCheckValidity(
        staticCode, SecCSFlags(rawValue: UInt32(kSecCSStrictValidate)), requirement)
        == errSecSuccess
    else { return (-1, "") }
    let task = Process()
    task.executableURL = engine
    task.arguments = [command.rawValue]
    task.environment = ["PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "HOME": NSHomeDirectory()]
    let output = Pipe()
    task.standardInput = FileHandle.nullDevice
    task.standardOutput = output
    task.standardError = FileHandle.nullDevice
    do {
      try task.run()
      // Re-verify the running child if still alive (instant subcommands may have already exited).
      if task.isRunning {
        let attributes =
          [kSecGuestAttributePid: NSNumber(value: task.processIdentifier)] as CFDictionary
        var child: SecCode?
        if SecCodeCopyGuestWithAttributes(nil, attributes, flags, &child) == errSecSuccess,
          let child, SecCodeCheckValidity(child, flags, requirement) != errSecSuccess
        {
          task.terminate()
          task.waitUntilExit()
          return (-1, "")
        }
      }
      let data = (try? output.fileHandleForReading.read(upToCount: 512)) ?? Data()
      task.waitUntilExit()
      let text =
        String(data: data, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
      return (task.terminationStatus, text)
    } catch {
      return (-1, "")
    }
  }
}

enum LaunchAtLoginStatus: Equatable {
  case disabled
  case enabled
  case requiresApproval
}

@MainActor
final class LaunchAtLogin: ObservableObject {
  struct Backend: Sendable {
    let status: @Sendable () -> LaunchAtLoginStatus
    let register: @Sendable () throws -> Void
    let unregister: @Sendable () throws -> Void
    let openSettings: @MainActor @Sendable () -> Void
  }

  private let backend: Backend
  @Published private(set) var status: LaunchAtLoginStatus
  @Published private(set) var error: AppMessage?

  var isEnabled: Bool { status == .enabled || status == .requiresApproval }
  var needsApproval: Bool { status == .requiresApproval }

  init(backend: Backend? = nil) {
    let resolved = backend ?? Self.liveBackend
    self.backend = resolved
    self.status = resolved.status()
  }

  func refresh() {
    status = backend.status()
  }

  func clearError() {
    error = nil
  }

  func setEnabled(_ enabled: Bool) {
    error = nil
    do {
      if enabled {
        try backend.register()
      } else {
        try backend.unregister()
      }
      status = backend.status()
    } catch {
      status = backend.status()
      self.error = AppMessage("settings.launchAtLoginFailed")
    }
  }

  func openSystemSettings() {
    backend.openSettings()
  }

  static let previewBackend = Backend(
    status: { .disabled },
    register: {},
    unregister: {},
    openSettings: {}
  )

  private static let liveBackend = Backend(
    status: {
      switch SMAppService.mainApp.status {
      case .enabled: return .enabled
      case .requiresApproval: return .requiresApproval
      case .notRegistered, .notFound: return .disabled
      @unknown default: return .disabled
      }
    },
    register: { try SMAppService.mainApp.register() },
    unregister: { try SMAppService.mainApp.unregister() },
    openSettings: { SMAppService.openSystemSettingsLoginItems() }
  )
}
