import AppKit
import Combine
import Darwin
import Foundation
import Security

private struct EngineRequest: Encodable {
  let gateway, username, password, domain, pin: String
  var confirmedSystemLeaf: String?
  let verifyServer, reconnect, tls12Only, verify, checkOnly, useDaemon: Bool
}

@MainActor
struct AutoReconnectHooks {
  let password: (VPNProfile) throws -> String
  let fingerprint: (String) throws -> GatewayFingerprint?
  let useDaemon: () -> Bool
  let launchCheck: (VPNProfile) -> Void
  let launchSession: (VPNProfile, String, String?, Bool) -> Void
}

@MainActor
final class Engine: ObservableObject {
  @Published private(set) var state = "IDLE"
  @Published private(set) var running = false
  @Published private(set) var awaitingReconnect = false
  @Published private(set) var connectedAt: Date?
  @Published private(set) var log = ConnectionLog()
  @Published private(set) var status: AppMessage?
  var message: String { status?.text ?? "" }
  @Published private(set) var problem = false
  var active: Bool { running || awaitingReconnect }
  var isNetworkSatisfied: Bool { networkSatisfied }
  var reconnectOnNetworkChange = true
  var reconnectOnWake = true
  var changed: (() -> Void)?
  var onFinish: (() -> Void)?
  var onSessionOnline: (() -> Void)?
  var onSessionUnexpectedDrop: (() -> Void)?
  var onSessionDisconnected: (() -> Void)?
  private var process: Process?
  private var input: FileHandle?
  private var activity: NSObjectProtocol?
  private var isOpenVPN = false
  private var isCheckOnly = false
  private var isVerifyOnly = false
  private var isAutoReconnectPreflight = false
  private var activeTarget: CertificateReview.Target?
  private var cancelled = false
  private(set) var wasCancelled = false
  private(set) var hadConnected = false
  private(set) var lastErrorCode: String?
  private(set) var verified = false
  @Published private(set) var storedDates: AppMessage?
  var certificateDates: String? { storedDates?.text }
  @Published private(set) var certificateFingerprint: String?
  enum CertificateCheck { case verified, unverified }
  @Published private(set) var certificateReview: CertificateReview?
  private(set) var certificateCheck: CertificateCheck?
  var certificateChecked: Bool { certificateCheck != nil }
  var certificateVerified: Bool { certificateCheck == .verified }
  private(set) var checkedTarget: CertificateReview.Target?
  private(set) var certificateFailure = false
  private var authenticated: (() -> Void)?

  private var autoReconnectHooks: AutoReconnectHooks?
  private var autoReconnectProfile: VPNProfile?
  private var autoReconnectTask: Task<Void, Never>?
  private var autoReconnectDelay: TimeInterval = 1
  private var autoReconnectBaseDelay: TimeInterval = 1
  private var autoReconnectMaxDelay: TimeInterval = 30
  private var isAsleep = false
  private var isScreenLocked = false
  private var networkSatisfied = true
  private var lastNetworkSignature: String?
  private var waitingForKeychainUnlock = false
  private var notifiedDropForSession = false
  private var previousSessionEntries: [ConnectionLog.Entry] = []
  private var isRealConnectionLog = false
  private var persistLastLog: ((Data) -> Void)?

  init() {
    signal(SIGPIPE, SIG_IGN)
  }

  func configureLogStore(_ config: LocalConfig) {
    persistLastLog = { config.saveLastLog($0) }
    if let data = config.loadLastLog() {
      let restored = ConnectionLog.decodeEntries(data)
      if !restored.isEmpty {
        previousSessionEntries = restored
        if log.entries.isEmpty {
          log = ConnectionLog(restored: restored)
          isRealConnectionLog = true
        }
      }
    }
  }

  private func snapshotRealConnectionLog() {
    guard isRealConnectionLog else { return }
    let current = log.currentSessionEntries
    guard !current.isEmpty else { return }
    previousSessionEntries = current
    if let encoded = ConnectionLog.encodeEntries(current) {
      persistLastLog?(encoded)
    }
  }

  func configureAutoReconnect(
    store: ProfileStore, authorization: TunnelAuthorization, keychain: KeychainAuthorization,
    records: LocalConfig = LocalConfig()
  ) {
    autoReconnectHooks = AutoReconnectHooks(
      password: {
        guard keychain.isAuthorized else { return "" }
        return try store.password(for: $0)
      },
      fingerprint: { try records.fingerprint(for: $0) },
      useDaemon: { authorization.useDaemon },
      launchCheck: { [weak self] profile in
        self?.launchAutoReconnectCheck(profile: profile)
      },
      launchSession: { [weak self] profile, password, leaf, useDaemon in
        self?.launchAutoReconnectSession(
          profile: profile, password: password, confirmedSystemLeaf: leaf, useDaemon: useDaemon)
      }
    )
  }

  #if PROFILE_TEST
    func configureAutoReconnectForTesting(
      hooks: AutoReconnectHooks, baseDelay: TimeInterval = 0.01, maxDelay: TimeInterval = 0.08
    ) {
      autoReconnectHooks = hooks
      autoReconnectBaseDelay = baseDelay
      autoReconnectMaxDelay = maxDelay
      autoReconnectDelay = baseDelay
    }

    func simulateSessionStateForTesting(
      profile: VPNProfile, running: Bool, online: Bool = false, preflight: Bool = false
    ) {
      self.running = running
      self.isOpenVPN = false
      self.isCheckOnly = preflight
      self.isVerifyOnly = false
      self.isAutoReconnectPreflight = preflight
      if !preflight { self.isRealConnectionLog = true }
      self.cancelled = false
      self.wasCancelled = false
      self.lastErrorCode = nil
      self.certificateFailure = false
      self.problem = false
      self.status = nil
      self.activeTarget = CertificateReview.Target(profile)
      if !preflight { self.autoReconnectProfile = profile }
      if online {
        self.hadConnected = true
        self.state = "ONLINE"
      } else {
        self.state = preflight ? "DISCOVERING" : "AUTHENTICATING"
      }
    }

    func simulateConsumeForTesting(_ line: String) {
      consume(line)
    }

    func simulateFinishForTesting(
      target: CertificateReview.Target? = nil, certificateVerified: Bool = false,
      fingerprint: String? = nil
    ) {
      if isAutoReconnectPreflight {
        self.certificateCheck = certificateVerified ? .verified : nil
        self.certificateFingerprint = fingerprint
        self.checkedTarget = certificateVerified ? target : nil
      }
      finish(target: target ?? activeTarget)
    }
  #endif

  // Compare the running child against the exact signed engine selected by
  // the build. No account data has entered the pipe at this point.
  private func matchesBundle(_ process: Process) -> Bool {
    guard let hash = Bundle.main.object(forInfoDictionaryKey: "VPNEngineCDHash") as? String,
      hash.utf8.count == 40, hash.allSatisfy({ $0.isASCII && $0.isHexDigit })
    else { return false }
    let flags = SecCSFlags(rawValue: 0)
    let attributes =
      [kSecGuestAttributePid: NSNumber(value: process.processIdentifier)] as CFDictionary
    var child: SecCode?
    var requirement: SecRequirement?
    let rule = "cdhash H\"\(hash)\"" as CFString
    guard SecRequirementCreateWithString(rule, flags, &requirement) == errSecSuccess,
      let requirement,
      SecCodeCopyGuestWithAttributes(nil, attributes, flags, &child) == errSecSuccess, let child
    else { return false }
    return SecCodeCheckValidity(child, flags, requirement) == errSecSuccess && process.isRunning
  }

  static var labels: [String: String] {
    [
      "CONNECTING": L("ovpn.connecting"),
      "IDLE": L("engine.label.idle"), "DISCOVERING": L("engine.label.discovering"),
      "AUTHENTICATING": L("engine.label.authenticating"), "HANDSHAKE": L("engine.label.handshake"),
      "CONFIGURING": L("engine.label.configuring"), "ONLINE": L("engine.label.online"),
      "RECONNECTING": L("engine.label.reconnecting"), "CLOSING": L("engine.label.closing"),
      "STOPPING": L("engine.label.closing"),
    ]
  }
  static let errors: [String: AppMessage] =
    [
      "UNSUPPORTED": AppMessage("ovpn.coreUnsupported"),
      "NETWORK": AppMessage("engine.error.network"),
      "CERT_LIFETIME": AppMessage("engine.error.certificateLifetime"),
      "TRUST": AppMessage("engine.error.trust"), "PROTOCOL": AppMessage("engine.error.protocol"),
      "AUTH": AppMessage("engine.error.auth"), "INVALID": AppMessage("engine.error.invalid"),
      "KEY_PASS": AppMessage("ovpn.keyPasswordFailed"),
      "CHALLENGE": AppMessage("ovpn.challengeRequired"),
      "HANDSHAKE_FAILED": AppMessage("engine.error.handshake"),
      "DEVICE": AppMessage("engine.error.device"),
      "ROUTE_CONFLICT": AppMessage("engine.error.routeConflict"),
      "SESSION_EXPIRED": AppMessage("engine.error.sessionExpired"),
      "LOST": AppMessage("engine.error.lost"),
      "LOGOUT": AppMessage("engine.error.logout"),
    ]
  var label: String {
    if !running && awaitingReconnect { return L("engine.label.reconnecting") }
    return Self.labels[state] ?? L("engine.label.idle")
  }
  var online: Bool { state == "ONLINE" }

  func notice(_ value: AppMessage? = nil, error: Bool = false) {
    status = value
    problem = error
    if error, let value { log.add(value, .failure) }
  }

  private func resetCertificateState() {
    verified = false
    certificateCheck = nil
    checkedTarget = nil
    certificateFailure = false
    storedDates = nil
    certificateFingerprint = nil
    certificateReview = nil
  }

  func clearCheck() {
    guard !active else { return }
    resetCertificateState()
    hadConnected = false
    lastErrorCode = nil
    wasCancelled = false
    autoReconnectProfile = nil
    if !isRealConnectionLog {
      if previousSessionEntries.isEmpty {
        log = ConnectionLog()
      } else {
        log = ConnectionLog(restored: previousSessionEntries)
        isRealConnectionLog = true
      }
    }
    notice()
  }

  func checkCertificate(profile: VPNProfile) {
    guard !active else { return }
    launch(
      profile: profile.verificationTarget(), password: "", verify: false, checkOnly: true,
      useDaemon: false, onAuthenticated: nil)
  }

  func start(
    profile: VPNProfile, password: String, verify: Bool, confirmedSystemLeaf: String? = nil,
    useDaemon: Bool = false, onAuthenticated: (() -> Void)? = nil
  ) {
    guard !active else { return }
    guard !profile.needsGatewayReview else {
      return notice(AppMessage("engine.error.reviewGateway"), error: true)
    }
    if profile.serverVerification == .system {
      guard let confirmedSystemLeaf, certificateVerified, !problem,
        checkedTarget == CertificateReview.Target(profile),
        certificateFingerprint == confirmedSystemLeaf
      else { return notice(AppMessage("cert.unconfirmed"), error: true) }
    } else if confirmedSystemLeaf != nil {
      return notice(AppMessage("cert.unconfirmed"), error: true)
    }
    guard !profile.username.isEmpty, !password.isEmpty else {
      return notice(AppMessage("engine.error.credentials"), error: true)
    }
    launch(
      profile: profile, password: password, verify: verify, checkOnly: false,
      confirmedSystemLeaf: confirmedSystemLeaf, useDaemon: useDaemon,
      onAuthenticated: onAuthenticated)
  }

  private func launchAutoReconnectCheck(profile: VPNProfile) {
    guard awaitingReconnect, !running else { return }
    launch(
      profile: profile.verificationTarget(), password: "", verify: false, checkOnly: true,
      useDaemon: false, onAuthenticated: nil, preserveLog: true, autoReconnectPreflight: true)
  }

  private func launchAutoReconnectSession(
    profile: VPNProfile, password: String, confirmedSystemLeaf: String?, useDaemon: Bool
  ) {
    guard awaitingReconnect, !running else { return }
    launch(
      profile: profile, password: password, verify: false, checkOnly: false,
      confirmedSystemLeaf: confirmedSystemLeaf, useDaemon: useDaemon,
      onAuthenticated: nil, preserveLog: true)
  }

  private func launch(
    profile: VPNProfile, password: String, verify: Bool, checkOnly: Bool,
    confirmedSystemLeaf: String? = nil, useDaemon: Bool = false,
    onAuthenticated: (() -> Void)?, preserveLog: Bool = false,
    autoReconnectPreflight: Bool = false
  ) {
    if preserveLog {
      resetCertificateState()
      notice()
    } else {
      let realConnection = !checkOnly && !verify
      if realConnection { snapshotRealConnectionLog() }
      clearCheck()
      log = ConnectionLog(
        username: profile.username, checkOnly: checkOnly,
        previous: realConnection ? previousSessionEntries : [])
      isRealConnectionLog = realConnection
      notifiedDropForSession = false
    }
    if let reason = profile.validationError {
      if preserveLog {
        abortAutoReconnect(message: reason, error: true)
      } else {
        notice(reason, error: true)
      }
      return
    }
    if !checkOnly && !preserveLog && profile.serverVerification == .disabled {
      log.add(AppMessage("log.verificationDisabled"))
    }
    if !checkOnly && !verify {
      autoReconnectProfile = profile
    } else if !preserveLog {
      autoReconnectProfile = nil
    }
    isCheckOnly = checkOnly
    isVerifyOnly = verify
    isAutoReconnectPreflight = autoReconnectPreflight
    let request = EngineRequest(
      gateway: profile.gateway, username: profile.username,
      password: password, domain: profile.domain, pin: profile.pin,
      confirmedSystemLeaf: confirmedSystemLeaf,
      verifyServer: profile.serverVerification != .disabled,
      reconnect: profile.reconnect,
      tls12Only: profile.tls12Only, verify: verify, checkOnly: checkOnly,
      useDaemon: !checkOnly && !verify && useDaemon)
    spawn(
      request, command: "__gui", checkOnly: checkOnly, target: CertificateReview.Target(profile),
      onAuthenticated: onAuthenticated)
  }

  func startOpenVPN(_ request: OpenVPNRequest, checkOnly: Bool = false) {
    guard !active else { return }
    if !checkOnly { snapshotRealConnectionLog() }
    clearCheck()
    isCheckOnly = checkOnly
    isVerifyOnly = false
    isAutoReconnectPreflight = false
    autoReconnectProfile = nil
    log = ConnectionLog(
      username: request.username, checkOnly: checkOnly, openVPN: true,
      previous: checkOnly ? [] : previousSessionEntries)
    isRealConnectionLog = !checkOnly
    notifiedDropForSession = false
    spawn(request, command: checkOnly ? "__ovpn-check" : "__ovpn", checkOnly: checkOnly)
  }

  private func spawn(
    _ request: some Encodable, command: String, checkOnly: Bool,
    target: CertificateReview.Target? = nil, onAuthenticated: (() -> Void)? = nil
  ) {
    isOpenVPN = target == nil
    let engine = Bundle.main.bundleURL.appendingPathComponent("Contents/Helpers/inode-rs")
    let task = Process()
    task.executableURL = engine
    task.arguments = [command]
    task.environment = ["PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "HOME": NSHomeDirectory()]
    let control = Pipe()
    let events = Pipe()
    task.standardInput = control
    task.standardOutput = events
    task.standardError = FileHandle.nullDevice
    do {
      var bytes = try JSONEncoder().encode(request)
      defer { bytes.resetBytes(in: 0..<bytes.count) }
      bytes.append(10)
      guard bytes.count < (isOpenVPN ? 2 * 1024 * 1024 : 32768) else {
        return notice(AppMessage("engine.error.requestSize"), error: true)
      }
      try task.run()
      let writer = control.fileHandleForWriting
      guard matchesBundle(task) else {
        try? writer.close()
        if task.isRunning { task.terminate() }
        return notice(AppMessage("engine.error.signature"), error: true)
      }
      do { try writer.write(contentsOf: bytes) } catch {
        try? writer.close()
        throw error
      }
      input = writer
      process = task
      activeTarget = target
      authenticated = onAuthenticated
      running = true
      cancelled = false
      wasCancelled = false
      lastErrorCode = nil
      state = isOpenVPN ? "CONNECTING" : "DISCOVERING"
      if activity == nil {
        activity = ProcessInfo.processInfo.beginActivity(
          options: [
            .userInitiatedAllowingIdleSystemSleep,
            .automaticTerminationDisabled,
            .suddenTerminationDisabled,
          ],
          reason: "Active SSL VPN session")
      }
      notice()
      changed?()
      let reader = events.fileHandleForReading
      Task { [weak self] in
        var stopped = false
        do {
          for try await line in reader.bytes.lines {
            guard let self, self.process === task else { return }
            stopped = line == "STOPPED"
            self.consume(line)
          }
        } catch { self?.notice(AppMessage("engine.error.communication"), error: true) }
        guard let self, self.process === task else { return }
        if checkOnly && (self.certificateChecked || self.verified) {
          let exitedCleanly = await Task.detached {
            task.waitUntilExit()
            return task.terminationReason == .exit && task.terminationStatus == 0
          }.value
          if stopped && exitedCleanly && !self.cancelled && !self.problem {
            self.checkedTarget = target
          } else {
            self.verified = false
            self.certificateCheck = nil
            if !self.cancelled && !self.problem {
              self.notice(AppMessage("engine.error.communication"), error: true)
            }
          }
        }
        self.finish(target: target)
      }
    } catch { notice(AppMessage("engine.error.launch"), error: true) }
  }

  // These dates describe the presented certificate, not a trust decision.
  static func formatValidity(_ line: String) -> String? {
    parseValidity(line)?.text
  }

  private static func parseValidity(_ line: String) -> AppMessage? {
    let parts = line.split(separator: " ", omittingEmptySubsequences: false)
    guard parts.count == 3, parts[0] == "CERT_DATES",
      let start = Int64(parts[1]), let end = Int64(parts[2]),
      start >= -62_135_596_800, end <= 253_402_300_799, start <= end
    else { return nil }
    let formatter = DateFormatter()
    formatter.locale = Locale(identifier: "en_US_POSIX")
    formatter.timeZone = TimeZone(secondsFromGMT: 0)
    formatter.dateFormat = "yyyy-MM-dd"
    let from = formatter.string(from: Date(timeIntervalSince1970: Double(start)))
    let to = formatter.string(from: Date(timeIntervalSince1970: Double(end)))
    return AppMessage("engine.certificate.validity", from, to)
  }

  static func parseFingerprint(_ line: String) -> String? {
    let tag = "CERT_SHA256 "
    guard line.hasPrefix(tag), line.utf8.count == tag.utf8.count + 64 else { return nil }
    return VPNProfile.normalizedPin(String(line.dropFirst(tag.count)))
  }

  private func consume(_ line: String) {
    guard !cancelled || line == "LOGOUT" else { return }
    if line.hasPrefix("CERT_DATES ") {
      storedDates = Self.parseValidity(line)
      return
    }
    if line.hasPrefix("CERT_SHA256 ") {
      certificateFingerprint = Self.parseFingerprint(line)
      return
    }
    if line == "CERT_VALID" {
      guard !isOpenVPN, activeTarget?.serverVerification != .disabled else { return }
      log.receive(line)
      certificateCheck = .verified
      notice(AppMessage("engine.certificate.valid"))
      changed?()
      return
    }
    if line == "CERT_UNVERIFIED" {
      guard !isOpenVPN, activeTarget?.serverVerification == .disabled else { return }
      log.receive(line)
      certificateCheck = .unverified
      notice(AppMessage("engine.certificate.unverified"))
      changed?()
      return
    }
    log.receive(line)
    if let error = Self.errors[line] {
      lastErrorCode = line
      certificateFailure = !isOpenVPN && ["CERT_LIFETIME", "TRUST"].contains(line)
      if isOpenVPN && line == "TRUST" {
        notice(AppMessage("ovpn.trust"), error: true)
      } else if line == "CERT_LIFETIME" && state != "DISCOVERING" {
        // The original connection may already have authenticated.
        notice(AppMessage("engine.error.certificateLifetimeLater"), error: true)
      } else {
        notice(error, error: true)
      }
    } else if line == "OVPN_VALID" && isOpenVPN {
      verified = true
      notice(AppMessage("ovpn.valid"))
    } else if line == "VERIFIED" {
      verified = true
      if !problem { notice(AppMessage("engine.verified")) }
    } else if Self.labels[line] != nil {
      if line == "HANDSHAKE" {
        let done = authenticated
        authenticated = nil
        done?()
      }
      if line == "ONLINE" {
        hadConnected = true
        awaitingReconnect = false
        autoReconnectTask?.cancel()
        autoReconnectTask = nil
        autoReconnectDelay = autoReconnectBaseDelay
        waitingForKeychainUnlock = false
        notifiedDropForSession = false
        notice()
        snapshotRealConnectionLog()
      }
      let wasOnline = state == "ONLINE"
      if line == "RECONNECTING" {
        snapshotRealConnectionLog()
      }
      state = line
      connectedAt = online ? Date() : nil
      if line == "ONLINE" && isRealConnectionLog {
        onSessionOnline?()
      } else if line == "RECONNECTING" && wasOnline && isRealConnectionLog && !notifiedDropForSession
      {
        notifiedDropForSession = true
        onSessionUnexpectedDrop?()
      }
    }
    changed?()
  }

  func handleWillSleep() {
    isAsleep = true
    autoReconnectTask?.cancel()
    autoReconnectTask = nil
  }

  func handleDidWake() {
    isAsleep = false
    guard reconnectOnWake else {
      if awaitingReconnect {
        cancelAutoReconnect(disconnectedNotice: true)
      }
      return
    }
    if running {
      notifyWake()
    } else if awaitingReconnect {
      autoReconnectDelay = autoReconnectBaseDelay
      scheduleAutoReconnect()
    }
  }

  func handleScreenLock(_ locked: Bool) {
    isScreenLocked = locked
    if !locked && awaitingReconnect && !running && !isAsleep {
      waitingForKeychainUnlock = false
      autoReconnectDelay = autoReconnectBaseDelay
      scheduleAutoReconnect()
    }
  }

  func handleNetworkPath(satisfied: Bool, signature: String) {
    let wasSatisfied = networkSatisfied
    let changed = lastNetworkSignature != nil && lastNetworkSignature != signature
    networkSatisfied = satisfied
    lastNetworkSignature = signature
    if running && !isCheckOnly && !isVerifyOnly && !isAsleep && satisfied && changed
      && reconnectOnNetworkChange
    {
      notifyWake()
    }
    guard awaitingReconnect && !running && !isAsleep else { return }
    if !satisfied {
      autoReconnectTask?.cancel()
      autoReconnectTask = nil
    } else if !wasSatisfied || changed || autoReconnectTask == nil {
      autoReconnectDelay = autoReconnectBaseDelay
      scheduleAutoReconnect()
    }
  }

  private func notifyWake() {
    guard running, !cancelled, !isCheckOnly,
      !["CLOSING", "STOPPING"].contains(state),
      let input
    else { return }
    try? input.write(contentsOf: Data("WAKE\n".utf8))
  }

  func cancelAutoReconnect(disconnectedNotice: Bool = false) {
    let wasWaiting = awaitingReconnect
    awaitingReconnect = false
    isAutoReconnectPreflight = false
    waitingForKeychainUnlock = false
    autoReconnectTask?.cancel()
    autoReconnectTask = nil
    autoReconnectProfile = nil
    autoReconnectDelay = autoReconnectBaseDelay
    if wasWaiting && !running {
      wasCancelled = true
      state = "IDLE"
      connectedAt = nil
      endActivityIfIdle()
      if disconnectedNotice {
        log.recordDisconnected()
        notice(AppMessage("engine.disconnected"))
      }
      snapshotRealConnectionLog()
      if isRealConnectionLog { onSessionDisconnected?() }
      changed?()
    }
  }

  func stop() {
    if awaitingReconnect && !running {
      cancelAutoReconnect(disconnectedNotice: true)
      return
    }
    guard running, !cancelled else { return }
    awaitingReconnect = false
    isAutoReconnectPreflight = false
    waitingForKeychainUnlock = false
    autoReconnectTask?.cancel()
    autoReconnectTask = nil
    autoReconnectProfile = nil
    cancelled = true
    wasCancelled = true
    resetCertificateState()
    state = "STOPPING"
    connectedAt = nil
    log.receive(state)
    try? input?.close()
    input = nil
    changed?()
  }

  private func endActivityIfIdle() {
    guard !running && !awaitingReconnect else { return }
    if let activity { ProcessInfo.processInfo.endActivity(activity) }
    activity = nil
  }

  private func canAutoReconnect(_ profile: VPNProfile) -> Bool {
    profile.reconnect && profile.saveUsername && profile.savePassword
      && profile.validationError == nil && autoReconnectHooks != nil
  }

  private enum PasswordLookup {
    case ready(String)
    case waitForUnlock
    case failed(AppMessage)
  }

  private func lookupAutoReconnectPassword(
    profile: VPNProfile, hooks: AutoReconnectHooks
  ) -> PasswordLookup {
    do {
      let pwd = try hooks.password(profile)
      guard !pwd.isEmpty else {
        return .failed(AppMessage("engine.error.sessionExpired"))
      }
      return .ready(pwd)
    } catch {
      let message = AppMessage(error: error)
      if message.key == "profile.keychainAccess",
        let code = message.arguments.first,
        [String(errSecInteractionNotAllowed), String(errSecAuthFailed)].contains(code),
        isScreenLocked
      {
        return .waitForUnlock
      }
      return .failed(message)
    }
  }

  private func abortAutoReconnect(message: AppMessage, error: Bool) {
    awaitingReconnect = false
    isAutoReconnectPreflight = false
    waitingForKeychainUnlock = false
    autoReconnectTask?.cancel()
    autoReconnectTask = nil
    autoReconnectProfile = nil
    autoReconnectDelay = autoReconnectBaseDelay
    state = "IDLE"
    connectedAt = nil
    endActivityIfIdle()
    notice(message, error: error)
    if isRealConnectionLog {
      log.recordDisconnected()
      snapshotRealConnectionLog()
    }
    changed?()
  }

  private func scheduleAutoReconnect() {
    autoReconnectTask?.cancel()
    autoReconnectTask = nil
    guard awaitingReconnect, !running, !isAsleep, networkSatisfied,
      let profile = autoReconnectProfile, let hooks = autoReconnectHooks
    else { return }
    if isScreenLocked && (!hooks.useDaemon() || waitingForKeychainUnlock) {
      return
    }
    let delay = autoReconnectDelay
    autoReconnectTask = Task { [weak self] in
      if delay > 0 {
        let nanos = UInt64(delay * 1_000_000_000)
        try? await Task.sleep(nanoseconds: nanos)
      }
      guard !Task.isCancelled, let self else { return }
      self.autoReconnectTask = nil
      self.performAutoReconnect(profile: profile, hooks: hooks)
    }
  }

  private func performAutoReconnect(profile: VPNProfile, hooks: AutoReconnectHooks) {
    guard awaitingReconnect, !running, !isAsleep, networkSatisfied else { return }
    let useDaemon = hooks.useDaemon()
    if isScreenLocked && (!useDaemon || waitingForKeychainUnlock) {
      return
    }
    if profile.serverVerification == .system {
      hooks.launchCheck(profile)
      return
    }
    switch lookupAutoReconnectPassword(profile: profile, hooks: hooks) {
    case .ready(let pwd):
      waitingForKeychainUnlock = false
      hooks.launchSession(profile, pwd, nil, useDaemon)
    case .waitForUnlock:
      waitingForKeychainUnlock = true
    case .failed(let msg):
      abortAutoReconnect(message: msg, error: true)
    }
  }

  private func finish(target: CertificateReview.Target?) {
    try? input?.close()
    input = nil
    process = nil
    activeTarget = nil
    authenticated = nil
    running = false
    connectedAt = nil
    log.clearAddress()

    if isAutoReconnectPreflight {
      isAutoReconnectPreflight = false
      if cancelled {
        abortAutoReconnect(message: AppMessage("engine.disconnected"), error: false)
        return
      }
      if let target, certificateFailure && problem, let status,
        let observed = certificateFingerprint
      {
        certificateReview = CertificateReview(
          target: target, observed: observed, dates: storedDates, failure: status)
        abortAutoReconnect(message: status, error: true)
        return
      }
      if certificateVerified && !problem, let digest = certificateFingerprint,
        let profile = autoReconnectProfile, let hooks = autoReconnectHooks
      {
        let saved = try? hooks.fingerprint(profile.gateway)
        guard saved?.systemVerified == true, saved?.sha256 == digest else {
          abortAutoReconnect(message: AppMessage("cert.changedTitle"), error: true)
          return
        }
        let useDaemon = hooks.useDaemon()
        if isScreenLocked && !useDaemon {
          state = "RECONNECTING"
          status = AppMessage("client.reconnectingWait")
          problem = false
          changed?()
          return
        }
        switch lookupAutoReconnectPassword(profile: profile, hooks: hooks) {
        case .ready(let pwd):
          waitingForKeychainUnlock = false
          hooks.launchSession(profile, pwd, digest, useDaemon)
          return
        case .waitForUnlock:
          waitingForKeychainUnlock = true
          state = "RECONNECTING"
          status = AppMessage("client.reconnectingWait")
          problem = false
          changed?()
          return
        case .failed(let msg):
          abortAutoReconnect(message: msg, error: true)
          return
        }
      }
      if !certificateFailure && lastErrorCode == "NETWORK" {
        state = "RECONNECTING"
        problem = false
        status = AppMessage("client.reconnectingWait")
        autoReconnectDelay = min(autoReconnectDelay * 2, autoReconnectMaxDelay)
        changed?()
        scheduleAutoReconnect()
        return
      }
      abortAutoReconnect(message: status ?? AppMessage("engine.error.exited"), error: true)
      return
    }

    if !isOpenVPN && !isCheckOnly && !isVerifyOnly && !cancelled,
      let profile = autoReconnectProfile, canAutoReconnect(profile)
    {
      let code = lastErrorCode ?? ""
      let entering =
        !awaitingReconnect && hadConnected && !certificateFailure
        && ["SESSION_EXPIRED", "LOST"].contains(code)
      let continuing =
        awaitingReconnect && !certificateFailure
        && ["NETWORK", "SESSION_EXPIRED", "LOST", "HANDSHAKE_FAILED"].contains(code)
      if entering || continuing {
        if entering {
          awaitingReconnect = true
          waitingForKeychainUnlock = false
          autoReconnectDelay = autoReconnectBaseDelay
          log.markRestoring()
          log.add(AppMessage("log.reauthenticating"))
          if isRealConnectionLog && !notifiedDropForSession {
            notifiedDropForSession = true
            onSessionUnexpectedDrop?()
          }
        } else {
          log.markRestoring()
          autoReconnectDelay = min(autoReconnectDelay * 2, autoReconnectMaxDelay)
        }
        state = "RECONNECTING"
        problem = false
        status = AppMessage("client.reconnectingWait")
        changed?()
        scheduleAutoReconnect()
        return
      }
    }

    awaitingReconnect = false
    waitingForKeychainUnlock = false
    autoReconnectTask?.cancel()
    autoReconnectTask = nil
    if !isCheckOnly { autoReconnectProfile = nil }
    endActivityIfIdle()
    if let target, !cancelled && certificateFailure && problem, let status,
      let observed = certificateFingerprint
    {
      certificateReview = CertificateReview(
        target: target, observed: observed, dates: storedDates, failure: status)
    }
    state = "IDLE"
    if !isCheckOnly && !isVerifyOnly && (cancelled || hadConnected) {
      log.recordDisconnected()
    } else if cancelled && !problem {
      log.add(AppMessage("engine.disconnected"))
    }
    if message.isEmpty {
      notice(
        cancelled ? AppMessage("engine.disconnected") : AppMessage("engine.error.exited"),
        error: !cancelled)
    }
    if isRealConnectionLog {
      snapshotRealConnectionLog()
      if !cancelled && hadConnected && !notifiedDropForSession {
        notifiedDropForSession = true
        onSessionUnexpectedDrop?()
      }
      if cancelled || hadConnected {
        onSessionDisconnected?()
      }
    }
    changed?()
    let callback = onFinish
    onFinish = nil
    callback?()
  }
}
