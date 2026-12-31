import AppKit
import SwiftUI
import UniformTypeIdentifiers

extension Notification.Name {
  static let vpnShowAbout = Notification.Name("iNodeClientRust.showAbout")
  static let vpnShowSettings = Notification.Name("iNodeClientRust.showSettings")
  static let vpnCheckUpdates = Notification.Name("iNodeClientRust.checkUpdates")
}

@MainActor
final class MenuBridge: ObservableObject {
  var activeH3CProfileID: UUID?
  var activeH3CProfileName = ""
  var hasConnectedOnce = false
  var onStateChanged: (() -> Void)?
  var onBringToFront: (() -> Void)?
  var onPreferredHeightChanged: ((CGFloat) -> Void)?
  var connectFromMenu: (() -> Void)?
  var autoReconnectFromLifecycle: (() -> Void)?
  var selectH3CProfileFromMenu: ((UUID?) -> Void)?
  var selectOpenVPNProfileFromMenu: ((UUID?) -> Void)?
}

private let blue = Color(red: 0.08, green: 0.32, blue: 0.78)
private let ink = Color(red: 0.08, green: 0.14, blue: 0.26)
private let slate = Color(red: 0.32, green: 0.39, blue: 0.51)
private let rule = Color(red: 0.85, green: 0.88, blue: 0.93)

struct ClientView: View {
  @ObservedObject private var languages = LanguageStore.shared
  @ObservedObject var engine: Engine
  @ObservedObject var store: ProfileStore
  @ObservedObject var openVPN: OpenVPN
  @ObservedObject var authorization: TunnelAuthorization
  @ObservedObject var keychain: KeychainAuthorization
  @ObservedObject var launchAtLogin: LaunchAtLogin
  @ObservedObject var advanced: AdvancedSettings
  @ObservedObject var updater: AppUpdater
  var menuBridge: MenuBridge
  @State private var profile = VPNProfile()
  @State private var password = ""
  @State private var passwordVisible = false
  @State private var keyPasswordVisible = false
  @State private var proxyPasswordVisible = false
  var records = LocalConfig()
  @State private var preflight: FirstLogin?
  @State private var gatewayReview: GatewayApproval?
  @State private var approved: GatewayApproval?
  @State private var certificateReview: CertificateReview?
  @State private var showingLog = false
  @State private var removing = false
  @State private var installingFromPrompt = false
  @State private var showingAuthChoice = false
  @State private var startedFromMenu = false
  @AppStorage("ShowConnectionDuration") private var showConnectionDuration = true
  @State private var trafficLightCenterY: CGFloat = 16
  @State private var measuredFormHeight: CGFloat = 0
  @State private var measuredFooterHeight: CGFloat = 0
  @StateObject private var settingsWindow = SettingsWindowController()
  @State private var vaultLoaded = false
  @State private var confirmReplace = false
  @State private var next: VPNProfile?
  @State private var baseline = VPNProfile()
  @State private var ready = false
  @State private var editedPassword = false
  @State private var fromVault = false
  @State private var keychainNeedsAuthorization = false
  @State private var openVPNVaultLoaded = false
  @State private var openVPNFromVault = false
  @State private var openVPNEditedPassword = false
  @State private var openVPNKeychainNeedsAuthorization = false
  @State private var openVPNReloadFlash = false
  @State private var pendingLaunchAutoConnect = false
  @State private var pendingLogin: FirstLogin?
  private static let selectedH3CProfileKey = "H3CSelectedProfile.v1"
  private var usesDefaultName: Bool {
    !saved && profile.name == baseline.name
      && languages.catalogs.contains { $0.strings["profile.name"] == profile.name }
  }
  private var saved: Bool { store.profiles.contains(where: { $0.id == profile.id }) }
  private var hasProfileChanges: Bool { profile != baseline || editedPassword }
  private var hasOpenVPNChanges: Bool {
    openVPN.requiresCredentials && (openVPN.hasUnsavedCredentialChanges || openVPNEditedPassword)
  }

  private func syncMenuBridge() {
    menuBridge.activeH3CProfileID = profile.id
    menuBridge.activeH3CProfileName = profile.name
    menuBridge.onStateChanged?()
  }

  private func select(_ item: VPNProfile, force: Bool = false) {
    passwordVisible = false
    if !force && (profile != baseline || editedPassword) {
      next = item
      confirmReplace = true
      return
    }
    profile = item
    settingsWindow.close()
    showingLog = false
    pendingLogin = nil
    fromVault = false
    keychainNeedsAuthorization = false
    baseline = item
    editedPassword = false
    password = ""
    engine.clearCheck()
    vaultLoaded = false
    if store.profiles.contains(where: { $0.id == item.id }) {
      UserDefaults.standard.set(item.id.uuidString, forKey: Self.selectedH3CProfileKey)
    }
    syncMenuBridge()
    if !openVPN.selected && keychain.isAuthorized { loadVault() }
  }

  @discardableResult
  private func loadVault(manual: Bool = false, ignoreGuard: Bool = false) -> Bool {
    guard ignoreGuard || !vaultLoaded else { return true }
    vaultLoaded = true
    do {
      password = try store.password(for: profile)
      fromVault = !password.isEmpty
      keychainNeedsAuthorization = false
      keychain.authorize()
      if manual {
        engine.notice(
          fromVault ? AppMessage("client.keychainLoaded") : AppMessage("client.keychainAuthorized"))
      }
      return true
    } catch {
      let message = AppMessage(error: error)
      keychainNeedsAuthorization = message.key == "profile.keychainAccess"
      engine.notice(message, error: true)
      return false
    }
  }

  private func authorizeKeychain() {
    guard !engine.active, !openVPN.selected else { return }
    passwordVisible = false
    if store.hasSavedPassword(for: profile) && password.isEmpty {
      vaultLoaded = false
      _ = loadVault(manual: true)
    } else if profile.savePassword && !password.isEmpty && profile.validationError == nil {
      _ = save()
    } else {
      keychainNeedsAuthorization = false
      keychain.authorize()
      engine.notice(AppMessage("client.keychainAuthorized"))
    }
  }

  @discardableResult
  private func loadOpenVPNVault(manual: Bool = false, ignoreGuard: Bool = false) -> Bool {
    guard ignoreGuard || !openVPNVaultLoaded else { return true }
    openVPNVaultLoaded = true
    do {
      let loaded = try openVPN.loadSavedPassword()
      openVPN.password = loaded
      openVPNFromVault = !loaded.isEmpty
      openVPNEditedPassword = false
      openVPNKeychainNeedsAuthorization = false
      keychain.authorize()
      if manual {
        engine.notice(
          openVPNFromVault
            ? AppMessage("client.keychainLoaded") : AppMessage("client.keychainAuthorized"))
      }
      return true
    } catch {
      let message = AppMessage(error: error)
      openVPNKeychainNeedsAuthorization = message.key == "profile.keychainAccess"
      engine.notice(message, error: true)
      return false
    }
  }

  private func authorizeOpenVPNKeychain() {
    guard !engine.active, openVPN.selected else { return }
    passwordVisible = false
    if openVPN.hasSavedPassword && openVPN.password.isEmpty {
      openVPNVaultLoaded = false
      _ = loadOpenVPNVault(manual: true)
    } else if openVPN.savePassword && !openVPN.password.isEmpty {
      _ = saveOpenVPN()
    } else {
      openVPNKeychainNeedsAuthorization = false
      keychain.authorize()
      engine.notice(AppMessage("client.keychainAuthorized"))
    }
  }

  private func saveOpenVPN(silent: Bool = false) -> Bool {
    passwordVisible = false
    do {
      try openVPN.saveCredentials(passwordFromVault: openVPNFromVault)
      openVPNEditedPassword = false
      openVPNKeychainNeedsAuthorization = false
      if openVPN.saveUsername && openVPN.savePassword {
        keychain.authorize()
      }
      if !silent { engine.notice(AppMessage("client.saved")) }
      return true
    } catch {
      engine.notice(AppMessage(error: error), error: true)
      return false
    }
  }

  private func save(silent: Bool = false, confirmedSystemLeaf: String? = nil) -> Bool {
    passwordVisible = false
    if let reason = profile.validationError {
      engine.notice(reason, error: true)
      return false
    }
    do {
      // An unedited Keychain value is already stored. Avoid rewriting it on login.
      try store.save(
        profile, password: fromVault ? "" : password, confirmedSystemLeaf: confirmedSystemLeaf)
      baseline = profile
      editedPassword = false
      keychainNeedsAuthorization = false
      if profile.saveUsername && profile.savePassword {
        keychain.authorize()
      }
      syncMenuBridge()
      if !silent { engine.notice(AppMessage("client.saved")) }
      return true
    } catch {
      engine.notice(AppMessage(error: error), error: true)
      return false
    }
  }

  private func start(verify: Bool, fromMenu: Bool = false) {
    guard !engine.active else { return }
    passwordVisible = false
    pendingLogin = nil
    startedFromMenu = fromMenu
    if openVPN.selected {
      if !verify && openVPN.requiresCredentials && openVPN.password.isEmpty
        && openVPN.hasSavedPassword && keychain.isAuthorized
        && (!openVPNVaultLoaded || openVPNKeychainNeedsAuthorization)
      {
        guard loadOpenVPNVault(ignoreGuard: true) else {
          if fromMenu { menuBridge.onBringToFront?() }
          return
        }
      }
      do {
        if !verify && authorization.needsModeChoice {
          _ = try openVPN.connectionRequest(checkOnly: false, useDaemon: false)
          if fromMenu { menuBridge.onBringToFront?() }
          showingAuthChoice = true
          return
        }
        let request = try openVPN.connectionRequest(
          checkOnly: verify, useDaemon: !verify && authorization.useDaemon)
        engine.startOpenVPN(request, checkOnly: verify)
      } catch {
        if fromMenu { menuBridge.onBringToFront?() }
        engine.notice((error as? AppMessage) ?? OpenVPN.message(for: error), error: true)
      }
      return
    }
    if let problem = store.loadFailure {
      if fromMenu { menuBridge.onBringToFront?() }
      return engine.notice(problem, error: true)
    }
    if let error = profile.validationError {
      if fromMenu { menuBridge.onBringToFront?() }
      return engine.notice(error, error: true)
    }
    if !verify && password.isEmpty && store.hasSavedPassword(for: profile) && keychain.isAuthorized
      && (!vaultLoaded || keychainNeedsAuthorization)
    {
      guard loadVault(ignoreGuard: true) else {
        if fromMenu { menuBridge.onBringToFront?() }
        return
      }
    }
    if !verify && authorization.needsModeChoice {
      guard !password.isEmpty, !profile.username.trimmingCharacters(in: .whitespaces).isEmpty else {
        if fromMenu { menuBridge.onBringToFront?() }
        return engine.notice(AppMessage("client.credentials"), error: true)
      }
      if fromMenu { menuBridge.onBringToFront?() }
      showingAuthChoice = true
      return
    }
    if profile.serverVerification == .system {
      pendingLogin = FirstLogin(
        profile: profile, verify: verify,
        freshInput: !fromVault && !password.isEmpty)
      preflight = FirstLogin(profile: profile, verify: verify)
      engine.checkCertificate(profile: profile)
      if !engine.running { cancelFirstLogin() }
      return
    }
    authenticate(verify: verify)
  }

  private func authenticate(verify: Bool, confirmedSystemLeaf: String? = nil) {
    guard !password.isEmpty, !profile.username.trimmingCharacters(in: .whitespaces).isEmpty else {
      if startedFromMenu { menuBridge.onBringToFront?() }
      return engine.notice(AppMessage("client.credentials"), error: true)
    }
    engine.start(
      profile: profile, password: password, verify: verify, confirmedSystemLeaf: confirmedSystemLeaf,
      useDaemon: !verify && authorization.useDaemon
    ) {
      // A failed TLS negotiation or login must not overwrite a working Keychain entry.
      if save(silent: true, confirmedSystemLeaf: confirmedSystemLeaf) { password = "" }
    }
  }

  private func cancelFirstLogin() {
    passwordVisible = false
    FirstLogin.cancel(&pendingLogin, profile: profile, password: &password, edited: &editedPassword)
    if password.isEmpty { fromVault = false }
    preflight = nil
    approved = nil
  }

  private func finishPreflight(_ attempt: FirstLogin) {
    preflight = nil
    guard engine.certificateVerified, !engine.problem else {
      cancelFirstLogin()
      return
    }
    do {
      let previous = try records.fingerprint(for: profile.gateway)
      guard
        let review = GatewayApproval(
          attempt: attempt, profile: profile, checkedTarget: engine.checkedTarget,
          digest: engine.certificateFingerprint, dates: engine.storedDates, previous: previous,
          freshInput: pendingLogin?.action(for: profile) != nil && !fromVault && !password.isEmpty)
      else { throw AppMessage("cert.unconfirmed") }
      if review.needsConfirmation {
        approved = nil
        if startedFromMenu { menuBridge.onBringToFront?() }
        gatewayReview = review
      } else {
        continueLogin(review)
      }
    } catch {
      cancelFirstLogin()
      engine.notice(AppMessage(error: error), error: true)
    }
  }

  private func matches(_ review: GatewayApproval) -> Bool {
    !openVPN.selected && !engine.active && engine.certificateVerified && !engine.problem
      && review.matches(
        profile: profile, checkedTarget: engine.checkedTarget, digest: engine.certificateFingerprint
      )
  }

  private func approve(_ review: GatewayApproval) throws {
    guard gatewayReview?.id == review.id, matches(review), approved == nil
    else { throw AppMessage("cert.unconfirmed") }
    try records.saveFingerprint(
      review.current, for: review.target.gateway, replacing: review.previous)
    approved = review
  }

  private func dismissGatewayReview() {
    guard let review = approved else { return cancelFirstLogin() }
    approved = nil
    continueLogin(review)
  }

  private func continueLogin(_ review: GatewayApproval) {
    guard matches(review), let verify = review.attempt.action(for: profile) else {
      cancelFirstLogin()
      return engine.notice(AppMessage("cert.unconfirmed"), error: true)
    }
    let fresh = pendingLogin?.action(for: profile) == verify && !fromVault && !password.isEmpty
    pendingLogin = nil
    profile.reviewImportedGateway = false
    guard review.resume && (!review.needsConfirmation || fresh) else {
      password = ""
      fromVault = false
      editedPassword = false
      return engine.notice(AppMessage("client.reenterGateway"))
    }
    if fromVault {
      do {
        guard try store.password(for: profile).utf8.elementsEqual(password.utf8)
        else { throw AppMessage("client.reenterGateway") }
      } catch {
        password = ""
        fromVault = false
        return engine.notice(AppMessage(error: error), error: true)
      }
    }
    authenticate(verify: verify, confirmedSystemLeaf: review.current.sha256)
  }

  private func authorizeKeychainFromSettings() -> (message: AppMessage?, isError: Bool) {
    guard !engine.active else { return (nil, false) }
    passwordVisible = false
    if openVPN.selected {
      if openVPN.hasSavedPassword && openVPN.password.isEmpty {
        openVPNVaultLoaded = false
        let ok = loadOpenVPNVault(manual: true)
        return (engine.status, !ok)
      }
    } else if store.hasSavedPassword(for: profile) && password.isEmpty {
      vaultLoaded = false
      let ok = loadVault(manual: true)
      return (engine.status, !ok)
    }
    keychainNeedsAuthorization = false
    openVPNKeychainNeedsAuthorization = false
    keychain.authorize()
    let message = AppMessage("client.keychainAuthorized")
    engine.notice(message)
    return (message, false)
  }

  private func revokeKeychainFromSettings() {
    guard !engine.active else { return }
    passwordVisible = false
    keychain.revoke()
    if fromVault {
      password = ""
      fromVault = false
    }
    vaultLoaded = false
    if openVPNFromVault {
      openVPN.password = ""
      openVPNFromVault = false
    }
    openVPNVaultLoaded = false
  }

  private func attemptSilentAutoConnect() {
    guard !engine.active, authorization.hasChosenMode else { return }
    if openVPN.selected {
      if openVPN.requiresCredentials && openVPN.password.isEmpty && openVPN.hasSavedPassword
        && keychain.isAuthorized
      {
        guard loadOpenVPNVault(ignoreGuard: true) else { return }
      }
      guard (try? openVPN.connectionRequest(checkOnly: false, useDaemon: false)) != nil else {
        return
      }
      start(verify: false, fromMenu: false)
      return
    }
    guard store.loadFailure == nil, profile.validationError == nil else { return }
    if password.isEmpty && store.hasSavedPassword(for: profile) && keychain.isAuthorized {
      guard loadVault(ignoreGuard: true) else { return }
    }
    guard !password.isEmpty, !profile.username.trimmingCharacters(in: .whitespaces).isEmpty else {
      return
    }
    if profile.serverVerification == .system {
      guard (try? records.fingerprint(for: profile.gateway))?.systemVerified == true else {
        return
      }
    }
    start(verify: false, fromMenu: false)
  }

  private func showSettings(_ initialPage: SettingsPage? = nil) {
    guard certificateReview == nil, gatewayReview == nil else { return }
    passwordVisible = false
    let currentProfile = profile
    let currentDefaultName = usesDefaultName
    let failure = engine.certificateFailure && engine.problem ? engine.status : nil
    let dates = engine.certificateFailure && engine.problem ? engine.storedDates : nil
    settingsWindow.show(
      page: initialPage ?? .general,
      canClose: { !authorization.busy && !updater.isApplying }
    ) {
      SettingsView(
        engine: engine, store: store, openVPN: openVPN, authorization: authorization,
        keychain: keychain, launchAtLogin: launchAtLogin, advanced: advanced, updater: updater,
        controller: settingsWindow, records: records,
        initial: currentProfile, usesDefaultName: currentDefaultName,
        lastFailure: failure, lastDates: dates,
        onAuthorizeKeychain: authorizeKeychainFromSettings,
        onRevokeKeychain: revokeKeychainFromSettings
      ) { updated in
        guard !engine.active, updated.id == profile.id else { return }
        passwordVisible = false
        pendingLogin = nil
        let verificationChanged =
          !updated.pin.utf8.elementsEqual(profile.pin.utf8)
          || updated.serverVerification != profile.serverVerification
        if verificationChanged {
          password = ""
          fromVault = false
          keychainNeedsAuthorization = false
          editedPassword = false
          vaultLoaded = true
        }
        let hadMainEdits = hasProfileChanges
        profile = updated
        if saved && !hadMainEdits && !verificationChanged {
          if (try? store.save(updated, password: "")) != nil {
            baseline = updated
          }
        }
        syncMenuBridge()
        if !openVPN.selected {
          engine.clearCheck()
          engine.notice(AppMessage("client.applied"))
        }
      }
    }
  }

  private func chooseOVPN() {
    guard !engine.active else { return }
    passwordVisible = false
    let panel = NSOpenPanel()
    panel.title = L("ovpn.import")
    panel.allowedContentTypes = [UTType(filenameExtension: "ovpn") ?? .data]
    panel.allowsMultipleSelection = false
    panel.canChooseDirectories = false
    guard panel.runModal() == .OK, let url = panel.url else { return }
    importOVPN(at: url, isReload: false)
  }

  private func revealOpenVPNFolder(_ item: OpenVPNProfileItem) {
    if !OpenVPN.revealFileInFinder(path: item.path) {
      engine.notice(AppMessage("ovpnData.changed"), error: true)
    }
  }

  private func reloadOpenVPNProfile(_ item: OpenVPNProfileItem) {
    guard !engine.active else { return }
    let url = URL(fileURLWithPath: item.path, isDirectory: false)
    importOVPN(at: url, isReload: true, options: item.options)
  }

  private func importOVPN(
    at url: URL, isReload: Bool, options: OpenVPNAdvancedOptions? = nil
  ) {
    guard !engine.active else { return }
    passwordVisible = false
    do {
      let candidate = try openVPN.prepareImport(url, options: options)
      showingLog = false
      engine.startOpenVPN(candidate.request, checkOnly: true)
      candidate.releaseRequest()
      guard engine.running else {
        openVPN.cancelImport(candidate)
        return
      }
      engine.onFinish = {
        guard !engine.running, engine.verified, !engine.problem else {
          openVPN.cancelImport(candidate)
          return
        }
        do {
          try openVPN.commitImport(candidate)
          openVPNVaultLoaded = false
          openVPNFromVault = false
          openVPNEditedPassword = false
          openVPNKeychainNeedsAuthorization = false
          if keychain.isAuthorized { loadOpenVPNVault() }
          if isReload {
            engine.notice(AppMessage("ovpn.reloaded"))
            openVPNReloadFlash = true
            DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) {
              openVPNReloadFlash = false
            }
          }
        } catch { engine.notice(OpenVPN.message(for: error), error: true) }
      }
    } catch { engine.notice((error as? AppMessage) ?? OpenVPN.message(for: error), error: true) }
  }

  private func changeProtocol(_ choice: Bool) {
    let target: DefaultVPNProtocol = choice ? .openvpn : .h3c
    guard !engine.active, openVPN.selected != choice, openVPN.isProtocolEnabled(target) else {
      return
    }
    settingsWindow.close()
    passwordVisible = false
    pendingLogin = nil
    showingLog = false
    engine.clearCheck()
    openVPN.selectProtocol(choice)
    if choice {
      openVPNVaultLoaded = false
      if keychain.isAuthorized { loadOpenVPNVault() }
    } else if keychain.isAuthorized {
      loadVault()
    }
    showLoadError()
  }

  private func selectH3CProfileFromMenu(_ id: UUID?) {
    guard !engine.active, openVPN.isProtocolEnabled(.h3c) else { return }
    if openVPN.selected {
      changeProtocol(false)
    }
    guard let id, let target = store.profiles.first(where: { $0.id == id }) else { return }
    guard profile.id != target.id else { return }
    if profile != baseline || editedPassword {
      menuBridge.onBringToFront?()
    }
    select(target)
  }

  private func selectOpenVPNProfileFromMenu(_ id: UUID?) {
    guard !engine.active, openVPN.isProtocolEnabled(.openvpn) else { return }
    if !openVPN.selected {
      changeProtocol(true)
    }
    selectOpenVPNProfile(id)
  }

  private func showLoadError() {
    if let problem = openVPN.selected ? openVPN.restoreError : store.loadFailure {
      engine.notice(problem, error: true)
    }
  }

  private func field(_ key: WritableKeyPath<VPNProfile, String>) -> Binding<String> {
    Binding(
      get: { profile[keyPath: key] },
      set: { text in
        if profile[keyPath: key].utf8.elementsEqual(text.utf8) { return }
        passwordVisible = false
        password = ""
        fromVault = false
        keychainNeedsAuthorization = false
        pendingLogin = nil
        editedPassword = false
        profile[keyPath: key] = text
        if key == \.gateway { settingsWindow.close() }
        engine.clearCheck()
      })
  }

  var body: some View {
    VStack(spacing: 0) {
      banner
      if openVPN.protocolTabOrder.count > 1 {
        Picker(
          L("client.protocol"),
          selection: Binding(
            get: { openVPN.selected }, set: changeProtocol
          )
        ) {
          ForEach(openVPN.protocolTabOrder) { proto in
            Text(verbatim: proto.title).tag(proto.isOpenVPN)
          }
        }
        .id(openVPN.protocolTabOrder.map(\.rawValue).joined(separator: ","))
        .pickerStyle(.segmented).labelsHidden().controlSize(.large).fixedSize()
        .disabled(engine.active).padding(.top, 12)
      }
      connectionPanel.frame(maxWidth: .infinity, maxHeight: .infinity)
    }
    .frame(minWidth: 360, maxWidth: .infinity, minHeight: 300, maxHeight: .infinity, alignment: .top)
    .background(Color(red: 0.96, green: 0.97, blue: 0.99))
    .foregroundStyle(ink).tint(blue)
    .environment(\.colorScheme, .light)
    .environment(\.locale, Locale(identifier: languages.language))
    .ignoresSafeArea(.container, edges: .top)
  }

  private var topChromeHeight: CGFloat {
    118 + (openVPN.protocolTabOrder.count > 1 ? 40 : 0)
  }

  private var preferredContentHeight: CGFloat {
    if engine.active || showingLog {
      return openVPN.protocolTabOrder.count > 1 ? 540 : 500
    }
    if measuredFormHeight > 0 && measuredFooterHeight > 0 {
      return min(max(ceil(topChromeHeight + measuredFormHeight + measuredFooterHeight), 300), 680)
    }
    var height: CGFloat = 458
    if openVPN.protocolTabOrder.count > 1 { height += 40 }
    if openVPN.selected {
      if openVPN.useManual {
        switch openVPN.manual.authMethod {
        case .credentials: height -= 45
        case .clientCertificate:
          height -= openVPN.manual.hasPKCS12 ? 113 : 69
        case .certificateAndCredentials:
          height += openVPN.manual.hasPKCS12 ? 0 : 45
        }
        if openVPN.manual.tlsControlMode != .none { height += 45 }
      } else {
        height -= openVPN.requiresCredentials ? 45 : 169
      }
      if openVPN.needsPrivateKeyPasswordField { height += 45 }
      if openVPN.staticChallengePrompt != nil { height += 45 }
      if openVPN.activeProxyNeedsPassword { height += 45 }
    }
    if authorization.hasServiceUpdate { height += 64 }
    if engine.problem && !engine.message.isEmpty { height += 32 }
    return min(max(height, 300), 680)
  }

  private func syncPreferredHeight() {
    menuBridge.onPreferredHeightChanged?(preferredContentHeight)
  }

  @ViewBuilder private var serviceUpdateBanner: some View {
    HStack(spacing: 8) {
      Image(systemName: "exclamationmark.triangle.fill")
        .font(.system(size: 12.5))
        .foregroundStyle(.orange)
      Text(
        L(
          "client.serviceUpdateBanner",
          authorization.installedVersionText,
          authorization.targetVersionText)
      )
      .font(.system(size: 11.5))
      .foregroundStyle(ink)
      .fixedSize(horizontal: false, vertical: true)
      Spacer(minLength: 4)
      Button(L("client.serviceUpdateAction")) {
        installingFromPrompt = true
        authorization.dismissUpdatePrompt()
        authorization.installDaemon()
      }
      .buttonStyle(.bordered)
      .controlSize(.small)
      .fixedSize()
      .disabled(authorization.busy)
    }
    .padding(.horizontal, 11).padding(.vertical, 8)
    .background(Color.orange.opacity(0.10), in: RoundedRectangle(cornerRadius: 10))
    .overlay(RoundedRectangle(cornerRadius: 10).stroke(Color.orange.opacity(0.32)))
  }

  @ViewBuilder private var connectFooter: some View {
    VStack(spacing: 10) {
      if authorization.hasServiceUpdate && !engine.active {
        serviceUpdateBanner
      }
      Button {
        if engine.active { engine.stop() } else { start(verify: false) }
      } label: {
        HStack(spacing: 8) {
          Image(systemName: engine.active ? "stop.circle" : "power")
          Text(
            engine.active
              ? (engine.online ? L("client.disconnect") : L("client.cancelConnect"))
              : L("client.connect"))
        }
        .font(.system(size: 15.5, weight: .semibold))
        .foregroundStyle(.white)
        .frame(maxWidth: .infinity).frame(height: 44)
        .background(engine.active ? ink : blue, in: RoundedRectangle(cornerRadius: 11))
        .contentShape(Rectangle())
      }
      .buttonStyle(.plain)
      .disabled(["CLOSING", "STOPPING"].contains(engine.state))
      if engine.problem && !engine.message.isEmpty {
        VStack(spacing: 6) {
          Text(engine.message)
            .foregroundStyle(Color.red)
            .multilineTextAlignment(.center)
            .textSelection(.enabled)
            .font(.system(size: 12))
            .frame(maxWidth: .infinity)
            .fixedSize(horizontal: false, vertical: true)
          if !engine.active {
            if !openVPN.selected && engine.certificateFailure {
              HStack(spacing: 12) {
                if let review = engine.certificateReview,
                  review.target == CertificateReview.Target(profile)
                {
                  Button(L("client.review")) { certificateReview = review }
                    .buttonStyle(.plain).foregroundStyle(blue).font(.system(size: 12, weight: .medium))
                }
                Button(L("client.server")) { showSettings(.h3c) }
                  .buttonStyle(.plain).foregroundStyle(blue).font(.system(size: 12, weight: .medium))
              }
            } else if engine.status?.key == "engine.error.device" {
              Button(L("client.authorization")) { showSettings(.general) }
                .buttonStyle(.plain).foregroundStyle(blue).font(.system(size: 12, weight: .medium))
            }
          }
        }
      }
    }
  }

  private var connectionPanel: some View {
    Group {
      if engine.active || showingLog {
        VStack(spacing: 12) {
          ConnectionPanel(
            log: engine.log, name: openVPN.selected ? openVPNTitle : profile.name,
            online: engine.online,
            onBack: (!engine.active && showingLog) ? { showingLog = false } : nil)
          connectFooter
        }
        .padding(.horizontal, 18).padding(.top, 12).padding(.bottom, 20)
      } else {
        VStack(spacing: 0) {
          ScrollView(.vertical) {
            VStack(spacing: 12) {
              if openVPN.selected {
                openVPNForm
              } else {
                h3cForm
              }
            }
            .frame(maxWidth: .infinity, alignment: .top)
            .padding(.horizontal, 18).padding(.top, 12).padding(.bottom, 8)
            .background(
              GeometryReader { geo in
                Color.clear.preference(key: IdleFormHeightKey.self, value: geo.size.height)
              }
            )
          }
          .scrollIndicators(.never)
          .scrollBounceBehavior(.basedOnSize)
          .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)
          connectFooter
            .fixedSize(horizontal: false, vertical: true)
            .padding(.horizontal, 18).padding(.top, 6).padding(.bottom, 20)
            .background(
              GeometryReader { geo in
                Color.clear.preference(key: IdleFooterHeightKey.self, value: geo.size.height)
              }
            )
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)
        .onPreferenceChange(IdleFormHeightKey.self) { height in
          let rounded = ceil(height)
          if rounded > 0 && abs(rounded - measuredFormHeight) >= 1 {
            measuredFormHeight = rounded
          }
        }
        .onPreferenceChange(IdleFooterHeightKey.self) { height in
          let rounded = ceil(height)
          if rounded > 0 && abs(rounded - measuredFooterHeight) >= 1 {
            measuredFooterHeight = rounded
          }
        }
      }
    }
    .onChange(of: preferredContentHeight) { _, _ in syncPreferredHeight() }
    .onChange(of: languages.language) { _, _ in
      if usesDefaultName {
        profile.name = L("profile.name")
        baseline.name = profile.name
        syncMenuBridge()
      }
    }
    .onAppear {
      guard !ready else { return }
      ready = true
      menuBridge.connectFromMenu = { start(verify: false, fromMenu: true) }
      menuBridge.autoReconnectFromLifecycle = { attemptSilentAutoConnect() }
      menuBridge.selectH3CProfileFromMenu = { id in selectH3CProfileFromMenu(id) }
      menuBridge.selectOpenVPNProfileFromMenu = { id in selectOpenVPNProfileFromMenu(id) }
      let savedH3C = UserDefaults.standard.string(forKey: Self.selectedH3CProfileKey)
        .flatMap(UUID.init(uuidString:))
        .flatMap { id in store.profiles.first(where: { $0.id == id }) }
      select(savedH3C ?? store.profiles.first ?? VPNProfile(), force: true)
      if openVPN.selected && keychain.isAuthorized { loadOpenVPNVault() }
      showLoadError()
      authorization.refreshStatus()
      syncPreferredHeight()
      if advanced.connectOnLaunch {
        if authorization.hasChosenMode {
          DispatchQueue.main.async { attemptSilentAutoConnect() }
        } else {
          pendingLaunchAutoConnect = true
        }
      }
    }
    .onChange(of: authorization.hasChosenMode) { _, chosen in
      guard chosen, pendingLaunchAutoConnect else { return }
      pendingLaunchAutoConnect = false
      attemptSilentAutoConnect()
    }
    .onChange(of: authorization.busy) { _, busy in
      guard !busy, installingFromPrompt else { return }
      installingFromPrompt = false
      if let notice = authorization.notice {
        engine.notice(notice, error: authorization.isError)
      }
    }
    .onReceive(NotificationCenter.default.publisher(for: .vpnShowSettings)) { _ in showSettings() }
    .onReceive(NotificationCenter.default.publisher(for: .vpnShowAbout)) { _ in
      showSettings(.about)
    }
    .onReceive(NotificationCenter.default.publisher(for: .vpnCheckUpdates)) { _ in
      showSettings(.about)
      updater.checkForUpdates()
    }
    .onChange(of: engine.online) { _, online in
      if online {
        menuBridge.hasConnectedOnce = true
        menuBridge.onStateChanged?()
      }
      if online && openVPN.selected {
        if openVPN.requiresCredentials { _ = saveOpenVPN(silent: true) }
        openVPN.clearTransientSecrets()
        openVPNFromVault = false
        openVPNEditedPassword = false
      }
      if online && authorization.useDaemon { authorization.refreshStatus() }
    }
    .onChange(of: openVPN.selected) { _, selected in
      guard !engine.active else { return }
      if selected {
        openVPNVaultLoaded = false
        if keychain.isAuthorized { loadOpenVPNVault() }
      } else if keychain.isAuthorized {
        loadVault()
      }
    }
    .onChange(of: engine.certificateReview?.id) { _, _ in
      guard let review = engine.certificateReview,
        review.target == CertificateReview.Target(profile)
      else { return }
      passwordVisible = false
      preflight = nil
      if startedFromMenu { menuBridge.onBringToFront?() }
      certificateReview = review
    }
    .onChange(of: engine.running) { _, running in
      passwordVisible = false
      if running { showingLog = false }
      guard !running, !engine.awaitingReconnect else { return }
      startedFromMenu = false
      openVPN.ensureSelectedProtocolEnabled()
      if authorization.useDaemon && authorization.daemonStatus != .installed {
        authorization.refreshStatus()
      }
      if openVPN.selected {
        if keychain.isAuthorized && openVPN.savePassword && openVPN.password.isEmpty {
          openVPNVaultLoaded = false
          loadOpenVPNVault()
        }
        return
      }
      guard engine.certificateReview == nil else { return }
      if let preflight {
        finishPreflight(preflight)
        return
      }
      pendingLogin = nil
      if keychain.isAuthorized && profile.savePassword && password.isEmpty {
        vaultLoaded = false
        loadVault()
      }
    }
    .onChange(of: engine.awaitingReconnect) { _, waiting in
      guard !openVPN.selected, !waiting, !engine.running, engine.certificateReview == nil
      else { return }
      pendingLogin = nil
      if engine.status?.key == "profile.keychainAccess" {
        keychainNeedsAuthorization = true
      } else if keychain.isAuthorized && profile.savePassword && password.isEmpty {
        vaultLoaded = false
        loadVault()
      }
    }
    .sheet(isPresented: $showingAuthChoice) {
      TunnelAuthorizationChoiceSheet(daemonInstalled: authorization.daemonStatus == .installed) {
        chosen in
        authorization.selectMode(chosen)
        showingAuthChoice = false
        start(verify: false, fromMenu: false)
      } onCancel: {
        showingAuthChoice = false
      }
    }
    .sheet(item: $gatewayReview, onDismiss: dismissGatewayReview) { review in
      GatewayApprovalSheet(review: review, verify: review.attempt.action(for: profile) ?? false) {
        try approve(review)
      }
    }
    .sheet(item: $certificateReview, onDismiss: cancelFirstLogin) { review in
      CertificateReviewSheet(
        review: review, records: records, profile: profile,
        retainsDraft: profile.saveUsername && profile.savePassword && editedPassword
          && !password.isEmpty && review.target == CertificateReview.Target(profile)
          && (pendingLogin == nil || pendingLogin?.action(for: profile, review: review) != nil)
      ) { pin in
        guard review.verification == .pinned, !engine.active,
          engine.certificateReview?.id == review.id,
          review.target == CertificateReview.Target(profile)
        else { return }
        passwordVisible = false
        pendingLogin = nil
        profile.pin = pin
        engine.clearCheck()
        password = ""
        editedPassword = false
        fromVault = false
        engine.notice(AppMessage("client.reenter"))
      }
    }
    .alert(L("client.deleteTitle", profile.name), isPresented: $removing) {
      Button(L("client.cancel"), role: .cancel) {}
      Button(L("client.delete"), role: .destructive) {
        do {
          try store.remove(profile)
          select(store.profiles.first ?? VPNProfile(), force: true)
        } catch { engine.notice(AppMessage(error: error), error: true) }
      }
    }
    .alert(L("client.discardTitle"), isPresented: $confirmReplace) {
      Button(L("client.cancel"), role: .cancel) { next = nil }
      Button(L("client.discard"), role: .destructive) {
        if let next { select(next, force: true) }
        next = nil
      }
    }
    .alert(L("prompt.daemonUpdateTitle"), isPresented: $authorization.showingUpdatePrompt) {
      Button(L("prompt.daemonUpdateNow")) {
        installingFromPrompt = true
        authorization.dismissUpdatePrompt()
        authorization.installDaemon()
      }
      Button(L("prompt.daemonSettings")) {
        authorization.dismissUpdatePrompt()
        showSettings(.general)
      }
      Button(L("prompt.daemonLater"), role: .cancel) {
        authorization.dismissUpdatePrompt()
      }
    } message: {
      Text(
        L(
          "prompt.daemonUpdateBody",
          authorization.installedVersionText,
          authorization.targetVersionText))
    }
  }

  private var openVPNTitle: String {
    openVPN.activeTitle
  }

  private func chooseClientCert() {
    passwordVisible = false
    keyPasswordVisible = false
    let panel = NSOpenPanel()
    panel.title = L("ovpn.chooseClientCert")
    panel.allowedContentTypes = ["crt", "cer", "pem", "der", "p12", "pfx"].compactMap {
      UTType(filenameExtension: $0)
    }
    panel.allowsMultipleSelection = false
    panel.canChooseDirectories = false
    guard panel.runModal() == .OK, let url = panel.url else { return }
    do {
      let replacing = !openVPN.manual.clientCertName.isEmpty || openVPN.manual.hasPKCS12
      let ext = url.pathExtension.lowercased()
      if ext == "p12" || ext == "pfx" {
        try openVPN.manual.selectPKCS12(url)
      } else {
        try openVPN.manual.selectClientCert(url)
      }
      if replacing { openVPN.password = "" }
      openVPN.privateKeyPassword = ""
      openVPNVaultLoaded = false
      openVPNFromVault = false
      openVPNEditedPassword = false
      openVPNKeychainNeedsAuthorization = false
      if keychain.isAuthorized { loadOpenVPNVault() }
      engine.clearCheck()
    } catch { engine.notice(AppMessage(error: error), error: true) }
  }

  private func chooseClientKey() {
    passwordVisible = false
    keyPasswordVisible = false
    let panel = NSOpenPanel()
    panel.title = L("ovpn.chooseClientKey")
    panel.allowedContentTypes = ["pem", "key"].compactMap {
      UTType(filenameExtension: $0)
    }
    panel.allowsMultipleSelection = false
    panel.canChooseDirectories = false
    guard panel.runModal() == .OK, let url = panel.url else { return }
    do {
      try openVPN.manual.selectClientKey(url)
      openVPN.privateKeyPassword = ""
      engine.clearCheck()
    } catch { engine.notice(AppMessage(error: error), error: true) }
  }

  private func chooseTLSKey() {
    passwordVisible = false
    let panel = NSOpenPanel()
    panel.title = L("ovpn.chooseTLSKey")
    panel.allowedContentTypes = ["key", "pem", "txt"].compactMap {
      UTType(filenameExtension: $0)
    }
    panel.allowsMultipleSelection = false
    panel.canChooseDirectories = false
    guard panel.runModal() == .OK, let url = panel.url else { return }
    do {
      try openVPN.manual.selectTLSKey(url)
      engine.clearCheck()
    } catch { engine.notice(AppMessage(error: error), error: true) }
  }

  private func selectOpenVPNProfile(_ id: UUID?) {
    guard !engine.active else { return }
    passwordVisible = false
    openVPN.selectProfile(id: id)
    openVPNVaultLoaded = false
    openVPNFromVault = false
    openVPNEditedPassword = false
    openVPNKeychainNeedsAuthorization = false
    if keychain.isAuthorized { loadOpenVPNVault() }
    engine.clearCheck()
  }

  @ViewBuilder private var h3cForm: some View {
    scenes
    VStack(spacing: 0) {
      row("globe", L("client.gateway")) {
        TextField("vpn.example.com:443", text: field(\.gateway)).accessibilityLabel(
          L("client.gateway"))
      }
      separator
      row("person", L("client.user")) {
        TextField(L("client.userPlaceholder"), text: field(\.username)).textContentType(
          .username
        )
        .accessibilityLabel(L("client.user"))
      }
      separator
      row("key", L("client.password")) {
        PasswordInput(
          text: Binding(
            get: { password },
            set: {
              password = $0
              fromVault = false
              keychainNeedsAuthorization = false
              pendingLogin = nil
              editedPassword = true
              engine.notice()
            }),
          visible: $passwordVisible,
          submit: { start(verify: false) }
        )
      }
      separator
      row("square.stack.3d.up", L("client.domain")) {
        TextField(L("client.optional"), text: field(\.domain)).accessibilityLabel(
          L("client.domain"))
      }
    }
    .background(.white, in: RoundedRectangle(cornerRadius: 13))
    .overlay(RoundedRectangle(cornerRadius: 13).stroke(rule))
    .disabled(engine.active)
    HStack(spacing: 10) {
      Toggle(L("client.saveUser"), isOn: $profile.saveUsername)
        .onChange(of: profile.saveUsername) { _, value in
          if !value { profile.savePassword = false }
        }
      Toggle(L("client.savePassword"), isOn: $profile.savePassword)
        .help(L("client.keychain")).disabled(!profile.saveUsername)
        .onChange(of: profile.savePassword) { _, value in
          if !value { keychainNeedsAuthorization = false }
        }
      Spacer(minLength: 4)
      if !engine.active && (!keychain.isAuthorized || (keychainNeedsAuthorization && password.isEmpty))
      {
        Button(action: authorizeKeychain) {
          Label(L("client.authorizeKeychain"), systemImage: "key.fill")
            .font(.system(size: 12, weight: .medium))
            .lineLimit(1)
        }
        .buttonStyle(.plain).foregroundStyle(blue).fixedSize()
      }
    }
    .toggleStyle(.checkbox).font(.system(size: 13)).disabled(engine.active)
  }

  @ViewBuilder private var openVPNForm: some View {
    HStack(spacing: 10) {
      Menu {
        Button {
          selectOpenVPNProfile(nil)
        } label: {
          if openVPN.useManual {
            Label(openVPN.manualTitle, systemImage: "checkmark")
          } else {
            Text(verbatim: openVPN.manualTitle)
          }
        }
        ForEach(openVPN.profiles) { item in
          Button {
            selectOpenVPNProfile(item.id)
          } label: {
            if !openVPN.useManual && openVPN.selectedProfileID == item.id {
              Label(item.name, systemImage: "checkmark")
            } else {
              Text(verbatim: item.name)
            }
          }
        }
        Divider()
        if let item = openVPN.currentItem {
          Button(L("ovpn.openFolder")) { revealOpenVPNFolder(item) }
          Button(L("ovpn.reload")) { reloadOpenVPNProfile(item) }
          Divider()
        }
        Button(L("ovpn.import"), action: chooseOVPN)
      } label: {
        HStack(spacing: 8) {
          Text(verbatim: openVPNTitle).font(.system(size: 16, weight: .semibold)).lineLimit(1)
            .truncationMode(.tail)
          Image(systemName: "chevron.down").font(.system(size: 11, weight: .bold))
            .foregroundStyle(slate)
        }
      }.menuStyle(.borderlessButton).menuIndicator(.hidden).fixedSize(
        horizontal: false, vertical: true)
      Spacer(minLength: 8)
      if openVPN.requiresCredentials {
        Button(L("client.save")) { _ = saveOpenVPN() }
          .buttonStyle(.plain)
          .font(.system(size: 12.5, weight: .medium))
          .foregroundStyle(hasOpenVPNChanges ? blue : slate.opacity(0.55))
          .lineLimit(1).fixedSize()
          .disabled(!hasOpenVPNChanges)
      }
      if !engine.log.entries.isEmpty {
        Button(L("client.log")) {
          passwordVisible = false
          showingLog = true
        }
        .buttonStyle(.plain)
        .font(.system(size: 12.5, weight: .medium))
        .foregroundStyle(blue)
        .lineLimit(1).fixedSize()
      }
      if let item = openVPN.currentItem {
        Button {
          revealOpenVPNFolder(item)
        } label: {
          Image(systemName: "folder")
        }.help(L("ovpn.openFolderHelp"))
        Button {
          reloadOpenVPNProfile(item)
        } label: {
          Image(systemName: openVPNReloadFlash ? "checkmark" : "arrow.clockwise")
            .foregroundStyle(openVPNReloadFlash ? Color.green : Color.primary)
        }.help(L("ovpn.reloadHelp"))
      }
      Button(action: chooseOVPN) { Image(systemName: "plus") }.help(L("ovpn.import"))
      if !openVPN.useManual {
        Button {
          passwordVisible = false
          openVPN.forget()
          openVPNVaultLoaded = false
          openVPNFromVault = false
          openVPNEditedPassword = false
          openVPNKeychainNeedsAuthorization = false
          if keychain.isAuthorized { loadOpenVPNVault() }
          engine.clearCheck()
        } label: {
          Image(systemName: "trash")
        }.help(L("ovpn.forget"))
      }
    }.frame(height: 28).buttonStyle(.borderless)
    VStack(spacing: 0) {
      if !openVPN.useManual, let current = openVPN.current {
        row("globe", L("client.gateway")) {
          Text(verbatim: current.remote).lineLimit(1).truncationMode(.middle)
            .textSelection(.enabled).help(current.remote)
          Spacer(minLength: 4)
          openVPNTransportBadge(openVPN.currentItem?.effectiveTransport ?? current.transport)
        }
      } else {
        row("globe", L("client.gateway")) {
          TextField("vpn.example.org:1194", text: $openVPN.manual.gateway)
            .accessibilityLabel(L("client.gateway"))
          openVPNTransportBadge(openVPN.manual.tcp ? "TCP" : "UDP")
        }
        if openVPN.manual.authMethod.requiresClientCertificate {
          separator
          row("person.badge.key", L("ovpn.clientCert")) {
            Button(action: chooseClientCert) {
              HStack {
                let displayName: String =
                  openVPN.manual.hasPKCS12
                  ? openVPN.manual.pkcs12Name
                  : (openVPN.manual.clientCertName.isEmpty
                    ? L("ovpn.chooseClientCert") : openVPN.manual.clientCertName)
                Text(verbatim: displayName)
                  .lineLimit(1).truncationMode(.middle)
                Spacer()
                Image(systemName: "folder")
              }.foregroundStyle(blue).contentShape(Rectangle())
            }.buttonStyle(.plain)
          }
          if !openVPN.manual.hasPKCS12 {
            separator
            row("key.horizontal", L("ovpn.clientKey")) {
              Button(action: chooseClientKey) {
                HStack {
                  Text(
                    verbatim: openVPN.manual.clientKeyName.isEmpty
                      ? L("ovpn.chooseClientKey") : openVPN.manual.clientKeyName
                  )
                  .lineLimit(1).truncationMode(.middle)
                  Spacer()
                  Image(systemName: "folder")
                }.foregroundStyle(blue).contentShape(Rectangle())
              }.buttonStyle(.plain)
            }
          }
        }
        if openVPN.manual.tlsControlMode != .none {
          separator
          row("lock.doc", L("ovpn.tlsKey")) {
            Button(action: chooseTLSKey) {
              HStack {
                Text(
                  verbatim: openVPN.manual.tlsKeyName.isEmpty
                    ? L("ovpn.chooseTLSKey") : openVPN.manual.tlsKeyName
                )
                .lineLimit(1).truncationMode(.middle)
                Spacer()
                Image(systemName: "folder")
              }.foregroundStyle(blue).contentShape(Rectangle())
            }.buttonStyle(.plain)
          }
        }
      }
      if openVPN.requiresCredentials {
        separator
        row("person", L("client.user")) {
          TextField(
            L("client.userPlaceholder"),
            text: Binding(
              get: { openVPN.username },
              set: {
                if !openVPN.username.utf8.elementsEqual($0.utf8) {
                  openVPNFromVault = false
                  openVPNKeychainNeedsAuthorization = false
                  openVPNEditedPassword = false
                }
                openVPN.username = $0
                engine.notice()
              })
          )
          .textContentType(.username).accessibilityLabel(L("client.user"))
        }
        separator
        row("key", L("client.password")) {
          PasswordInput(
            text: Binding(
              get: { openVPN.password },
              set: {
                openVPN.password = $0
                openVPNFromVault = false
                openVPNKeychainNeedsAuthorization = false
                openVPNEditedPassword = true
                engine.notice()
              }),
            visible: $passwordVisible,
            submit: { start(verify: false) })
        }
      }
      if openVPN.needsPrivateKeyPasswordField {
        separator
        row("key.viewfinder", L("ovpn.keyPassword")) {
          PasswordInput(
            text: $openVPN.privateKeyPassword,
            visible: $keyPasswordVisible,
            placeholder: openVPN.useManual && openVPN.manual.hasPKCS12
              ? L("ovpn.p12PasswordPlaceholder") : L("ovpn.keyPasswordPlaceholder"),
            accessibilityTitle: L("ovpn.keyPassword"),
            submit: { start(verify: false) })
        }
      }
      if let challengePrompt = openVPN.staticChallengePrompt {
        separator
        row("number.square", L("ovpn.otp")) {
          TextField(
            challengePrompt.isEmpty ? L("ovpn.otpPlaceholder") : challengePrompt,
            text: $openVPN.otp
          )
          .autocorrectionDisabled()
          .accessibilityLabel(L("ovpn.otp"))
          .onSubmit { start(verify: false) }
        }
      }
      if openVPN.activeProxyNeedsPassword {
        separator
        row("network.badge.shield.half.filled", L("ovpn.proxyPassword")) {
          PasswordInput(
            text: $openVPN.proxyPassword,
            visible: $proxyPasswordVisible,
            placeholder: L("ovpn.proxyPasswordPlaceholder"),
            accessibilityTitle: L("ovpn.proxyPassword"),
            submit: { start(verify: false) })
        }
      }
    }
    .background(.white, in: RoundedRectangle(cornerRadius: 13))
    .overlay(RoundedRectangle(cornerRadius: 13).stroke(rule))
    .onChange(of: openVPN.manual.gateway) { _, _ in
      openVPN.persistManualGateway()
    }
    .onChange(of: openVPN.vaultResetToken) { _, _ in
      passwordVisible = false
      openVPN.password = ""
      openVPNFromVault = false
      openVPNEditedPassword = false
      openVPNKeychainNeedsAuthorization = false
      openVPNVaultLoaded = false
      engine.clearCheck()
      if keychain.isAuthorized { loadOpenVPNVault() }
    }
    if openVPN.requiresCredentials {
      HStack(spacing: 10) {
        Toggle(L("client.saveUser"), isOn: $openVPN.saveUsername)
          .onChange(of: openVPN.saveUsername) { _, value in
            if !value { openVPN.savePassword = false }
          }
        Toggle(L("client.savePassword"), isOn: $openVPN.savePassword)
          .help(L("client.keychain")).disabled(!openVPN.saveUsername)
          .onChange(of: openVPN.savePassword) { _, value in
            if !value { openVPNKeychainNeedsAuthorization = false }
          }
        Spacer(minLength: 4)
        if !engine.active
          && (!keychain.isAuthorized
            || (openVPNKeychainNeedsAuthorization && openVPN.password.isEmpty))
        {
          Button(action: authorizeOpenVPNKeychain) {
            Label(L("client.authorizeKeychain"), systemImage: "key.fill")
              .font(.system(size: 12, weight: .medium))
              .lineLimit(1)
          }
          .buttonStyle(.plain).foregroundStyle(blue).fixedSize()
        }
      }
      .toggleStyle(.checkbox).font(.system(size: 13))
      .disabled(engine.active)
    }
  }

  private func openVPNTransportBadge(_ transport: String) -> some View {
    Button {
      showSettings(.openVPN)
    } label: {
      Text(verbatim: transport)
        .font(.system(size: 11.5, weight: .medium))
        .foregroundStyle(slate)
        .padding(.horizontal, 8).padding(.vertical, 3)
        .background(Color.primary.opacity(0.055), in: RoundedRectangle(cornerRadius: 6))
    }
    .buttonStyle(.plain)
    .help(L("ovpn.editTransportHint"))
  }

  private var headerActions: some View {
    Button {
      showSettings()
    } label: {
      Image(systemName: "gearshape")
        .font(.system(size: 16, weight: .medium))
        .frame(width: 26, height: 26, alignment: .center)
        .contentShape(Rectangle())
    }
    .buttonStyle(.plain)
    .focusEffectDisabled()
    .foregroundStyle(.white)
    .frame(width: 26, height: 26)
    .disabled(certificateReview != nil || gatewayReview != nil)
    .accessibilityLabel(L("client.settings")).help(L("client.settings"))
    .padding(.trailing, 14)
    .padding(.top, max(0, trafficLightCenterY - 13))
  }

  private var openVPNBannerSubtitle: String {
    let transport =
      openVPN.useManual
      ? (openVPN.manual.tcp ? "TCP" : "UDP")
      : (openVPN.currentItem?.effectiveTransport ?? "TCP")
    let tls: String? =
      openVPN.useManual
      ? openVPN.manual.tlsVersion.bannerLabel
      : openVPN.current?.tlsBannerLabel
    if let tls {
      return "OpenVPN · \(transport) · \(tls)"
    }
    return "OpenVPN · \(transport)"
  }

  private var banner: some View {
    ZStack(alignment: .bottomLeading) {
      LinearGradient(
        colors: [
          Color(red: 0.06, green: 0.19, blue: 0.49), Color(red: 0.10, green: 0.40, blue: 0.84),
        ],
        startPoint: .topLeading, endPoint: .bottomTrailing)
      TrafficLightCenterReader(centerY: $trafficLightCenterY)
        .allowsHitTesting(false)
      GeometryReader { geo in
        let w = geo.size.width
        ForEach(0..<10, id: \.self) { i in
          Path { path in
            let n = CGFloat(i) * 7
            path.move(to: CGPoint(x: w - 240, y: 145 + n))
            path.addCurve(
              to: CGPoint(x: w + 10, y: -10 + n),
              control1: CGPoint(x: w - 120, y: 120 - n), control2: CGPoint(x: w - 90, y: 30 + n))
          }.stroke(.white.opacity(0.10), lineWidth: 1)
        }
      }
      HStack(alignment: .center, spacing: 11) {
        Image(systemName: engine.online ? "checkmark.shield.fill" : "lock.shield.fill")
          .font(.system(size: 36)).foregroundStyle(.white)
        VStack(alignment: .leading, spacing: 4) {
          Text(verbatim: "iNodeClientRust")
            .font(.system(size: 20, weight: .semibold, design: .rounded))
            .lineLimit(1).minimumScaleFactor(0.85)
          Text(
            openVPN.selected
              ? openVPNBannerSubtitle
              : (profile.tls12Only
                ? "H3C SSL · TCP · TLS 1.2"
                : "H3C SSL · TCP · TLS 1.2–1.3")
          )
          .font(.system(size: 10.5, weight: .medium)).opacity(0.84)
          .lineLimit(1).minimumScaleFactor(0.8)
        }
        Spacer(minLength: 6)
        VStack(alignment: .trailing, spacing: 5) {
          HStack(spacing: 5) {
            Circle().fill(
              engine.online ? Color.mint : (engine.active ? .yellow : .white.opacity(0.65))
            )
            .frame(width: 7, height: 7)
            Text(engine.label).font(
              .system(size: 11.5, weight: .medium)
            ).lineLimit(1).minimumScaleFactor(0.8)
          }
          .padding(.horizontal, 9).frame(height: 24)
          .background(.white.opacity(0.15), in: Capsule())
          .fixedSize()
          Group {
            if showConnectionDuration, let start = engine.connectedAt {
              HStack(spacing: 4) {
                Text(L("client.connectedDuration")).opacity(0.82)
                Text(start, style: .timer).monospacedDigit()
              }
              .font(.caption)
              .lineLimit(1)
              .fixedSize()
            } else {
              Color.clear.frame(width: 1, height: 1)
            }
          }
          .frame(height: 15, alignment: .trailing)
        }
      }.foregroundStyle(.white).padding(.horizontal, 18).padding(.bottom, 18)
    }.frame(height: 118).clipped().overlay(alignment: .topTrailing) { headerActions }
  }

  private var scenes: some View {
    HStack(spacing: 10) {
      Menu {
        ForEach(store.profiles) { p in
          Button {
            select(p)
          } label: {
            if p.id == profile.id { Label(p.name, systemImage: "checkmark") } else { Text(p.name) }
          }
        }
        if !store.profiles.isEmpty { Divider() }
        Button(L("client.new")) { select(VPNProfile()) }
      } label: {
        HStack(spacing: 8) {
          Text(profile.name).font(.system(size: 16, weight: .semibold)).lineLimit(1)
            .truncationMode(.tail)
          Image(systemName: "chevron.down").font(.system(size: 11, weight: .bold)).foregroundStyle(
            slate)
        }
      }.menuStyle(.borderlessButton).menuIndicator(.hidden).fixedSize(
        horizontal: false, vertical: true)
      Spacer(minLength: 8)
      Button(L("client.save")) { _ = save() }
        .buttonStyle(.plain)
        .font(.system(size: 12.5, weight: .medium))
        .foregroundStyle(hasProfileChanges ? blue : slate.opacity(0.55))
        .lineLimit(1).fixedSize()
        .disabled(!hasProfileChanges)
      if !engine.log.entries.isEmpty {
        Button(L("client.log")) {
          passwordVisible = false
          showingLog = true
        }
        .buttonStyle(.plain)
        .font(.system(size: 12.5, weight: .medium))
        .foregroundStyle(blue)
        .lineLimit(1).fixedSize()
      }
      Button {
        select(VPNProfile())
      } label: {
        Image(systemName: "plus")
      }.help(L("client.new"))
      Button {
        removing = true
      } label: {
        Image(systemName: "trash")
      }.help(L("client.remove")).disabled(!saved)
    }.frame(height: 28).buttonStyle(.borderless).disabled(engine.active)
  }

  private var separator: some View { Rectangle().fill(rule).frame(height: 1).padding(.leading, 40) }
  private func row<Content: View>(
    _ icon: String, _ title: String, @ViewBuilder content: () -> Content
  ) -> some View {
    HStack(spacing: 8) {
      Image(systemName: icon).frame(width: 18).foregroundStyle(slate)
      Text(title).lineLimit(1)
        .frame(width: languages.language == "zh-Hans" ? 50 : 62, alignment: .leading)
        .foregroundStyle(slate)
      content().textFieldStyle(.plain).font(.system(size: 13.5)).foregroundStyle(.primary)
    }.font(.system(size: 13)).padding(.horizontal, 13).frame(height: 44)
  }
}

private struct IdleFormHeightKey: PreferenceKey {
  static var defaultValue: CGFloat = 0
  static func reduce(value: inout CGFloat, nextValue: () -> CGFloat) {
    value = max(value, nextValue())
  }
}

private struct IdleFooterHeightKey: PreferenceKey {
  static var defaultValue: CGFloat = 0
  static func reduce(value: inout CGFloat, nextValue: () -> CGFloat) {
    value = max(value, nextValue())
  }
}

private struct TrafficLightCenterReader: NSViewRepresentable {
  @Binding var centerY: CGFloat

  func makeNSView(context: Context) -> TrafficLightProbeView {
    let view = TrafficLightProbeView()
    let binding = _centerY
    view.onUpdate = { value in
      DispatchQueue.main.async {
        if abs(binding.wrappedValue - value) > 0.5 {
          binding.wrappedValue = value
        }
      }
    }
    return view
  }

  func updateNSView(_ nsView: TrafficLightProbeView, context: Context) {
    let binding = _centerY
    nsView.onUpdate = { value in
      DispatchQueue.main.async {
        if abs(binding.wrappedValue - value) > 0.5 {
          binding.wrappedValue = value
        }
      }
    }
    nsView.measure()
  }
}

private final class TrafficLightProbeView: NSView {
  var onUpdate: ((CGFloat) -> Void)?

  deinit {
    NotificationCenter.default.removeObserver(self)
  }

  override func viewDidMoveToWindow() {
    super.viewDidMoveToWindow()
    NotificationCenter.default.removeObserver(self)
    if let window {
      for name in [
        NSWindow.didResizeNotification,
        NSWindow.didEndLiveResizeNotification,
        NSWindow.didExitFullScreenNotification,
        NSWindow.didBecomeKeyNotification,
      ] {
        NotificationCenter.default.addObserver(
          self, selector: #selector(windowGeometryChanged), name: name, object: window)
      }
    }
    measure()
    DispatchQueue.main.async { [weak self] in
      self?.measure()
    }
  }

  override func layout() {
    super.layout()
    measure()
  }

  @objc private func windowGeometryChanged() {
    measure()
  }

  func measure() {
    guard let window,
      let closeButton = window.standardWindowButton(.closeButton),
      !closeButton.isHidden
    else { return }
    let inWindow = closeButton.convert(closeButton.bounds, to: nil)
    let y = window.frame.height - inWindow.midY
    guard y >= 8, y <= 44 else { return }
    onUpdate?(y)
  }
}

private struct TunnelAuthorizationChoiceSheet: View {
  let daemonInstalled: Bool
  let onConfirm: (TunnelAuthorizationMode) -> Void
  let onCancel: () -> Void
  @State private var selection: TunnelAuthorizationMode? = nil

  var body: some View {
    VStack(alignment: .leading, spacing: 14) {
      HStack(spacing: 10) {
        Image(systemName: "lock.shield.fill")
          .font(.system(size: 26))
          .foregroundStyle(blue)
        VStack(alignment: .leading, spacing: 2) {
          Text(L("prompt.authChoiceTitle"))
            .font(.headline)
          Text(L("prompt.authChoiceSubtitle"))
            .font(.callout)
            .foregroundStyle(.secondary)
            .fixedSize(horizontal: false, vertical: true)
        }
      }
      VStack(spacing: 10) {
        choiceCard(
          mode: .daemon,
          title: L("settings.authDaemon"),
          badge: daemonInstalled ? L("prompt.authChoiceInstalled") : L("prompt.authChoiceRecommended"),
          detail: L("prompt.authChoiceDaemonDetail"),
          symbol: "checkmark.shield"
        )
        choiceCard(
          mode: .manual,
          title: L("settings.authManual"),
          badge: nil,
          detail: L("prompt.authChoiceManualDetail"),
          symbol: "key.viewfinder"
        )
      }
      Text(L("prompt.authChoiceFootnote"))
        .font(.caption)
        .foregroundStyle(.secondary)
        .fixedSize(horizontal: false, vertical: true)
      HStack {
        Spacer()
        Button(L("client.cancel"), action: onCancel)
          .buttonStyle(.bordered)
          .keyboardShortcut(.cancelAction)
        Button(L("prompt.authChoiceConfirm")) {
          if let selection { onConfirm(selection) }
        }
        .buttonStyle(.borderedProminent)
        .disabled(selection == nil)
        .keyboardShortcut(.defaultAction)
      }
    }
    .padding(20)
    .frame(width: 468)
    .background(Color(nsColor: .windowBackgroundColor))
    .environment(\.colorScheme, .light)
  }

  @ViewBuilder
  private func choiceCard(
    mode: TunnelAuthorizationMode, title: String, badge: String?, detail: String, symbol: String
  ) -> some View {
    let selected = selection == mode
    Button {
      selection = mode
    } label: {
      HStack(alignment: .top, spacing: 10) {
        Image(systemName: selected ? "largecircle.fill.circle" : "circle")
          .font(.system(size: 15, weight: .semibold))
          .foregroundStyle(selected ? blue : .secondary)
          .padding(.top, 2)
        VStack(alignment: .leading, spacing: 4) {
          HStack(spacing: 6) {
            Image(systemName: symbol)
              .font(.system(size: 12.5, weight: .semibold))
              .foregroundStyle(selected ? blue : slate)
            Text(title)
              .font(.system(size: 13.5, weight: .semibold))
              .foregroundStyle(ink)
            if let badge {
              Text(badge)
                .font(.system(size: 10.5, weight: .semibold))
                .foregroundStyle(blue)
                .padding(.horizontal, 6).padding(.vertical, 1.5)
                .background(blue.opacity(0.12), in: Capsule())
            }
          }
          Text(detail)
            .font(.callout)
            .foregroundStyle(.secondary)
            .multilineTextAlignment(.leading)
            .fixedSize(horizontal: false, vertical: true)
        }
        Spacer(minLength: 0)
      }
      .padding(12)
      .frame(maxWidth: .infinity, alignment: .leading)
      .background(
        selected ? blue.opacity(0.08) : Color.white,
        in: RoundedRectangle(cornerRadius: 10)
      )
      .overlay(
        RoundedRectangle(cornerRadius: 10).stroke(
          selected ? blue : rule, lineWidth: selected ? 1.5 : 1)
      )
      .contentShape(RoundedRectangle(cornerRadius: 10))
    }
    .buttonStyle(.plain)
  }
}
