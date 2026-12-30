import AppKit
import SwiftUI
import UniformTypeIdentifiers

extension Notification.Name {
  static let vpnShowAbout = Notification.Name("iNodeClientRust.showAbout")
  static let vpnShowSettings = Notification.Name("iNodeClientRust.showSettings")
  static let vpnCheckUpdates = Notification.Name("iNodeClientRust.checkUpdates")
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
  @ObservedObject var updater: AppUpdater
  @State private var profile = VPNProfile()
  @State private var password = ""
  @State private var passwordVisible = false
  var records = LocalConfig()
  @State private var preflight: FirstLogin?
  @State private var gatewayReview: GatewayApproval?
  @State private var approved: GatewayApproval?
  @State private var certificateReview: CertificateReview?
  @State private var showingLog = false
  @State private var removing = false
  @State private var installingFromPrompt = false
  @AppStorage("ShowConnectionDuration") private var showConnectionDuration = true
  @State private var trafficLightCenterY: CGFloat = 16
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
  @State private var pendingLogin: FirstLogin?
  private var usesDefaultName: Bool {
    !saved && profile.name == baseline.name
      && languages.catalogs.contains { $0.strings["profile.name"] == profile.name }
  }
  private var saved: Bool { store.profiles.contains(where: { $0.id == profile.id }) }
  private var hasProfileChanges: Bool { profile != baseline || editedPassword }
  private var hasOpenVPNChanges: Bool {
    openVPN.requiresCredentials && (openVPN.hasUnsavedCredentialChanges || openVPNEditedPassword)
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
    if !openVPN.selected { loadVault() }
  }

  private func loadVault(manual: Bool = false) {
    guard !vaultLoaded else { return }
    vaultLoaded = true
    do {
      password = try store.password(for: profile)
      fromVault = !password.isEmpty
      keychainNeedsAuthorization = false
      if manual {
        engine.notice(fromVault ? AppMessage("client.keychainLoaded") : nil)
      }
    } catch {
      let message = AppMessage(error: error)
      keychainNeedsAuthorization = message.key == "profile.keychainAccess"
      engine.notice(message, error: true)
    }
  }

  private func authorizeKeychain() {
    guard !engine.active, !openVPN.selected else { return }
    passwordVisible = false
    if keychainNeedsAuthorization && password.isEmpty {
      vaultLoaded = false
      loadVault(manual: true)
    } else if profile.savePassword && !password.isEmpty {
      _ = save()
    } else {
      vaultLoaded = false
      loadVault(manual: true)
    }
  }

  private func loadOpenVPNVault(manual: Bool = false) {
    guard !openVPNVaultLoaded else { return }
    openVPNVaultLoaded = true
    do {
      let loaded = try openVPN.loadSavedPassword()
      openVPN.password = loaded
      openVPNFromVault = !loaded.isEmpty
      openVPNEditedPassword = false
      openVPNKeychainNeedsAuthorization = false
      if manual {
        engine.notice(openVPNFromVault ? AppMessage("client.keychainLoaded") : nil)
      }
    } catch {
      let message = AppMessage(error: error)
      openVPNKeychainNeedsAuthorization = message.key == "profile.keychainAccess"
      engine.notice(message, error: true)
    }
  }

  private func authorizeOpenVPNKeychain() {
    guard !engine.active, openVPN.selected else { return }
    passwordVisible = false
    if openVPNKeychainNeedsAuthorization && openVPN.password.isEmpty {
      openVPNVaultLoaded = false
      loadOpenVPNVault(manual: true)
    } else if openVPN.savePassword && !openVPN.password.isEmpty {
      _ = saveOpenVPN()
    } else {
      openVPNVaultLoaded = false
      loadOpenVPNVault(manual: true)
    }
  }

  private func saveOpenVPN(silent: Bool = false) -> Bool {
    passwordVisible = false
    do {
      try openVPN.saveCredentials(passwordFromVault: openVPNFromVault)
      openVPNEditedPassword = false
      openVPNKeychainNeedsAuthorization = false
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
      if !silent { engine.notice(AppMessage("client.saved")) }
      return true
    } catch {
      engine.notice(AppMessage(error: error), error: true)
      return false
    }
  }

  private func start(verify: Bool) {
    guard !engine.active else { return }
    passwordVisible = false
    pendingLogin = nil
    if openVPN.selected {
      do {
        let request = try openVPN.connectionRequest(
          checkOnly: verify, useDaemon: !verify && authorization.useDaemon)
        engine.startOpenVPN(request, checkOnly: verify)
      } catch {
        engine.notice((error as? AppMessage) ?? OpenVPN.message(for: error), error: true)
      }
      return
    }
    if let problem = store.loadFailure { return engine.notice(problem, error: true) }
    if let error = profile.validationError { return engine.notice(error, error: true) }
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
        updater: updater, controller: settingsWindow, records: records,
        initial: currentProfile, usesDefaultName: currentDefaultName,
        lastFailure: failure, lastDates: dates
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
    do {
      let candidate = try openVPN.prepareImport(url)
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
          loadOpenVPNVault()
        } catch { engine.notice(OpenVPN.message(for: error), error: true) }
      }
    } catch { engine.notice((error as? AppMessage) ?? OpenVPN.message(for: error), error: true) }
  }

  private func changeProtocol(_ choice: Bool) {
    guard !engine.active, openVPN.selected != choice else { return }
    settingsWindow.close()
    passwordVisible = false
    pendingLogin = nil
    showingLog = false
    engine.clearCheck()
    openVPN.selectProtocol(choice)
    if choice {
      openVPNVaultLoaded = false
      loadOpenVPNVault()
    } else {
      loadVault()
    }
    showLoadError()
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
      .id(openVPN.defaultProtocol)
      .pickerStyle(.segmented).labelsHidden().controlSize(.large).fixedSize()
      .disabled(engine.active).padding(.top, 14)
      connectionPanel.frame(maxWidth: .infinity, maxHeight: .infinity)
    }
    .frame(minWidth: 440, maxWidth: .infinity, minHeight: 532, maxHeight: .infinity, alignment: .top)
    .background(Color(red: 0.96, green: 0.97, blue: 0.99))
    .foregroundStyle(ink).tint(blue)
    .environment(\.colorScheme, .light)
    .environment(\.locale, Locale(identifier: languages.language))
    .ignoresSafeArea(.container, edges: .top)
  }

  private var connectionPanel: some View {
    VStack(spacing: 14) {
      if engine.active || showingLog {
        ConnectionPanel(
          log: engine.log, name: openVPN.selected ? openVPNTitle : profile.name,
          online: engine.online,
          onBack: (!engine.active && showingLog) ? { showingLog = false } : nil)
      } else if openVPN.selected {
        ScrollView(.vertical) {
          VStack(spacing: 12) {
            openVPNForm
          }
          .frame(maxWidth: .infinity, alignment: .top)
        }
        .scrollIndicators(.never)
        .scrollBounceBehavior(.basedOnSize)
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)
      } else {
        ScrollView(.vertical) {
          VStack(spacing: 12) {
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
            HStack(spacing: 14) {
              Toggle(L("client.saveUser"), isOn: $profile.saveUsername)
                .onChange(of: profile.saveUsername) { _, value in
                  if !value { profile.savePassword = false }
                }
              Toggle(L("client.savePassword"), isOn: $profile.savePassword)
                .help(L("client.keychain")).disabled(!profile.saveUsername)
                .onChange(of: profile.savePassword) { _, value in
                  if !value { keychainNeedsAuthorization = false }
                }
              Spacer()
              if keychainNeedsAuthorization && password.isEmpty && !engine.active {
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
          .frame(maxWidth: .infinity, alignment: .top)
        }
        .scrollIndicators(.never)
        .scrollBounceBehavior(.basedOnSize)
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)
      }
      VStack(spacing: 9) {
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
          .font(.system(size: 16, weight: .semibold))
          .foregroundStyle(.white)
          .frame(maxWidth: .infinity).frame(height: 46)
          .background(engine.active ? ink : blue, in: RoundedRectangle(cornerRadius: 11))
          .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .disabled(["CLOSING", "STOPPING"].contains(engine.state))
        if engine.problem && !engine.message.isEmpty {
          VStack(spacing: 3) {
            Text(engine.message)
              .foregroundStyle(Color.red)
              .multilineTextAlignment(.center)
              .textSelection(.enabled)
            HStack(spacing: 12) {
              CopyMessageButton(engine.message)
              if engine.status?.key == "profile.keychainAccess" && !engine.active {
                Button(L("client.authorizeKeychain")) {
                  if openVPN.selected { authorizeOpenVPNKeychain() } else { authorizeKeychain() }
                }
                .buttonStyle(.plain).foregroundStyle(blue)
              }
              if engine.status?.key == "engine.error.device" && !engine.active {
                Button(L("client.authorization")) { showSettings(.general) }
                  .buttonStyle(.plain).foregroundStyle(blue)
              }
              if engine.certificateFailure && !engine.active {
                if let review = engine.certificateReview,
                  review.target == CertificateReview.Target(profile)
                {
                  Button(L("client.review")) { certificateReview = review }
                    .buttonStyle(.plain).foregroundStyle(blue)
                }
                Button(L("client.server")) { showSettings(.h3c) }
                  .buttonStyle(.plain).foregroundStyle(blue)
              }
            }
          }
          .font(.system(size: 12)).frame(maxWidth: .infinity)
          .fixedSize(horizontal: false, vertical: true)
        }
      }
    }.padding(.horizontal, 24).padding(.top, 14).padding(.bottom, 18)
    .onChange(of: languages.language) { _, _ in
      if usesDefaultName {
        profile.name = L("profile.name")
        baseline.name = profile.name
      }
    }
    .onAppear {
      guard !ready else { return }
      ready = true
      select(store.profiles.first ?? VPNProfile(), force: true)
      if openVPN.selected { loadOpenVPNVault() }
      showLoadError()
      authorization.refreshStatus()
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
      if online && openVPN.selected {
        if openVPN.requiresCredentials { _ = saveOpenVPN(silent: true) }
        openVPN.password = ""
        openVPNFromVault = false
        openVPNEditedPassword = false
      }
      if online && authorization.useDaemon { authorization.refreshStatus() }
    }
    .onChange(of: openVPN.selected) { _, selected in
      guard !engine.active else { return }
      if selected {
        openVPNVaultLoaded = false
        loadOpenVPNVault()
      } else {
        loadVault()
      }
    }
    .onChange(of: engine.certificateReview?.id) { _, _ in
      guard let review = engine.certificateReview,
        review.target == CertificateReview.Target(profile)
      else { return }
      passwordVisible = false
      preflight = nil
      certificateReview = review
    }
    .onChange(of: engine.running) { _, running in
      passwordVisible = false
      if running { showingLog = false }
      guard !running, !engine.awaitingReconnect else { return }
      if openVPN.selected {
        if openVPN.savePassword && openVPN.password.isEmpty {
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
      if profile.savePassword && password.isEmpty {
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
      } else if profile.savePassword && password.isEmpty {
        vaultLoaded = false
        loadVault()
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
    .alert(L("prompt.daemonTitle"), isPresented: $authorization.showingInstallPrompt) {
      Button(L("prompt.daemonInstall")) {
        installingFromPrompt = true
        authorization.installDaemon()
      }
      Button(L("prompt.daemonSettings")) {
        showSettings(.general)
      }
      Button(L("prompt.daemonLater"), role: .cancel) {}
    } message: {
      Text(L("prompt.daemonBody"))
    }
  }

  private var openVPNTitle: String {
    openVPN.activeTitle
  }

  private func chooseCA() {
    passwordVisible = false
    let panel = NSOpenPanel()
    panel.title = L("ovpn.chooseCA")
    panel.allowedContentTypes = ["crt", "cer", "pem", "der"].compactMap {
      UTType(filenameExtension: $0)
    }
    panel.allowsMultipleSelection = false
    panel.canChooseDirectories = false
    guard panel.runModal() == .OK, let url = panel.url else { return }
    do {
      let replacing = !openVPN.manual.caName.isEmpty
      try openVPN.manual.selectCA(url)
      if replacing { openVPN.password = "" }
      openVPNVaultLoaded = false
      openVPNFromVault = false
      openVPNEditedPassword = false
      openVPNKeychainNeedsAuthorization = false
      loadOpenVPNVault()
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
    loadOpenVPNVault()
    engine.clearCheck()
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
        Button(L("ovpn.import"), action: chooseOVPN)
      } label: {
        HStack(spacing: 8) {
          Text(verbatim: openVPNTitle).lineLimit(1).truncationMode(.middle)
          Image(systemName: "chevron.down").font(.system(size: 11, weight: .bold))
            .foregroundStyle(slate)
        }
      }.menuStyle(.borderlessButton).menuIndicator(.hidden).fixedSize(
        horizontal: false, vertical: true)
      Spacer(minLength: 8)
      Button(L("client.save")) { _ = saveOpenVPN() }
        .buttonStyle(.plain)
        .font(.system(size: 12.5, weight: .medium))
        .foregroundStyle(hasOpenVPNChanges ? blue : slate.opacity(0.55))
        .lineLimit(1).fixedSize()
        .disabled(!hasOpenVPNChanges)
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
      Button(action: chooseOVPN) { Image(systemName: "folder") }.help(L("ovpn.import"))
      if !openVPN.useManual {
        Button {
          passwordVisible = false
          openVPN.forget()
          openVPNVaultLoaded = false
          openVPNFromVault = false
          openVPNEditedPassword = false
          openVPNKeychainNeedsAuthorization = false
          loadOpenVPNVault()
          engine.clearCheck()
        } label: {
          Image(systemName: "trash")
        }.help(L("ovpn.forget"))
      }
    }.font(.system(size: 16, weight: .semibold)).frame(height: 28).buttonStyle(.borderless)
    VStack(spacing: 0) {
      if !openVPN.useManual, let current = openVPN.current {
        row("globe", L("client.gateway")) {
          Text(verbatim: current.remote).lineLimit(1).truncationMode(.middle)
            .textSelection(.enabled).help(current.remote)
          Spacer(minLength: 0)
        }
        separator
        row("network", L("ovpn.transport")) {
          Text(verbatim: current.transport)
          Spacer()
          Text(L("settings.ovpnScope")).font(.caption).foregroundStyle(slate)
        }
      } else {
        row("globe", L("client.gateway")) {
          TextField("vpn.example.org:1194", text: $openVPN.manual.gateway)
            .accessibilityLabel(L("client.gateway"))
          Picker(L("ovpn.transport"), selection: $openVPN.manual.tcp) {
            Text("UDP").tag(false)
            Text("TCP").tag(true)
          }.labelsHidden().frame(width: 74)
        }
        separator
        row("checkmark.shield", L("ovpn.ca")) {
          Button(action: chooseCA) {
            HStack {
              Text(
                verbatim: openVPN.manual.caName.isEmpty ? L("ovpn.chooseCA") : openVPN.manual.caName
              )
              .lineLimit(1).truncationMode(.middle)
              Spacer()
              Image(systemName: "folder")
            }.foregroundStyle(blue).contentShape(Rectangle())
          }.buttonStyle(.plain)
        }
      }
      separator
      row("person", L("client.user")) {
        if openVPN.requiresCredentials {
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
        } else {
          Text(L("settings.ovpnCertificate"))
          Spacer()
        }
      }
      separator
      row("key", L("client.password")) {
        if openVPN.requiresCredentials {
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
        } else {
          Text(L("ovpn.noPassword")).foregroundStyle(slate)
          Spacer()
        }
      }
    }
    .background(.white, in: RoundedRectangle(cornerRadius: 13))
    .overlay(RoundedRectangle(cornerRadius: 13).stroke(rule))
    .onChange(of: openVPN.manual.gateway) { _, _ in
      passwordVisible = false
      openVPN.password = ""
      openVPNFromVault = false
      openVPNEditedPassword = false
      openVPNKeychainNeedsAuthorization = false
      engine.clearCheck()
    }
    .onChange(of: openVPN.manual.tcp) { _, _ in
      passwordVisible = false
      openVPN.password = ""
      openVPNFromVault = false
      openVPNEditedPassword = false
      openVPNKeychainNeedsAuthorization = false
      engine.clearCheck()
    }
    HStack(spacing: 14) {
      Toggle(L("client.saveUser"), isOn: $openVPN.saveUsername)
        .onChange(of: openVPN.saveUsername) { _, value in
          if !value { openVPN.savePassword = false }
        }
      Toggle(L("client.savePassword"), isOn: $openVPN.savePassword)
        .help(L("client.keychain")).disabled(!openVPN.saveUsername)
        .onChange(of: openVPN.savePassword) { _, value in
          if !value { openVPNKeychainNeedsAuthorization = false }
        }
      Spacer()
      if openVPNKeychainNeedsAuthorization && openVPN.password.isEmpty && !engine.active
        && openVPN.requiresCredentials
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
    .disabled(engine.active || !openVPN.requiresCredentials)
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
      HStack(alignment: .center, spacing: 14) {
        Image(systemName: engine.online ? "checkmark.shield.fill" : "lock.shield.fill")
          .font(.system(size: 40)).foregroundStyle(.white)
        VStack(alignment: .leading, spacing: 5) {
          Text(verbatim: "iNodeClientRust")
            .font(.system(size: 23, weight: .semibold, design: .rounded))
            .lineLimit(1).minimumScaleFactor(0.85)
          Text(
            openVPN.selected
              ? "OpenVPN · OpenVPN 3 Core · IPv4"
              : (profile.tls12Only
                ? "H3C SSL · RADIUS · TLS 1.2"
                : "H3C SSL · RADIUS · TLS 1.2–1.3")
          )
          .font(.system(size: 11.5, weight: .medium)).opacity(0.84)
          .lineLimit(1).minimumScaleFactor(0.85)
        }
        Spacer(minLength: 8)
        VStack(alignment: .trailing, spacing: 6) {
          HStack(spacing: 6) {
            Circle().fill(
              engine.online ? Color.mint : (engine.active ? .yellow : .white.opacity(0.65))
            )
            .frame(width: 7, height: 7)
            Text(engine.label).font(
              .system(size: 12, weight: .medium)
            ).lineLimit(1).minimumScaleFactor(0.8)
          }
          .padding(.horizontal, 11).frame(height: 26)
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
          .frame(height: 16, alignment: .trailing)
        }
      }.foregroundStyle(.white).padding(.horizontal, 24).padding(.bottom, 22)
    }.frame(height: 125).clipped().overlay(alignment: .topTrailing) { headerActions }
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

  private var separator: some View { Rectangle().fill(rule).frame(height: 1).padding(.leading, 46) }
  private func row<Content: View>(
    _ icon: String, _ title: String, @ViewBuilder content: () -> Content
  ) -> some View {
    HStack(spacing: 10) {
      Image(systemName: icon).frame(width: 20).foregroundStyle(slate)
      Text(title).lineLimit(1)
        .frame(width: languages.language == "zh-Hans" ? 56 : 68, alignment: .leading)
        .foregroundStyle(slate)
      content().textFieldStyle(.plain).font(.system(size: 14)).foregroundStyle(.primary)
    }.font(.system(size: 13)).padding(.horizontal, 15).frame(height: 46)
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
