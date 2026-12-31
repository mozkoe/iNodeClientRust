import AppKit
import CryptoKit
import Security
import SwiftUI
import UniformTypeIdentifiers

enum SettingsPage: String, CaseIterable, Identifiable {
  case general, advanced, h3c, openVPN, about
  var id: Self { self }
  var title: String {
    switch self {
    case .general: return L("settings.general")
    case .advanced: return L("settings.advanced")
    case .h3c: return "H3C SSL"
    case .openVPN: return "OpenVPN"
    case .about: return L("settings.about")
    }
  }
  var symbol: String {
    switch self {
    case .general: return "gearshape.fill"
    case .advanced: return "slider.horizontal.3"
    case .h3c: return "lock.shield.fill"
    case .openVPN: return "network"
    case .about: return "info.circle.fill"
    }
  }
  var tint: Color {
    switch self {
    case .general: return .gray
    case .advanced: return .teal
    case .h3c: return .blue
    case .openVPN: return .orange
    case .about: return .indigo
    }
  }
}

@MainActor
final class SettingsWindowController: NSObject, ObservableObject, NSWindowDelegate {
  static weak var activeWindow: NSWindow?
  @Published var page: SettingsPage = .general
  private var window: NSWindow?
  private var canClose: () -> Bool = { true }
  private var onClose: (() -> Void)?

  func show<Content: View>(
    page: SettingsPage?,
    canClose: @escaping () -> Bool,
    onClose: (() -> Void)? = nil,
    @ViewBuilder content: () -> Content
  ) {
    self.canClose = canClose
    self.onClose = onClose
    if let page { self.page = page }
    if let window {
      if window.isMiniaturized { window.deminiaturize(nil) }
      window.title = L("settings.title")
      NSApp.activate(ignoringOtherApps: true)
      window.makeKeyAndOrderFront(nil)
      return
    }
    let hosting = NSHostingView(rootView: content())
    hosting.safeAreaRegions = []
    let initialSize = NSSize(width: 738, height: 550)
    let win = NSWindow(
      contentRect: NSRect(origin: .zero, size: initialSize),
      styleMask: [.titled, .closable, .miniaturizable, .resizable, .fullSizeContentView],
      backing: .buffered, defer: false)
    win.title = L("settings.title")
    win.titlebarAppearsTransparent = true
    win.titleVisibility = .hidden
    win.isReleasedWhenClosed = false
    win.isMovableByWindowBackground = true
    win.appearance = NSAppearance(named: .aqua)
    win.collectionBehavior.insert(.fullScreenPrimary)
    win.contentView = hosting
    win.contentMinSize = initialSize
    win.setContentSize(initialSize)
    win.delegate = self
    let anchor =
      NSApp.windows.first(where: {
        $0 !== win && $0.isVisible && $0.level == .normal && $0.styleMask.contains(.titled)
      })
      ?? NSApp.windows.first(where: {
        $0 !== win && $0.level == .normal && $0.styleMask.contains(.titled)
      })
    let winSize = win.frame.size
    if let anchor {
      var x = round(anchor.frame.midX - winSize.width / 2)
      var y = round(anchor.frame.midY - winSize.height / 2)
      if let screen = anchor.screen ?? NSScreen.main {
        let bounds = screen.visibleFrame
        x = min(max(x, bounds.minX), max(bounds.minX, bounds.maxX - winSize.width))
        y = min(max(y, bounds.minY), max(bounds.minY, bounds.maxY - winSize.height))
      }
      win.setFrameOrigin(NSPoint(x: x, y: y))
    } else {
      win.center()
    }
    window = win
    Self.activeWindow = win
    NSApp.activate(ignoringOtherApps: true)
    win.makeKeyAndOrderFront(nil)
  }

  func updateTitle(_ title: String) {
    window?.title = title
  }

  func setClosable(_ enabled: Bool) {
    window?.standardWindowButton(.closeButton)?.isEnabled = enabled
  }

  func close() {
    guard canClose() else { return }
    window?.close()
  }

  func windowShouldClose(_ sender: NSWindow) -> Bool {
    canClose()
  }

  func windowWillClose(_ notification: Notification) {
    onClose?()
    onClose = nil
    if Self.activeWindow === window { Self.activeWindow = nil }
    window?.delegate = nil
    window?.contentView = nil
    window = nil
  }
}

struct SettingsView: View {
  private enum OpenVPNSelection: Hashable {
    case manual
    case imported(UUID)
  }

  @ObservedObject private var languages = LanguageStore.shared
  @AppStorage("ShowConnectionDuration") private var showConnectionDuration = true
  @ObservedObject private var engine: Engine
  @ObservedObject private var store: ProfileStore
  @ObservedObject private var openVPN: OpenVPN
  @ObservedObject private var authorization: TunnelAuthorization
  @ObservedObject private var keychain: KeychainAuthorization
  @ObservedObject private var launchAtLogin: LaunchAtLogin
  @ObservedObject private var advanced: AdvancedSettings
  @ObservedObject private var updater: AppUpdater
  @ObservedObject private var controller: SettingsWindowController
  @State private var activeInitial: VPNProfile
  @State private var selectedH3CID: UUID
  @State private var h3cDrafts: [UUID: VPNProfile] = [:]
  @State private var h3cVerifications: [UUID: VPNProfile.ServerVerification] = [:]
  @State private var selectedOpenVPN: OpenVPNSelection
  @State private var openVPNNames: [OpenVPNSelection: String] = [:]
  @State private var openVPNReconnectDrafts: [OpenVPNSelection: Bool] = [:]
  @State private var openVPNAdvancedDrafts: [OpenVPNSelection: OpenVPNAdvancedOptions] = [:]
  @State private var openVPNManualTCP: Bool
  @State private var openVPNManualTLSVersion: OpenVPNTLSVersion
  @State private var openVPNManualAuthMethod: OpenVPNAuthMethod
  @State private var openVPNManualServerCertName: String
  @State private var openVPNManualTLSControlMode: OpenVPNTLSControlMode
  @State private var openVPNManualTLSKeyDirection: OpenVPNKeyDirection
  @State private var openVPNManualCipher: OpenVPNCipher
  @State private var openVPNManualAuthDigest: OpenVPNAuthDigest
  @State private var openVPNManualMTUText: String
  @State private var openVPNManualKeepaliveEnabled: Bool
  @State private var openVPNManualKeepaliveIntervalText: String
  @State private var openVPNManualKeepaliveTimeoutText: String
  @State private var openVPNManualCADraft: ManualOpenVPN.CADraft?
  @State private var showOpenVPNAdvanced = false
  @State private var lastFailure: AppMessage?
  @State private var lastDates: AppMessage?
  @State private var error: AppMessage?
  @State private var openVPNError: AppMessage?
  @State private var openVPNNotice: AppMessage?
  @State private var keychainNotice: AppMessage?
  @State private var keychainNoticeIsError = false
  @StateObject private var probe = Engine()
  private let records: LocalConfig
  private let usesDefaultName: Bool
  private let initialFailure: AppMessage?
  private let initialDates: AppMessage?
  private let onAuthorizeKeychain: () -> (message: AppMessage?, isError: Bool)
  private let onRevokeKeychain: () -> Void
  private let apply: (VPNProfile) -> Void
  private var readOnly: Bool { engine.active }

  init(
    engine: Engine, store: ProfileStore, openVPN: OpenVPN, authorization: TunnelAuthorization,
    keychain: KeychainAuthorization, launchAtLogin: LaunchAtLogin, advanced: AdvancedSettings,
    updater: AppUpdater,
    controller: SettingsWindowController,
    records: LocalConfig = LocalConfig(),
    initial: VPNProfile, usesDefaultName: Bool = false, lastFailure: AppMessage? = nil,
    lastDates: AppMessage? = nil,
    onAuthorizeKeychain: @escaping () -> (message: AppMessage?, isError: Bool),
    onRevokeKeychain: @escaping () -> Void,
    apply: @escaping (VPNProfile) -> Void
  ) {
    self.engine = engine
    self.store = store
    self.openVPN = openVPN
    self.authorization = authorization
    self.keychain = keychain
    self.launchAtLogin = launchAtLogin
    self.advanced = advanced
    self.updater = updater
    self.controller = controller
    self.records = records
    _activeInitial = State(initialValue: initial)
    _selectedH3CID = State(initialValue: initial.id)
    let initialOVPN: OpenVPNSelection =
      openVPN.useManual
      ? .manual
      : (openVPN.selectedProfileID.map(OpenVPNSelection.imported) ?? .manual)
    _selectedOpenVPN = State(initialValue: initialOVPN)
    _openVPNManualTCP = State(initialValue: openVPN.manual.tcp)
    _openVPNManualTLSVersion = State(initialValue: openVPN.manual.tlsVersion)
    _openVPNManualAuthMethod = State(initialValue: openVPN.manual.authMethod)
    _openVPNManualServerCertName = State(initialValue: openVPN.manual.serverCertName)
    _openVPNManualTLSControlMode = State(initialValue: openVPN.manual.tlsControlMode)
    _openVPNManualTLSKeyDirection = State(initialValue: openVPN.manual.tlsKeyDirection)
    _openVPNManualCipher = State(initialValue: openVPN.manual.cipher)
    _openVPNManualAuthDigest = State(initialValue: openVPN.manual.authDigest)
    _openVPNManualMTUText = State(initialValue: openVPN.manual.mtu.map(String.init) ?? "")
    let hasKeepalive =
      openVPN.manual.keepaliveInterval != nil && openVPN.manual.keepaliveTimeout != nil
    _openVPNManualKeepaliveEnabled = State(initialValue: hasKeepalive)
    _openVPNManualKeepaliveIntervalText = State(
      initialValue: String(openVPN.manual.keepaliveInterval ?? 10))
    _openVPNManualKeepaliveTimeoutText = State(
      initialValue: String(openVPN.manual.keepaliveTimeout ?? 60))
    _openVPNManualCADraft = State(initialValue: openVPN.manual.caDraft)
    _lastFailure = State(initialValue: lastFailure)
    _lastDates = State(initialValue: lastDates)
    self.initialFailure = lastFailure
    self.initialDates = lastDates
    self.usesDefaultName = usesDefaultName
    self.onAuthorizeKeychain = onAuthorizeKeychain
    self.onRevokeKeychain = onRevokeKeychain
    self.apply = apply
  }

  private var h3cProfiles: [VPNProfile] {
    var list = store.profiles
    if let idx = list.firstIndex(where: { $0.id == activeInitial.id }) {
      list[idx] = activeInitial
    } else {
      list.insert(activeInitial, at: 0)
    }
    return list
  }

  private func h3cOriginal(for id: UUID) -> VPNProfile {
    h3cProfiles.first(where: { $0.id == id }) ?? activeInitial
  }

  private func h3cDraft(for id: UUID) -> VPNProfile {
    h3cDrafts[id] ?? h3cOriginal(for: id)
  }

  private func h3cVerification(for id: UUID) -> VPNProfile.ServerVerification {
    h3cVerifications[id] ?? h3cOriginal(for: id).serverVerification
  }

  private func h3cDisplayName(for item: VPNProfile) -> String {
    let raw = h3cDraft(for: item.id).name.trimmingCharacters(in: .whitespacesAndNewlines)
    return raw.isEmpty ? item.name : raw
  }

  private func h3cChanged(for id: UUID) -> Bool {
    let orig = h3cOriginal(for: id)
    let cur = h3cDraft(for: id)
    let ver = h3cVerification(for: id)
    return !cur.name.utf8.elementsEqual(orig.name.utf8)
      || cur.tls12Only != orig.tls12Only || cur.reconnect != orig.reconnect
      || ver != orig.serverVerification
      || (ver == .pinned && !cur.pin.utf8.elementsEqual(orig.pin.utf8))
  }

  private var modifiedH3CIDs: [UUID] {
    h3cProfiles.map(\.id).filter { h3cChanged(for: $0) }
  }

  private var currentOriginal: VPNProfile { h3cOriginal(for: selectedH3CID) }
  private var currentDraft: VPNProfile { h3cDraft(for: selectedH3CID) }
  private var currentVerification: VPNProfile.ServerVerification {
    h3cVerification(for: selectedH3CID)
  }
  private var originalPin: String { currentOriginal.pin }
  private var savedFingerprint: GatewayFingerprint? {
    try? records.fingerprint(for: currentOriginal.gateway)
  }

  private var draftNameBinding: Binding<String> {
    Binding(
      get: { currentDraft.name },
      set: { value in
        var next = currentDraft
        next.name = value
        h3cDrafts[selectedH3CID] = next
        error = nil
      })
  }

  private var draftTLSBinding: Binding<Bool> {
    Binding(
      get: { currentDraft.tls12Only },
      set: { value in
        var next = currentDraft
        next.tls12Only = value
        h3cDrafts[selectedH3CID] = next
        resetStatus()
      })
  }

  private var draftReconnectBinding: Binding<Bool> {
    Binding(
      get: { currentDraft.reconnect },
      set: { value in
        var next = currentDraft
        next.reconnect = value
        h3cDrafts[selectedH3CID] = next
      })
  }

  private var draftPinBinding: Binding<String> {
    Binding(
      get: { currentDraft.pin },
      set: { value in
        var next = currentDraft
        next.pin = value
        h3cDrafts[selectedH3CID] = next
        resetStatus()
      })
  }

  private var verificationBinding: Binding<VPNProfile.ServerVerification> {
    Binding(
      get: { currentVerification },
      set: { value in
        h3cVerifications[selectedH3CID] = value
        resetStatus()
      })
  }

  private var openVPNSelections: [OpenVPNSelection] {
    [.manual] + openVPN.profiles.map { .imported($0.id) }
  }

  private func openVPNOriginalName(for sel: OpenVPNSelection) -> String {
    switch sel {
    case .manual: return openVPN.manualTitle
    case .imported(let id): return openVPN.profiles.first(where: { $0.id == id })?.name ?? ""
    }
  }

  private func openVPNDraftName(for sel: OpenVPNSelection) -> String {
    openVPNNames[sel] ?? openVPNOriginalName(for: sel)
  }

  private func openVPNDisplayName(for sel: OpenVPNSelection) -> String {
    let raw = openVPNDraftName(for: sel).trimmingCharacters(in: .whitespacesAndNewlines)
    return raw.isEmpty ? openVPNOriginalName(for: sel) : raw
  }

  private var modifiedOpenVPNSelections: [OpenVPNSelection] {
    openVPNSelections.filter { sel in
      guard let edited = openVPNNames[sel] else { return false }
      let orig = openVPNOriginalName(for: sel)
      return !edited.trimmingCharacters(in: .whitespacesAndNewlines).utf8.elementsEqual(orig.utf8)
    }
  }

  private var openVPNNameBinding: Binding<String> {
    Binding(
      get: { openVPNDraftName(for: selectedOpenVPN) },
      set: { value in
        openVPNNames[selectedOpenVPN] = value
        openVPNError = nil
      })
  }

  private func openVPNOriginalReconnect(for sel: OpenVPNSelection) -> Bool {
    switch sel {
    case .manual: return openVPN.manualReconnect
    case .imported(let id):
      return openVPN.profiles.first(where: { $0.id == id })?.reconnect ?? true
    }
  }

  private func openVPNDraftReconnect(for sel: OpenVPNSelection) -> Bool {
    openVPNReconnectDrafts[sel] ?? openVPNOriginalReconnect(for: sel)
  }

  private var openVPNReconnectBinding: Binding<Bool> {
    Binding(
      get: { openVPNDraftReconnect(for: selectedOpenVPN) },
      set: { value in
        openVPNReconnectDrafts[selectedOpenVPN] = value
        openVPNError = nil
      })
  }

  private func openVPNOriginalAdvanced(for sel: OpenVPNSelection) -> OpenVPNAdvancedOptions {
    switch sel {
    case .manual: return openVPN.manual.advanced
    case .imported(let id):
      return openVPN.profiles.first(where: { $0.id == id })?.options ?? .importedDefault
    }
  }

  private func openVPNDraftAdvanced(for sel: OpenVPNSelection) -> OpenVPNAdvancedOptions {
    openVPNAdvancedDrafts[sel] ?? openVPNOriginalAdvanced(for: sel)
  }

  private var modifiedOpenVPNReconnectSelections: [OpenVPNSelection] {
    openVPNSelections.filter { sel in
      guard let draft = openVPNReconnectDrafts[sel] else { return false }
      return draft != openVPNOriginalReconnect(for: sel)
    }
  }

  private var modifiedOpenVPNAdvancedSelections: [OpenVPNSelection] {
    openVPNSelections.filter { sel in
      guard let draft = openVPNAdvancedDrafts[sel] else { return false }
      return draft != openVPNOriginalAdvanced(for: sel)
    }
  }

  private var hasManualProtocolChanges: Bool {
    let origKeepalive =
      openVPN.manual.keepaliveInterval != nil && openVPN.manual.keepaliveTimeout != nil
    let keepaliveChanged: Bool = {
      if openVPNManualKeepaliveEnabled != origKeepalive { return true }
      guard openVPNManualKeepaliveEnabled else { return false }
      return openVPNManualKeepaliveIntervalText.trimmingCharacters(in: .whitespacesAndNewlines)
        != String(openVPN.manual.keepaliveInterval ?? 10)
        || openVPNManualKeepaliveTimeoutText.trimmingCharacters(in: .whitespacesAndNewlines)
          != String(openVPN.manual.keepaliveTimeout ?? 60)
    }()
    let origMTUText = openVPN.manual.mtu.map(String.init) ?? ""
    return openVPNManualServerCertName.trimmingCharacters(in: .whitespacesAndNewlines)
      != openVPN.manual.serverCertName
      || openVPNManualTLSControlMode != openVPN.manual.tlsControlMode
      || openVPNManualTLSKeyDirection != openVPN.manual.tlsKeyDirection
      || openVPNManualCipher != openVPN.manual.cipher
      || openVPNManualAuthDigest != openVPN.manual.authDigest
      || openVPNManualMTUText.trimmingCharacters(in: .whitespacesAndNewlines) != origMTUText
      || keepaliveChanged
      || openVPNManualCADraft != openVPN.manual.caDraft
      || openVPNDraftAdvanced(for: .manual) != openVPN.manual.advanced
  }

  private var hasOpenVPNSettingsChanges: Bool {
    openVPNManualTCP != openVPN.manual.tcp
      || openVPNManualTLSVersion != openVPN.manual.tlsVersion
      || openVPNManualAuthMethod != openVPN.manual.authMethod
      || hasManualProtocolChanges
      || !modifiedOpenVPNReconnectSelections.isEmpty
      || !modifiedOpenVPNAdvancedSelections.isEmpty
  }

  private var hasChanges: Bool {
    !modifiedH3CIDs.isEmpty || !modifiedOpenVPNSelections.isEmpty || hasOpenVPNSettingsChanges
  }

  var body: some View {
    HStack(spacing: 0) {
      sidebar
      Divider()
      VStack(alignment: .leading, spacing: 0) {
        Text(verbatim: controller.page.title).font(.title2.weight(.semibold))
          .frame(maxWidth: .infinity, alignment: .leading)
          .padding(.horizontal, 24).padding(.vertical, 19)
        if controller.page == .about {
          AboutView(updater: updater, vpnActive: readOnly, daemonBusy: authorization.busy)
            .padding(.horizontal, 24).padding(.bottom, 20)
        } else {
          ScrollView {
            VStack(alignment: .leading, spacing: 16) {
              switch controller.page {
              case .general: general
              case .advanced: advancedSettings
              case .h3c:
                if readOnly { connectedNotice }
                h3c.disabled(readOnly)
              case .openVPN:
                if readOnly { connectedNotice }
                openVPNSettings
              case .about: EmptyView()
              }
            }.frame(maxWidth: .infinity, alignment: .leading)
              .padding(.horizontal, 24).padding(.bottom, 20)
          }.id(controller.page).scrollBounceBehavior(.basedOnSize)
        }
        Divider()
        footer
      }.frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
    }
    .frame(minWidth: 738, maxWidth: .infinity, minHeight: 550, maxHeight: .infinity)
    .background(Color(nsColor: .windowBackgroundColor))
    .environment(\.colorScheme, .light)
    .environment(\.locale, Locale(identifier: languages.language))
    .ignoresSafeArea(.container, edges: .top)
    .onChange(of: languages.language) { old, _ in
      controller.updateTitle(L("settings.title"))
      guard usesDefaultName, let prior = languages.catalogs.first(where: { $0.id == old }),
        activeInitial.name == prior.strings["profile.name"]
      else { return }
      if var edited = h3cDrafts[activeInitial.id], edited.name == activeInitial.name {
        edited.name = L("profile.name")
        h3cDrafts[activeInitial.id] = edited
      }
      activeInitial.name = L("profile.name")
    }
    .onChange(of: selectedH3CID) { _, newID in
      probe.stop()
      error = nil
      if newID == activeInitial.id {
        lastFailure = initialFailure
        lastDates = initialDates
      } else {
        lastFailure = nil
        lastDates = nil
      }
      probe.clearCheck()
    }
    .onChange(of: selectedOpenVPN) { _, _ in
      probe.stop()
      openVPNError = nil
      openVPNNotice = nil
    }
    .onChange(of: authorization.busy) { _, busy in
      controller.setClosable(!busy && !updater.isApplying)
    }
    .onChange(of: updater.state) { _, _ in
      controller.setClosable(!authorization.busy && !updater.isApplying)
    }
    .onAppear {
      authorization.clearNotice()
      authorization.refreshStatus()
      launchAtLogin.clearError()
      launchAtLogin.refresh()
      DispatchQueue.main.async { NSApp.keyWindow?.makeFirstResponder(nil) }
    }
    .onDisappear { probe.stop() }
  }

  private var sidebar: some View {
    VStack(alignment: .leading, spacing: 6) {
      Text(L("settings.title")).font(.headline).foregroundStyle(.secondary)
        .padding(.horizontal, 18).padding(.top, 38)
      VStack(spacing: 3) {
        ForEach(SettingsPage.allCases) { item in
          Button {
            controller.page = item
          } label: {
            HStack(spacing: 9) {
              Image(systemName: item.symbol).font(.system(size: 13, weight: .medium))
                .foregroundStyle(.white).frame(width: 22, height: 22)
                .background(item.tint.gradient, in: RoundedRectangle(cornerRadius: 5))
                .accessibilityHidden(true)
              Text(verbatim: item.title).lineLimit(1)
              if item == .general && authorization.hasServiceUpdate {
                Spacer(minLength: 4)
                Circle().fill(.orange).frame(width: 7, height: 7)
                  .accessibilityHidden(true)
              }
            }.padding(.horizontal, 8).frame(maxWidth: .infinity, minHeight: 36, alignment: .leading)
              .background(
                controller.page == item ? Color.accentColor.opacity(0.18) : Color.clear,
                in: RoundedRectangle(cornerRadius: 8)
              )
              .contentShape(Rectangle())
          }.buttonStyle(.plain)
            .focusEffectDisabled()
            .accessibilityAddTraits(controller.page == item ? .isSelected : [])
        }
      }.padding(10)
      Spacer()
    }
    .frame(width: 174)
    .background(.regularMaterial)
  }

  private var footer: some View {
    HStack(spacing: 10) {
      if controller.page == .general {
        Button {
          if let dir = try? LocalConfig().ensureDirectory() {
            NSWorkspace.shared.open(dir)
          } else {
            error = AppMessage("config.unavailable")
          }
        } label: {
          Label(L("settings.showConfig"), systemImage: "folder")
        }
        .buttonStyle(.bordered)
      }
      Spacer()
      if hasChanges || probe.running {
        Button(L("settings.cancel")) {
          probe.stop()
          controller.close()
        }
        .buttonStyle(.bordered)
        .keyboardShortcut(.cancelAction)
        .disabled(authorization.busy || updater.isApplying)
        Button(L("settings.apply")) { commit() }
          .buttonStyle(.bordered)
          .disabled(probe.running || authorization.busy || updater.isApplying)
      } else {
        Button(L("settings.done")) {
          probe.stop()
          controller.close()
        }
        .buttonStyle(.bordered)
        .keyboardShortcut(.cancelAction)
        .disabled(authorization.busy || updater.isApplying)
      }
    }.padding(.horizontal, 24).frame(height: 56)
  }

  private func commit() {
    if !readOnly {
      var preparedH3C: [(UUID, VPNProfile)] = []
      for id in modifiedH3CIDs {
        guard let candidate = prepared(for: id) else {
          selectedH3CID = id
          controller.page = .h3c
          return
        }
        let isUnsavedEmptyActive =
          id == activeInitial.id && !store.profiles.contains(where: { $0.id == id })
          && candidate.gateway.isEmpty
        if isUnsavedEmptyActive {
          let trimmedName = candidate.name.trimmingCharacters(in: .whitespacesAndNewlines)
          if trimmedName.isEmpty {
            selectedH3CID = id
            error = AppMessage("profile.nameRequired")
            controller.page = .h3c
            return
          }
          if candidate.name.utf8.count > 1024
            || candidate.name.rangeOfCharacter(from: .controlCharacters) != nil
          {
            selectedH3CID = id
            error = AppMessage("profile.invalidText")
            controller.page = .h3c
            return
          }
        } else if let reason = candidate.validationError {
          selectedH3CID = id
          error = reason
          controller.page = .h3c
          return
        }
        preparedH3C.append((id, candidate))
      }

      var preparedOVPNNames: [(OpenVPNSelection, String)] = []
      for sel in modifiedOpenVPNSelections {
        do {
          let validated = try OpenVPN.validatedName(openVPNDraftName(for: sel))
          preparedOVPNNames.append((sel, validated))
        } catch {
          selectedOpenVPN = sel
          openVPNError = AppMessage(error: error)
          controller.page = .openVPN
          return
        }
      }

      var validatedManualMTU: Int?
      var validatedKeepaliveInterval: Int?
      var validatedKeepaliveTimeout: Int?
      let trimmedCertName = openVPNManualServerCertName.trimmingCharacters(
        in: .whitespacesAndNewlines)
      if hasManualProtocolChanges {
        if !trimmedCertName.isEmpty
          && (trimmedCertName.utf8.count > 253 || trimmedCertName.contains("\"")
            || trimmedCertName.contains("\\")
            || trimmedCertName.rangeOfCharacter(from: .controlCharacters) != nil)
        {
          selectedOpenVPN = .manual
          showOpenVPNAdvanced = true
          openVPNError = AppMessage("profile.invalidText")
          controller.page = .openVPN
          return
        }
        let mtuText = openVPNManualMTUText.trimmingCharacters(in: .whitespacesAndNewlines)
        if !mtuText.isEmpty {
          guard let value = Int(mtuText), (1200...1400).contains(value) else {
            selectedOpenVPN = .manual
            showOpenVPNAdvanced = true
            openVPNError = AppMessage("manual.invalidMTU")
            controller.page = .openVPN
            return
          }
          validatedManualMTU = value
        }
        if openVPNManualKeepaliveEnabled {
          let iText = openVPNManualKeepaliveIntervalText.trimmingCharacters(
            in: .whitespacesAndNewlines)
          let tText = openVPNManualKeepaliveTimeoutText.trimmingCharacters(
            in: .whitespacesAndNewlines)
          guard let interval = Int(iText), let timeout = Int(tText),
            (5...300).contains(interval), (15...900).contains(timeout), timeout > interval
          else {
            selectedOpenVPN = .manual
            showOpenVPNAdvanced = true
            openVPNError = AppMessage("manual.invalidKeepalive")
            controller.page = .openVPN
            return
          }
          validatedKeepaliveInterval = interval
          validatedKeepaliveTimeout = timeout
        }
      }

      for sel in modifiedOpenVPNAdvancedSelections {
        let adv = openVPNDraftAdvanced(for: sel)
        if sel == .manual && adv.serverVerification == .fingerprint {
          guard
            OpenVPNServerVerification.colonFormattedSHA256(adv.serverFingerprint) != nil
          else {
            selectedOpenVPN = sel
            openVPNError = AppMessage("settings.missingPin")
            controller.page = .openVPN
            return
          }
        }
        do {
          _ = try adv.proxy.validate()
        } catch {
          selectedOpenVPN = sel
          showOpenVPNAdvanced = true
          openVPNError = AppMessage(error: error)
          controller.page = .openVPN
          return
        }
      }

      for (id, candidate) in preparedH3C where id != activeInitial.id {
        var toSave = candidate
        let orig = h3cOriginal(for: id)
        let verificationChanged =
          !toSave.pin.utf8.elementsEqual(orig.pin.utf8)
          || toSave.serverVerification != orig.serverVerification
        if verificationChanged && toSave.savePassword {
          toSave.savePassword = false
        }
        do {
          try store.save(toSave, password: "")
        } catch {
          selectedH3CID = id
          self.error = AppMessage(error: error)
          controller.page = .h3c
          return
        }
      }

      if let activeCandidate = preparedH3C.first(where: { $0.0 == activeInitial.id })?.1 {
        apply(activeCandidate)
      }

      for (sel, newName) in preparedOVPNNames {
        switch sel {
        case .manual:
          try? openVPN.renameProfile(id: nil, name: newName)
        case .imported(let id):
          try? openVPN.renameProfile(id: id, name: newName)
        }
      }

      if openVPNManualTCP != openVPN.manual.tcp {
        openVPN.setManualTransport(tcp: openVPNManualTCP)
      }
      if openVPNManualTLSVersion != openVPN.manual.tlsVersion {
        openVPN.setManualTLSVersion(openVPNManualTLSVersion)
      }
      if openVPNManualAuthMethod != openVPN.manual.authMethod {
        openVPN.setManualAuthMethod(openVPNManualAuthMethod)
      }
      if hasManualProtocolChanges {
        openVPN.applyManualCADraft(openVPNManualCADraft)
        openVPN.updateManualProtocolSettings(
          serverCertName: trimmedCertName,
          tlsControlMode: openVPNManualTLSControlMode,
          tlsKeyDirection: openVPNManualTLSKeyDirection,
          cipher: openVPNManualCipher,
          authDigest: openVPNManualAuthDigest,
          mtu: validatedManualMTU,
          keepaliveInterval: validatedKeepaliveInterval,
          keepaliveTimeout: validatedKeepaliveTimeout,
          advanced: openVPNDraftAdvanced(for: .manual))
      }
      for sel in modifiedOpenVPNAdvancedSelections {
        if case .imported(let id) = sel {
          openVPN.setImportedOptions(openVPNDraftAdvanced(for: sel), for: id)
        }
      }
      for sel in modifiedOpenVPNReconnectSelections {
        switch sel {
        case .manual:
          openVPN.setReconnect(openVPNDraftReconnect(for: sel), for: nil)
        case .imported(let id):
          openVPN.setReconnect(openVPNDraftReconnect(for: sel), for: id)
        }
      }
    }
    controller.close()
  }

  private var connectedNotice: some View {
    Label(L("settings.connectedReadOnly"), systemImage: "info.circle")
      .font(.callout).foregroundStyle(.secondary)
      .fixedSize(horizontal: false, vertical: true)
  }

  private var daemonStatusColor: Color {
    switch authorization.daemonStatus {
    case .installed: return .green
    case .needsUpdate, .unavailable: return .orange
    case .notInstalled, .checking: return .secondary
    }
  }

  private var authModeHint: String {
    switch authorization.mode {
    case .daemon:
      return L("settings.authDaemonHint")
    case .manual:
      if authorization.daemonStatus == .installed || authorization.daemonStatus == .needsUpdate {
        return L("settings.authManualWithDaemonHint")
      }
      return L("settings.authManualHint")
    case nil:
      return L("settings.authUnsetHint")
    }
  }

  @ViewBuilder private var general: some View {
    GroupBox {
      Grid(alignment: .leading, horizontalSpacing: 20, verticalSpacing: 12) {
        LanguagePicker()
        Divider()
        GridRow(alignment: .top) {
          Text(L("settings.defaultProtocol"))
            .padding(.top, 8)
          ProtocolTagsEditor(
            openVPN: openVPN,
            activeConnectedProtocol: readOnly ? (openVPN.selected ? .openvpn : .h3c) : nil,
            applyNow: !readOnly)
        }
        Divider()
        GridRow(alignment: .top) {
          Text(L("settings.keychainAccess"))
            .padding(.top, 2)
          VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 10) {
              Toggle(
                L("settings.keychainAccess"),
                isOn: Binding(
                  get: { keychain.isAuthorized },
                  set: { enabled in
                    if enabled {
                      let result = onAuthorizeKeychain()
                      keychainNotice = result.message
                      keychainNoticeIsError = result.isError
                    } else {
                      keychainNotice = nil
                      keychainNoticeIsError = false
                      onRevokeKeychain()
                    }
                  })
              )
              .toggleStyle(.switch).controlSize(.small).labelsHidden()
              .disabled(readOnly)
              Text(
                keychain.isAuthorized
                  ? L("settings.keychainStatusAuthorized")
                  : L("settings.keychainStatusMinimal")
              )
              .font(.callout)
              .foregroundStyle(keychain.isAuthorized ? Color.green : .secondary)
              Spacer(minLength: 4)
            }
            Text(L("settings.keychainHint"))
              .font(.caption).foregroundStyle(.secondary)
              .fixedSize(horizontal: false, vertical: true)
            if let keychainNotice {
              if keychainNoticeIsError {
                CopyableErrorMessage(text: keychainNotice.text).font(.caption).foregroundStyle(.red)
              } else {
                Text(keychainNotice.text).font(.caption).foregroundStyle(.secondary)
                  .fixedSize(horizontal: false, vertical: true)
              }
            }
          }
        }
        Divider()
        GridRow {
          Text(L("settings.showDuration"))
          Toggle(L("settings.showDuration"), isOn: $showConnectionDuration)
            .toggleStyle(.switch).controlSize(.small).labelsHidden()
        }
        Divider()
        GridRow(alignment: .top) {
          Text(L("settings.launchAtLogin"))
            .padding(.top, 2)
          VStack(alignment: .leading, spacing: 6) {
            Toggle(
              L("settings.launchAtLogin"),
              isOn: Binding(
                get: { launchAtLogin.isEnabled },
                set: { launchAtLogin.setEnabled($0) })
            )
            .toggleStyle(.switch).controlSize(.small).labelsHidden()
            if launchAtLogin.needsApproval {
              HStack(spacing: 8) {
                Text(L("settings.launchAtLoginApproval"))
                  .font(.caption).foregroundStyle(.orange)
                  .fixedSize(horizontal: false, vertical: true)
                Button(L("settings.launchAtLoginOpenSettings")) {
                  launchAtLogin.openSystemSettings()
                }
                .buttonStyle(.link).font(.caption)
              }
            }
            if let error = launchAtLogin.error {
              CopyableErrorMessage(text: error.text).font(.caption).foregroundStyle(.red)
            }
          }
        }
      }.frame(maxWidth: .infinity, alignment: .leading).padding(10)
    }
    Text(L("settings.generalHint")).font(.callout).foregroundStyle(.secondary)
      .fixedSize(horizontal: false, vertical: true)
    Divider()
    VStack(alignment: .leading, spacing: 10) {
      Label(
        L("settings.authTitle"),
        systemImage: authorization.mode == .daemon ? "checkmark.shield" : "lock.shield"
      ).font(.headline)
      Picker(
        L("settings.authTitle"),
        selection: Binding<TunnelAuthorizationMode?>(
          get: { authorization.mode },
          set: { if let value = $0 { authorization.selectMode(value) } })
      ) {
        Text(L("settings.authManual")).tag(Optional(TunnelAuthorizationMode.manual))
        Text(L("settings.authDaemon")).tag(Optional(TunnelAuthorizationMode.daemon))
      }
      .pickerStyle(.segmented).labelsHidden()
      .accessibilityLabel(L("settings.authTitle"))
      .disabled(authorization.busy)
      Text(authModeHint)
        .font(.callout).foregroundStyle(.secondary)
        .fixedSize(horizontal: false, vertical: true)
      GroupBox {
        VStack(alignment: .leading, spacing: 10) {
          HStack(spacing: 8) {
            Image(systemName: authorization.daemonStatus.symbol)
              .foregroundStyle(daemonStatusColor)
              .accessibilityHidden(true)
            Text(authorization.daemonStatus.statusText)
              .fixedSize(horizontal: false, vertical: true)
            Spacer()
            if authorization.busy || authorization.daemonStatus == .checking {
              ProgressView().controlSize(.small)
            }
          }
          if authorization.daemonStatus != .checking {
            Divider()
            Grid(alignment: .leading, horizontalSpacing: 16, verticalSpacing: 6) {
              GridRow {
                Text(L("settings.authInstalledVersion")).foregroundStyle(.secondary)
                Text(verbatim: authorization.installedVersionText)
                  .font(.callout.monospacedDigit())
                  .textSelection(.enabled)
              }
              GridRow {
                Text(
                  authorization.daemonStatus == .needsUpdate
                    ? L("settings.authUpdateVersion") : L("settings.authTargetVersion")
                )
                .foregroundStyle(.secondary)
                Text(verbatim: authorization.targetVersionText)
                  .font(.callout.monospacedDigit())
                  .foregroundStyle(
                    authorization.daemonStatus == .needsUpdate ? .orange : .primary
                  )
                  .textSelection(.enabled)
              }
            }
            .font(.callout)
            let canInstall =
              !authorization.busy && (!readOnly || authorization.daemonStatus == .notInstalled)
            HStack(spacing: 10) {
              if authorization.daemonStatus != .installed {
                let title =
                  authorization.daemonStatus == .needsUpdate
                  ? L("settings.authUpdate") : L("settings.authInstall")
                if authorization.mode == .daemon || authorization.daemonStatus == .needsUpdate {
                  Button(title) { authorization.installDaemon() }
                    .buttonStyle(.borderedProminent)
                    .disabled(!canInstall)
                } else {
                  Button(title) { authorization.installDaemon() }
                    .disabled(!canInstall)
                }
              }
              if authorization.daemonStatus == .installed
                || authorization.daemonStatus == .needsUpdate
              {
                Button(L("settings.authUninstall"), role: .destructive) {
                  authorization.uninstallDaemon()
                }
                .disabled(readOnly || authorization.busy)
              }
              Spacer()
            }
          }
        }
        .frame(maxWidth: .infinity, alignment: .leading).padding(10)
      }
      if let notice = authorization.notice {
        if authorization.isError {
          CopyableErrorMessage(text: notice.text).font(.callout).foregroundStyle(.red)
        } else {
          Text(notice.text).font(.callout).foregroundStyle(.secondary)
            .fixedSize(horizontal: false, vertical: true)
        }
      }
      if readOnly
        && (authorization.daemonStatus == .installed
          || authorization.daemonStatus == .needsUpdate)
      {
        Text(L("settings.authDisconnectFirst")).font(.callout).foregroundStyle(.secondary)
          .fixedSize(horizontal: false, vertical: true)
      }
    }
  }

  @ViewBuilder private var advancedSettings: some View {
    VStack(alignment: .leading, spacing: 10) {
      Label(L("settings.advConnectionSection"), systemImage: "bolt.horizontal.circle")
        .font(.headline)
      GroupBox {
        Grid(alignment: .leading, horizontalSpacing: 20, verticalSpacing: 12) {
          GridRow {
            Text(L("settings.advOnLaunch"))
            Picker(
              L("settings.advOnLaunch"),
              selection: $advanced.connectOnLaunch
            ) {
              Text(L("settings.advLaunchManual")).tag(false)
              Text(L("settings.advLaunchAuto")).tag(true)
            }
            .labelsHidden().fixedSize()
          }
          Divider()
          GridRow {
            Text(L("settings.advNetworkRecovery"))
            Toggle(L("settings.advNetworkRecovery"), isOn: $advanced.reconnectOnNetworkChange)
              .toggleStyle(.switch).controlSize(.small).labelsHidden()
          }
          Divider()
          GridRow {
            Text(L("settings.advFlushDNS"))
            Toggle(L("settings.advFlushDNS"), isOn: $advanced.flushDNSOnStateChange)
              .toggleStyle(.switch).controlSize(.small).labelsHidden()
          }
        }
        .frame(maxWidth: .infinity, alignment: .leading).padding(10)
      }
      Text(L("settings.advConnectionHint"))
        .font(.callout).foregroundStyle(.secondary)
        .fixedSize(horizontal: false, vertical: true)
    }

    VStack(alignment: .leading, spacing: 10) {
      Label(L("settings.advPowerSection"), systemImage: "moon.zzz")
        .font(.headline)
      GroupBox {
        VStack(alignment: .leading, spacing: 10) {
          Text(L("settings.advSleepGroup"))
            .font(.subheadline.weight(.medium)).foregroundStyle(.secondary)
          Toggle(L("settings.advDisconnectOnSleep"), isOn: $advanced.disconnectOnSleep)
          Toggle(L("settings.advReconnectOnWake"), isOn: $advanced.reconnectOnWake)
          Divider()
          Text(L("settings.advUserSwitchGroup"))
            .font(.subheadline.weight(.medium)).foregroundStyle(.secondary)
          Toggle(L("settings.advDisconnectOnUserSwitch"), isOn: $advanced.disconnectOnUserSwitch)
          Toggle(L("settings.advReconnectOnUserSwitch"), isOn: $advanced.reconnectOnUserSwitch)
            .disabled(!advanced.disconnectOnUserSwitch)
        }
        .toggleStyle(.checkbox)
        .frame(maxWidth: .infinity, alignment: .leading).padding(10)
      }
    }

    VStack(alignment: .leading, spacing: 10) {
      Label(L("settings.advSoundsSection"), systemImage: "speaker.wave.2")
        .font(.headline)
      GroupBox {
        Grid(alignment: .leading, horizontalSpacing: 20, verticalSpacing: 12) {
          GridRow {
            Text(L("settings.advSoundConnect"))
            Picker(
              L("settings.advSoundConnect"),
              selection: Binding(
                get: { advanced.connectSound },
                set: { next in
                  advanced.connectSound = next
                  next.play()
                })
            ) {
              ForEach(AlertSound.connectChoices) { sound in
                Text(verbatim: sound.title).tag(sound)
              }
            }
            .labelsHidden().frame(width: 170)
          }
          Divider()
          GridRow {
            Text(L("settings.advSoundDisconnect"))
            Picker(
              L("settings.advSoundDisconnect"),
              selection: Binding(
                get: { advanced.disconnectSound },
                set: { next in
                  advanced.disconnectSound = next
                  next.play()
                })
            ) {
              ForEach(AlertSound.disconnectChoices) { sound in
                Text(verbatim: sound.title).tag(sound)
              }
            }
            .labelsHidden().frame(width: 170)
          }
        }
        .frame(maxWidth: .infinity, alignment: .leading).padding(10)
      }
    }

    VStack(alignment: .leading, spacing: 5) {
      Label(L("settings.advScopeTitle"), systemImage: "shield.lefthalf.filled")
        .font(.headline)
      Text(L("settings.advScopeHint"))
        .font(.callout).foregroundStyle(.secondary)
        .fixedSize(horizontal: false, vertical: true)
    }
  }

  private func timeoutLabel(_ seconds: Int) -> String {
    seconds == 0 ? L("settings.ovpnTimeoutAuto") : L("settings.ovpnTimeoutSeconds", String(seconds))
  }

  private func chooseOpenVPNCA() {
    let panel = NSOpenPanel()
    panel.title = L("ovpn.chooseCA")
    panel.allowedContentTypes = ["crt", "cer", "pem", "der"].compactMap {
      UTType(filenameExtension: $0)
    }
    panel.allowsMultipleSelection = false
    panel.canChooseDirectories = false
    guard panel.runModal() == .OK, let url = panel.url else { return }
    do {
      openVPNManualCADraft = try ManualOpenVPN.loadCADraft(url)
      openVPNError = nil
      openVPNNotice = nil
    } catch {
      openVPNError = AppMessage(error: error)
    }
  }

  private func chooseOpenVPNFingerprintCert() {
    let panel = NSOpenPanel()
    panel.title = L("settings.choose")
    panel.allowedContentTypes = ["crt", "cer", "pem", "der"].compactMap {
      UTType(filenameExtension: $0)
    }
    panel.allowsMultipleSelection = false
    panel.canChooseDirectories = false
    guard panel.runModal() == .OK, let url = panel.url else { return }
    do {
      let formatted = try ManualOpenVPN.readCertificateFingerprintSHA256(url)
      var adv = openVPNDraftAdvanced(for: .manual)
      adv.serverFingerprint = formatted
      openVPNAdvancedDrafts[.manual] = adv
      openVPNError = nil
    } catch {
      openVPNError = AppMessage(error: error)
    }
  }

  private func reloadImportedOpenVPN(_ item: OpenVPNProfileItem) {
    guard !readOnly, !probe.running else { return }
    openVPNError = nil
    openVPNNotice = nil
    let url = URL(fileURLWithPath: item.path, isDirectory: false)
    let reloadOptions = openVPNDraftAdvanced(for: .imported(item.id))
    do {
      let candidate = try openVPN.prepareImport(url, options: reloadOptions)
      probe.startOpenVPN(candidate.request, checkOnly: true)
      candidate.releaseRequest()
      guard probe.running else {
        openVPN.cancelImport(candidate)
        openVPNError = probe.status ?? AppMessage("ovpnData.changed")
        return
      }
      probe.onFinish = {
        guard !probe.running, probe.verified, !probe.problem else {
          openVPN.cancelImport(candidate)
          openVPNError = probe.status ?? AppMessage("ovpnData.invalid")
          return
        }
        do {
          try openVPN.commitImport(candidate, selectAfterImport: false)
          openVPNNotice = AppMessage("ovpn.reloaded")
        } catch {
          openVPNError = OpenVPN.message(for: error)
        }
      }
    } catch {
      openVPNError = (error as? AppMessage) ?? OpenVPN.message(for: error)
    }
  }

  @ViewBuilder private var openVPNSettings: some View {
    let selectedItem: OpenVPNProfileItem? = {
      if case .imported(let id) = selectedOpenVPN {
        return openVPN.profiles.first(where: { $0.id == id })
      }
      return nil
    }()
    GroupBox {
      Grid(alignment: .leading, horizontalSpacing: 16, verticalSpacing: 12) {
        GridRow {
          Text(L("settings.profileSelect"))
          Picker(L("settings.profileSelect"), selection: $selectedOpenVPN) {
            ForEach(openVPNSelections, id: \.self) { sel in
              Text(verbatim: openVPNDisplayName(for: sel)).tag(sel)
            }
          }.labelsHidden()
        }
        GridRow {
          Text(L("settings.name"))
          TextField(L("settings.ovpnNamePlaceholder"), text: openVPNNameBinding)
            .disabled(readOnly)
        }
        Divider()
        if let item = selectedItem {
          GridRow {
            Text(L("settings.ovpnFile"))
            HStack(spacing: 8) {
              Text(verbatim: item.fileName)
                .foregroundStyle(.secondary)
                .lineLimit(1).truncationMode(.middle).textSelection(.enabled)
                .help(item.path)
              Spacer(minLength: 4)
              Button {
                openVPNError = nil
                openVPNNotice = nil
                if !OpenVPN.revealFileInFinder(path: item.path) {
                  openVPNError = AppMessage("ovpnData.changed")
                }
              } label: {
                Label(L("ovpn.openFolder"), systemImage: "folder")
              }
              .buttonStyle(.bordered).controlSize(.small).fixedSize()
              Button {
                reloadImportedOpenVPN(item)
              } label: {
                Label(
                  probe.running ? L("ovpn.reloading") : L("ovpn.reload"),
                  systemImage: "arrow.clockwise")
              }
              .buttonStyle(.bordered).controlSize(.small).fixedSize()
              .disabled(readOnly || probe.running)
            }
          }
          GridRow {
            Text(L("settings.gateway"))
            Text(verbatim: item.profile.remote)
              .foregroundStyle(.secondary)
              .lineLimit(1).truncationMode(.middle).textSelection(.enabled)
          }
          if item.profile.remoteCount > 1 {
            GridRow {
              Text(L("settings.ovpnServers"))
              Text(verbatim: String(item.profile.remoteCount)).foregroundStyle(.secondary)
            }
          }
          GridRow {
            Text(L("settings.authentication"))
            VStack(alignment: .leading, spacing: 3) {
              Text(verbatim: item.profile.authMethod.title).foregroundStyle(.secondary)
              let badges: [String] = [
                item.profile.requiresPrivateKeyPassword ? L("settings.ovpnBadgeEncryptedKey") : nil,
                item.profile.staticChallengePrompt != nil ? L("settings.ovpnBadgeOTP") : nil,
                item.profile.hasTLSControlKey ? "TLS Key" : nil,
              ].compactMap { $0 }
              if !badges.isEmpty {
                Text(verbatim: badges.joined(separator: " · "))
                  .font(.caption).foregroundStyle(.secondary)
              }
            }
          }
          GridRow {
            Text(L("settings.transportProtocol"))
            Picker(
              L("settings.transportProtocol"),
              selection: Binding(
                get: { openVPNDraftAdvanced(for: selectedOpenVPN).protoOverride },
                set: { next in
                  var adv = openVPNDraftAdvanced(for: selectedOpenVPN)
                  adv.protoOverride = next
                  openVPNAdvancedDrafts[selectedOpenVPN] = adv
                  openVPNError = nil
                })
            ) {
              ForEach(OpenVPNProtoOverride.allCases) { option in
                Text(verbatim: option.title(profileTransport: item.profile.transport)).tag(option)
              }
            }.labelsHidden().disabled(readOnly)
          }
        } else {
          GridRow {
            Text(L("settings.gateway"))
            Text(verbatim: openVPN.manual.gateway.isEmpty ? "—" : openVPN.manual.gateway)
              .foregroundStyle(.secondary)
              .lineLimit(1).truncationMode(.middle).textSelection(.enabled)
          }
          GridRow {
            Text(L("settings.authentication"))
            Picker(L("settings.authentication"), selection: $openVPNManualAuthMethod) {
              ForEach(OpenVPNAuthMethod.allCases) { method in
                Text(verbatim: method.title).tag(method)
              }
            }.labelsHidden().disabled(readOnly)
          }
          GridRow {
            Text(L("settings.transportProtocol"))
            Picker(L("settings.transportProtocol"), selection: $openVPNManualTCP) {
              Text("TCP").tag(true)
              Text("UDP").tag(false)
            }.labelsHidden().disabled(readOnly)
          }
        }
        Divider()
        GridRow {
          Text(L("settings.disconnect"))
          Toggle(L("settings.autoReconnect"), isOn: openVPNReconnectBinding)
            .disabled(readOnly)
        }
      }.frame(maxWidth: .infinity, alignment: .leading).padding(10)
    }

    let currentOVPNAdv = openVPNDraftAdvanced(for: selectedOpenVPN)
    let ovpnVerification: OpenVPNServerVerification =
      selectedItem != nil && currentOVPNAdv.serverVerification == .fingerprint
      ? .caCertificate : currentOVPNAdv.serverVerification
    VStack(alignment: .leading, spacing: 10) {
      Label(
        L("settings.certificate"),
        systemImage: ovpnVerification == .disabled ? "exclamationmark.shield" : "checkmark.shield"
      ).font(.headline)
      Picker(
        L("settings.certificate"),
        selection: Binding(
          get: { ovpnVerification },
          set: { next in
            var adv = openVPNDraftAdvanced(for: selectedOpenVPN)
            adv.serverVerification = next
            openVPNAdvancedDrafts[selectedOpenVPN] = adv
            openVPNError = nil
          })
      ) {
        Text(verbatim: OpenVPNServerVerification.disabled.title)
          .tag(OpenVPNServerVerification.disabled)
        Text(verbatim: OpenVPNServerVerification.caCertificate.title)
          .tag(OpenVPNServerVerification.caCertificate)
        if selectedItem == nil {
          Text(verbatim: OpenVPNServerVerification.fingerprint.title)
            .tag(OpenVPNServerVerification.fingerprint)
        }
      }
      .pickerStyle(.segmented).labelsHidden()
      .accessibilityLabel(L("settings.certificate"))
      .disabled(readOnly)
      switch ovpnVerification {
      case .disabled:
        HStack(alignment: .firstTextBaseline, spacing: 8) {
          Image(systemName: "exclamationmark.triangle.fill")
            .foregroundStyle(.orange).accessibilityHidden(true)
          Text(
            selectedItem == nil
              ? L("settings.ovpnDisableVerifyHint")
              : L("settings.ovpnImportedDisableVerifyHint")
          )
          .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
        }
      case .caCertificate:
        if selectedItem != nil {
          Text(L("settings.ovpnImportedCAHint"))
            .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
        } else {
          HStack(spacing: 10) {
            Text(L("ovpn.ca")).font(.callout)
            Text(
              verbatim: openVPNManualCADraft?.name ?? L("settings.ovpnCANotSelected")
            )
            .font(.callout).foregroundStyle(.secondary)
            .lineLimit(1).truncationMode(.middle)
            Spacer()
            if openVPNManualCADraft != nil {
              Button(L("settings.ovpnClearCA")) {
                openVPNManualCADraft = nil
                openVPNError = nil
              }
              .disabled(readOnly)
            }
            Button(L("ovpn.chooseCA")) { chooseOpenVPNCA() }
              .disabled(readOnly)
          }
          Text(L("settings.ovpnCAHint"))
            .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
        }
      case .fingerprint:
        HStack {
          Text(L("settings.pin")).font(.callout)
          Spacer()
          Button(L("settings.choose")) { chooseOpenVPNFingerprintCert() }
            .disabled(readOnly)
        }
        TextField(
          L("settings.pinPlaceholder"),
          text: Binding(
            get: { openVPNDraftAdvanced(for: .manual).serverFingerprint },
            set: { next in
              var adv = openVPNDraftAdvanced(for: .manual)
              adv.serverFingerprint = next
              openVPNAdvancedDrafts[.manual] = adv
              openVPNError = nil
            }),
          axis: .vertical
        )
        .font(.system(size: 12, design: .monospaced)).lineLimit(2...3)
        .disabled(readOnly)
        Text(L("settings.ovpnFingerprintHint"))
          .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
      }
    }

    GroupBox {
      DisclosureGroup(isExpanded: $showOpenVPNAdvanced) {
        Grid(alignment: .leading, horizontalSpacing: 16, verticalSpacing: 11) {
          if let item = selectedItem {
            GridRow {
              Text(L("settings.tlsVersion"))
              Text(verbatim: item.profile.tlsVersionTitle).foregroundStyle(.secondary)
            }
            if let cipher = item.profile.cipher {
              GridRow {
                Text(L("settings.ovpnCipher"))
                Text(verbatim: cipher).foregroundStyle(.secondary)
                  .lineLimit(1).truncationMode(.middle)
              }
            }
          } else {
            GridRow {
              Text(L("settings.tlsVersion"))
              Picker(L("settings.tlsVersion"), selection: $openVPNManualTLSVersion) {
                ForEach(OpenVPNTLSVersion.allCases) { version in
                  Text(verbatim: version.title).tag(version)
                }
              }.labelsHidden()
            }
            GridRow {
              Text(L("settings.ovpnServerCertName"))
              TextField(
                L("settings.ovpnServerCertNamePlaceholder"),
                text: $openVPNManualServerCertName)
            }
            GridRow {
              Text(L("settings.ovpnTLSControlKey"))
              Picker(L("settings.ovpnTLSControlKey"), selection: $openVPNManualTLSControlMode) {
                ForEach(OpenVPNTLSControlMode.allCases) { mode in
                  Text(verbatim: mode.title).tag(mode)
                }
              }.labelsHidden()
            }
            if openVPNManualTLSControlMode == .tlsAuth {
              GridRow {
                Text(L("settings.ovpnKeyDirection"))
                Picker(L("settings.ovpnKeyDirection"), selection: $openVPNManualTLSKeyDirection) {
                  ForEach(OpenVPNKeyDirection.allCases) { dir in
                    Text(verbatim: dir.title).tag(dir)
                  }
                }.labelsHidden()
              }
            }
            Divider()
            GridRow {
              Text(L("settings.ovpnCipher"))
              Picker(L("settings.ovpnCipher"), selection: $openVPNManualCipher) {
                ForEach(OpenVPNCipher.allCases) { item in
                  Text(verbatim: item.title).tag(item)
                }
              }.labelsHidden()
            }
            GridRow {
              Text(L("settings.ovpnAuthDigest"))
              Picker(L("settings.ovpnAuthDigest"), selection: $openVPNManualAuthDigest) {
                ForEach(OpenVPNAuthDigest.allCases) { item in
                  Text(verbatim: item.title).tag(item)
                }
              }.labelsHidden()
            }
            GridRow {
              Text(L("settings.ovpnMTU"))
              TextField(L("settings.ovpnMTUPlaceholder"), text: $openVPNManualMTUText)
                .frame(maxWidth: 200)
            }
            GridRow(alignment: .top) {
              Text(L("settings.ovpnKeepalive")).padding(.top, 2)
              VStack(alignment: .leading, spacing: 6) {
                Toggle(L("settings.ovpnKeepaliveEnable"), isOn: $openVPNManualKeepaliveEnabled)
                if openVPNManualKeepaliveEnabled {
                  HStack(spacing: 8) {
                    Text(L("settings.ovpnKeepaliveInterval")).font(.caption).foregroundStyle(
                      .secondary)
                    TextField("10", text: $openVPNManualKeepaliveIntervalText).frame(width: 54)
                    Text(L("settings.ovpnKeepaliveTimeout")).font(.caption).foregroundStyle(
                      .secondary)
                    TextField("60", text: $openVPNManualKeepaliveTimeoutText).frame(width: 54)
                  }
                }
              }
            }
          }
          Divider()
          GridRow {
            Text(L("settings.ovpnCertProfile"))
            Picker(
              L("settings.ovpnCertProfile"),
              selection: Binding(
                get: { openVPNDraftAdvanced(for: selectedOpenVPN).tlsCertProfile },
                set: { next in
                  var adv = openVPNDraftAdvanced(for: selectedOpenVPN)
                  adv.tlsCertProfile = next
                  openVPNAdvancedDrafts[selectedOpenVPN] = adv
                  openVPNError = nil
                })
            ) {
              ForEach(OpenVPNTLSCertProfile.allCases) { prof in
                Text(verbatim: prof.title).tag(prof)
              }
            }.labelsHidden()
          }
          GridRow {
            Text(L("settings.ovpnLegacyAlgo"))
            Toggle(
              L("settings.ovpnLegacyAlgoEnable"),
              isOn: Binding(
                get: { openVPNDraftAdvanced(for: selectedOpenVPN).enableLegacyAlgorithms },
                set: { next in
                  var adv = openVPNDraftAdvanced(for: selectedOpenVPN)
                  adv.enableLegacyAlgorithms = next
                  openVPNAdvancedDrafts[selectedOpenVPN] = adv
                  openVPNError = nil
                }))
          }
          GridRow {
            Text(L("settings.ovpnConnectTimeout"))
            Picker(
              L("settings.ovpnConnectTimeout"),
              selection: Binding(
                get: { openVPNDraftAdvanced(for: selectedOpenVPN).connectTimeout },
                set: { next in
                  var adv = openVPNDraftAdvanced(for: selectedOpenVPN)
                  adv.connectTimeout = next
                  openVPNAdvancedDrafts[selectedOpenVPN] = adv
                  openVPNError = nil
                })
            ) {
              ForEach(OpenVPNAdvancedOptions.timeoutChoices, id: \.self) { sec in
                Text(verbatim: timeoutLabel(sec)).tag(sec)
              }
            }.labelsHidden()
          }
          Divider()
          GridRow(alignment: .top) {
            Text(L("settings.ovpnProxy")).padding(.top, 2)
            VStack(alignment: .leading, spacing: 8) {
              Toggle(
                L("settings.ovpnProxyEnable"),
                isOn: Binding(
                  get: { openVPNDraftAdvanced(for: selectedOpenVPN).proxy.enabled },
                  set: { next in
                    var adv = openVPNDraftAdvanced(for: selectedOpenVPN)
                    adv.proxy.enabled = next
                    openVPNAdvancedDrafts[selectedOpenVPN] = adv
                    openVPNError = nil
                  }))
              if openVPNDraftAdvanced(for: selectedOpenVPN).proxy.enabled {
                HStack(spacing: 8) {
                  TextField(
                    L("settings.ovpnProxyHostPlaceholder"),
                    text: Binding(
                      get: { openVPNDraftAdvanced(for: selectedOpenVPN).proxy.host },
                      set: { next in
                        var adv = openVPNDraftAdvanced(for: selectedOpenVPN)
                        adv.proxy.host = next
                        openVPNAdvancedDrafts[selectedOpenVPN] = adv
                        openVPNError = nil
                      }))
                  TextField(
                    L("settings.ovpnProxyPortPlaceholder"),
                    text: Binding(
                      get: { openVPNDraftAdvanced(for: selectedOpenVPN).proxy.port },
                      set: { next in
                        var adv = openVPNDraftAdvanced(for: selectedOpenVPN)
                        adv.proxy.port = next
                        openVPNAdvancedDrafts[selectedOpenVPN] = adv
                        openVPNError = nil
                      })
                  ).frame(width: 72)
                }
                TextField(
                  L("settings.ovpnProxyUserPlaceholder"),
                  text: Binding(
                    get: { openVPNDraftAdvanced(for: selectedOpenVPN).proxy.username },
                    set: { next in
                      var adv = openVPNDraftAdvanced(for: selectedOpenVPN)
                      adv.proxy.username = next
                      openVPNAdvancedDrafts[selectedOpenVPN] = adv
                      openVPNError = nil
                    }))
              }
            }
          }
        }
        .padding(.top, 10)
        .disabled(readOnly)
      } label: {
        Text(L("settings.ovpnAdvancedProtocol")).font(.headline)
      }
      .frame(maxWidth: .infinity, alignment: .leading).padding(10)
    }

    if let openVPNError {
      CopyableErrorMessage(text: openVPNError.text).font(.callout).foregroundStyle(.red)
    } else if let openVPNNotice {
      Text(openVPNNotice.text).font(.callout).foregroundStyle(.secondary)
        .fixedSize(horizontal: false, vertical: true)
    }
    Text(selectedItem == nil ? L("ovpn.manualHint") : L("settings.ovpnRead")).font(.callout)
      .foregroundStyle(.secondary)
      .fixedSize(horizontal: false, vertical: true)
    VStack(alignment: .leading, spacing: 5) {
      Label(L("settings.ovpnScope"), systemImage: "point.3.connected.trianglepath.dotted").font(
        .headline)
      Text(L("settings.ovpnScopeHint")).foregroundStyle(.secondary).font(.callout)
        .fixedSize(horizontal: false, vertical: true)
    }
  }

  @ViewBuilder private var h3c: some View {
    GroupBox {
      Grid(alignment: .leading, horizontalSpacing: 16, verticalSpacing: 12) {
        GridRow {
          Text(L("settings.profileSelect"))
          Picker(L("settings.profileSelect"), selection: $selectedH3CID) {
            ForEach(h3cProfiles) { item in
              Text(verbatim: h3cDisplayName(for: item)).tag(item.id)
            }
          }.labelsHidden()
        }
        GridRow {
          Text(L("settings.name"))
          TextField(L("settings.namePlaceholder"), text: draftNameBinding)
        }
        Divider()
        GridRow {
          Text(L("settings.gateway"))
          Text(verbatim: currentOriginal.gateway.isEmpty ? "—" : currentOriginal.gateway)
            .foregroundStyle(.secondary)
            .lineLimit(1).truncationMode(.middle).textSelection(.enabled)
        }
        GridRow {
          Text(L("settings.authentication"))
          Text(L("settings.passwordMethod")).foregroundStyle(.secondary)
        }
        GridRow {
          Text(L("settings.transportProtocol"))
          Picker(L("settings.transportProtocol"), selection: draftTLSBinding) {
            Text(L("settings.tlsMac")).tag(true)
            Text(L("settings.tlsRust")).tag(false)
          }.labelsHidden()
        }
        Divider()
        GridRow {
          Text(L("settings.disconnect"))
          Toggle(L("settings.autoReconnect"), isOn: draftReconnectBinding)
        }
      }.frame(maxWidth: .infinity, alignment: .leading).padding(10)
    }.disabled(probe.running)
    VStack(alignment: .leading, spacing: 10) {
      Label(
        L("settings.certificate"),
        systemImage: currentVerification == .disabled
          ? "exclamationmark.shield" : "checkmark.shield"
      ).font(.headline)
      Picker(L("settings.certificate"), selection: verificationBinding) {
        Text(verbatim: VPNProfile.ServerVerification.disabled.title)
          .tag(VPNProfile.ServerVerification.disabled)
        Text(verbatim: VPNProfile.ServerVerification.system.title)
          .tag(VPNProfile.ServerVerification.system)
        Text(verbatim: VPNProfile.ServerVerification.pinned.title)
          .tag(VPNProfile.ServerVerification.pinned)
      }
      .pickerStyle(.segmented).labelsHidden()
      .accessibilityLabel(L("settings.certificate"))
      .accessibilityIdentifier("server-verification")
      switch currentVerification {
      case .system:
        Text(L("settings.systemHint"))
          .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
      case .pinned:
        HStack {
          Text(L("settings.pin")).font(.callout)
          Spacer()
          Button(L("settings.choose")) { chooseCertificate() }
        }
        TextField(L("settings.pinPlaceholder"), text: draftPinBinding, axis: .vertical)
          .font(.system(size: 12, design: .monospaced)).lineLimit(2...3)
        Text(L("settings.fileHint"))
          .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
      case .disabled:
        HStack(alignment: .firstTextBaseline, spacing: 8) {
          Image(systemName: "exclamationmark.triangle.fill")
            .foregroundStyle(.orange).accessibilityHidden(true)
          Text(L("settings.disableHint"))
            .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
        }
      }
      if currentVerification != .pinned && !originalPin.isEmpty {
        Label(L("settings.clearPin"), systemImage: "info.circle")
          .font(.callout).fixedSize(horizontal: false, vertical: true)
      }
    }.disabled(probe.running)
    VStack(alignment: .leading, spacing: 7) {
      HStack(spacing: 10) {
        Button(probe.running ? L("settings.checking") : L("settings.check")) {
          if let value = prepared(for: selectedH3CID) {
            lastFailure = nil
            lastDates = nil
            probe.checkCertificate(profile: value)
          }
        }.fixedSize().disabled(probe.running)
        if !hasError {
          Text(status).font(.callout).foregroundStyle(.secondary)
            .fixedSize(horizontal: false, vertical: true)
        }
      }
      if hasError {
        CopyableErrorMessage(text: status).font(.callout).foregroundStyle(.red)
      }
    }
    if !probe.running, (probe.status ?? lastFailure)?.key == "engine.error.certificateLifetime" {
      Text(L("cert.replaceTitle")).font(.callout).foregroundStyle(.secondary)
        .fixedSize(horizontal: false, vertical: true)
    }
    if let dates = probe.storedDates ?? lastDates, !probe.running {
      Text(dates.text).font(.callout.monospacedDigit()).foregroundStyle(.secondary)
        .fixedSize(horizontal: false, vertical: true)
    }
    if let digest = probe.certificateFingerprint, !probe.running {
      CertificateDigest(hex: digest).textSelection(.enabled)
    }
    if currentVerification == .system, let savedFingerprint {
      Divider()
      CertificateDigest(hex: savedFingerprint.sha256, title: savedFingerprint.title)
        .textSelection(.enabled)
      Text(savedFingerprint.systemVerified ? L("cert.verifiedHint") : L("cert.observeHint"))
        .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
    }
  }

  private var hasError: Bool {
    error != nil || (!probe.running && (probe.problem || lastFailure != nil))
  }

  private var status: String {
    if let error { return error.text }
    if probe.running { return L("settings.checkProgress") }
    if let lastFailure { return lastFailure.text }
    return probe.message.isEmpty ? L("settings.checkHint") : probe.message
  }

  private func resetStatus() {
    error = nil
    lastFailure = nil
    lastDates = nil
    probe.clearCheck()
  }

  private func prepared(for id: UUID) -> VPNProfile? {
    do {
      let orig = h3cOriginal(for: id)
      let candidate = try h3cDraft(for: id).usingVerification(
        h3cVerification(for: id), originalPin: orig.pin)
      error = nil
      return candidate
    } catch {
      self.error = AppMessage(error: error)
      return nil
    }
  }

  private func chooseCertificate() {
    let panel = NSOpenPanel()
    panel.title = L("settings.choose")
    panel.allowedContentTypes = ["crt", "cer", "pem", "der"].compactMap {
      UTType(filenameExtension: $0)
    }
    panel.allowsMultipleSelection = false
    guard panel.runModal() == .OK, let url = panel.url else { return }
    error = AppMessage("settings.invalidFile")
    guard let size = try? url.resourceValues(forKeys: [.fileSizeKey]).fileSize, size <= 65536,
      var data = try? Data(contentsOf: url)
    else { return }
    if let text = String(data: data, encoding: .utf8), text.contains("-----BEGIN") {
      let lines = text.split(whereSeparator: \.isNewline)
      guard lines.first == "-----BEGIN CERTIFICATE-----", lines.last == "-----END CERTIFICATE-----",
        let der = Data(base64Encoded: lines.dropFirst().dropLast().joined())
      else { return }
      data = der
    }
    guard let cert = SecCertificateCreateWithData(nil, data as CFData) else { return }
    var next = currentDraft
    next.pin = SHA256.hash(data: SecCertificateCopyData(cert) as Data).map {
      String(format: "%02x", $0)
    }.joined()
    h3cDrafts[selectedH3CID] = next
    error = nil
  }
}

/// Prevents `window.isMovableByWindowBackground` from hijacking vertical drags on protocol rows.
private struct NonWindowDraggableBackground: NSViewRepresentable {
  final class BlockingView: NSView {
    override var mouseDownCanMoveWindow: Bool { false }
  }

  func makeNSView(context: Context) -> BlockingView { BlockingView() }
  func updateNSView(_ nsView: BlockingView, context: Context) {}
}

private struct ProtocolTagsEditor: View {
  @ObservedObject var openVPN: OpenVPN
  let activeConnectedProtocol: DefaultVPNProtocol?
  let applyNow: Bool

  @State private var dragging: DefaultVPNProtocol?
  @State private var dragOriginY: CGFloat = 0
  @State private var dragTranslationY: CGFloat = 0
  @State private var didDrag = false
  @State private var inlineWarning: String?
  private let rowHeight: CGFloat = 36
  private let rowSpacing: CGFloat = 6
  private var rowStep: CGFloat { rowHeight + rowSpacing }

  private func toggle(_ proto: DefaultVPNProtocol) {
    let enabled = openVPN.isProtocolEnabled(proto)
    if enabled && activeConnectedProtocol == proto {
      inlineWarning = L("settings.protocolDisconnectActive")
      return
    }
    if enabled && !openVPN.canDisableProtocol(proto) {
      inlineWarning = L("settings.protocolMinOne")
      return
    }
    inlineWarning = nil
    withAnimation(.snappy(duration: 0.16)) {
      _ = openVPN.toggleProtocol(proto, applyNow: applyNow)
    }
  }

  private func updateDrag(for proto: DefaultVPNProtocol, value: DragGesture.Value) {
    if dragging == nil {
      guard abs(value.translation.height) >= 4 || abs(value.translation.width) >= 4 else { return }
      dragging = proto
      didDrag = true
      inlineWarning = nil
      dragOriginY = value.startLocation.y
    }
    guard dragging == proto else { return }
    var offset = value.location.y - dragOriginY
    if let myIndex = openVPN.protocolOrder.firstIndex(of: proto) {
      if offset > rowStep * 0.55, myIndex + 1 < openVPN.protocolOrder.count {
        let nextProto = openVPN.protocolOrder[myIndex + 1]
        withAnimation(.snappy(duration: 0.18)) {
          openVPN.moveProtocol(proto, to: nextProto, applyNow: applyNow)
        }
        dragOriginY += rowStep
        offset = value.location.y - dragOriginY
      } else if offset < -rowStep * 0.55, myIndex > 0 {
        let prevProto = openVPN.protocolOrder[myIndex - 1]
        withAnimation(.snappy(duration: 0.18)) {
          openVPN.moveProtocol(proto, to: prevProto, applyNow: applyNow)
        }
        dragOriginY -= rowStep
        offset = value.location.y - dragOriginY
      }
    }
    dragTranslationY = offset
  }

  private func endDrag(for proto: DefaultVPNProtocol) {
    let wasDrag = didDrag
    withAnimation(.snappy(duration: 0.18)) {
      dragging = nil
      dragOriginY = 0
      dragTranslationY = 0
    }
    didDrag = false
    if !wasDrag {
      toggle(proto)
    }
  }

  var body: some View {
    VStack(alignment: .leading, spacing: 6) {
      VStack(spacing: rowSpacing) {
        ForEach(openVPN.protocolOrder) { proto in
          let enabled = openVPN.isProtocolEnabled(proto)
          let isPrimary = enabled && openVPN.defaultProtocol == proto
          let isDragging = dragging == proto
          let isLocked =
            enabled && (!openVPN.canDisableProtocol(proto) || activeConnectedProtocol == proto)
          HStack(spacing: 8) {
            Image(systemName: "line.3.horizontal")
              .font(.system(size: 11, weight: .semibold))
              .foregroundStyle(
                enabled ? Color.accentColor.opacity(0.65) : Color.secondary.opacity(0.55)
              )
              .accessibilityHidden(true)
            Image(systemName: enabled ? "checkmark.circle.fill" : "circle")
              .font(.system(size: 14, weight: .medium))
              .foregroundStyle(enabled ? Color.accentColor : Color.secondary)
              .accessibilityHidden(true)
            Text(verbatim: proto.title)
              .font(.system(size: 13, weight: enabled ? .medium : .regular))
              .foregroundStyle(enabled ? .primary : .secondary)
              .lineLimit(1)
            Spacer(minLength: 8)
            if isPrimary {
              Text(L("settings.protocolPrimary"))
                .font(.system(size: 10.5, weight: .semibold))
                .foregroundStyle(Color.accentColor)
                .padding(.horizontal, 6).padding(.vertical, 2)
                .background(Color.accentColor.opacity(0.14), in: Capsule())
            }
          }
          .padding(.horizontal, 11)
          .frame(maxWidth: .infinity)
          .frame(height: rowHeight)
          .background(
            ZStack {
              NonWindowDraggableBackground()
              RoundedRectangle(cornerRadius: 8)
                .fill(enabled ? Color.accentColor.opacity(0.10) : Color.primary.opacity(0.04))
            }
          )
          .overlay(
            RoundedRectangle(cornerRadius: 8).stroke(
              isDragging
                ? Color.accentColor
                : (enabled ? Color.accentColor.opacity(0.42) : Color.primary.opacity(0.14)),
              lineWidth: isDragging ? 1.5 : 1)
          )
          .contentShape(RoundedRectangle(cornerRadius: 8))
          .offset(y: isDragging ? dragTranslationY : 0)
          .scaleEffect(isDragging ? 1.015 : 1.0)
          .shadow(color: isDragging ? .black.opacity(0.14) : .clear, radius: 5, y: 2)
          .zIndex(isDragging ? 10 : 0)
          .animation(nil, value: dragTranslationY)
          .help(
            isLocked && enabled && !openVPN.canDisableProtocol(proto)
              ? L("settings.protocolMinOne")
              : L("settings.protocolTagHelp")
          )
          .gesture(
            DragGesture(minimumDistance: 0, coordinateSpace: .named("protocolTagList"))
              .onChanged { updateDrag(for: proto, value: $0) }
              .onEnded { _ in endDrag(for: proto) }
          )
          .accessibilityElement(children: .combine)
          .accessibilityLabel(proto.title)
          .accessibilityAddTraits(enabled ? [.isButton, .isSelected] : [.isButton])
          .accessibilityAction { toggle(proto) }
        }
      }
      .frame(maxWidth: 280, alignment: .leading)
      .coordinateSpace(name: "protocolTagList")
      Text(inlineWarning ?? L("settings.protocolTagsHint"))
        .font(.caption)
        .foregroundStyle(inlineWarning != nil ? .orange : .secondary)
        .fixedSize(horizontal: false, vertical: true)
    }
  }
}
