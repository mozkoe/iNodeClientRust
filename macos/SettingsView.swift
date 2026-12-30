import AppKit
import CryptoKit
import Security
import SwiftUI
import UniformTypeIdentifiers

enum SettingsPage: String, CaseIterable, Identifiable {
  case general, h3c, openVPN, about
  var id: Self { self }
  var title: String {
    switch self {
    case .general: return L("settings.general")
    case .h3c: return "H3C SSL"
    case .openVPN: return "OpenVPN"
    case .about: return L("settings.about")
    }
  }
  var symbol: String {
    switch self {
    case .general: return "gearshape.fill"
    case .h3c: return "lock.shield.fill"
    case .openVPN: return "network"
    case .about: return "info.circle.fill"
    }
  }
  var tint: Color {
    switch self {
    case .general: return .gray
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
  @ObservedObject private var updater: AppUpdater
  @ObservedObject private var controller: SettingsWindowController
  @State private var activeInitial: VPNProfile
  @State private var selectedH3CID: UUID
  @State private var h3cDrafts: [UUID: VPNProfile] = [:]
  @State private var h3cVerifications: [UUID: VPNProfile.ServerVerification] = [:]
  @State private var selectedOpenVPN: OpenVPNSelection
  @State private var openVPNNames: [OpenVPNSelection: String] = [:]
  @State private var reconnect: Bool
  @State private var lastFailure: AppMessage?
  @State private var lastDates: AppMessage?
  @State private var error: AppMessage?
  @State private var openVPNError: AppMessage?
  @StateObject private var probe = Engine()
  private let records: LocalConfig
  private let usesDefaultName: Bool
  private let initialFailure: AppMessage?
  private let initialDates: AppMessage?
  private let apply: (VPNProfile) -> Void
  private var readOnly: Bool { engine.active }

  init(
    engine: Engine, store: ProfileStore, openVPN: OpenVPN, authorization: TunnelAuthorization,
    updater: AppUpdater, controller: SettingsWindowController, records: LocalConfig = LocalConfig(),
    initial: VPNProfile, usesDefaultName: Bool = false, lastFailure: AppMessage? = nil,
    lastDates: AppMessage? = nil, apply: @escaping (VPNProfile) -> Void
  ) {
    self.engine = engine
    self.store = store
    self.openVPN = openVPN
    self.authorization = authorization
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
    _reconnect = State(initialValue: openVPN.reconnect)
    _lastFailure = State(initialValue: lastFailure)
    _lastDates = State(initialValue: lastDates)
    self.initialFailure = lastFailure
    self.initialDates = lastDates
    self.usesDefaultName = usesDefaultName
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

  private var hasChanges: Bool {
    !modifiedH3CIDs.isEmpty || !modifiedOpenVPNSelections.isEmpty || reconnect != openVPN.reconnect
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
              case .h3c:
                if readOnly { connectedNotice }
                h3c.disabled(readOnly)
              case .openVPN:
                if readOnly { connectedNotice }
                openVPNSettings.disabled(readOnly)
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
      openVPNError = nil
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

      if reconnect != openVPN.reconnect { openVPN.reconnect = reconnect }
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
    if authorization.mode == .daemon { return L("settings.authDaemonHint") }
    if authorization.daemonStatus == .installed || authorization.daemonStatus == .needsUpdate {
      return L("settings.authManualWithDaemonHint")
    }
    return L("settings.authManualHint")
  }

  @ViewBuilder private var general: some View {
    GroupBox {
      Grid(alignment: .leading, horizontalSpacing: 20, verticalSpacing: 12) {
        LanguagePicker()
        Divider()
        GridRow {
          Text(L("settings.defaultProtocol"))
          Picker(
            L("settings.defaultProtocol"),
            selection: Binding(
              get: { openVPN.defaultProtocol },
              set: { openVPN.setDefaultProtocol($0, applyNow: !readOnly) })
          ) {
            Text("H3C SSL").tag(DefaultVPNProtocol.h3c)
            Text("OpenVPN").tag(DefaultVPNProtocol.openvpn)
          }
          .pickerStyle(.segmented).labelsHidden().fixedSize()
        }
        Divider()
        GridRow {
          Text(L("settings.showDuration"))
          Toggle(L("settings.showDuration"), isOn: $showConnectionDuration)
            .toggleStyle(.switch).controlSize(.small).labelsHidden()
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
        selection: Binding(
          get: { authorization.mode },
          set: { authorization.selectMode($0) })
      ) {
        Text(L("settings.authManual")).tag(TunnelAuthorizationMode.manual)
        Text(L("settings.authDaemon")).tag(TunnelAuthorizationMode.daemon)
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
                if authorization.mode == .daemon {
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

  @ViewBuilder private var openVPNSettings: some View {
    let selectedItem: OpenVPNProfileItem? = {
      if case .imported(let id) = selectedOpenVPN {
        return openVPN.profiles.first(where: { $0.id == id })
      }
      return nil
    }()
    GroupBox {
      Grid(alignment: .leading, horizontalSpacing: 22, verticalSpacing: 11) {
        GridRow {
          Text(L("settings.profileSelect")).foregroundStyle(.secondary)
          Picker(L("settings.profileSelect"), selection: $selectedOpenVPN) {
            ForEach(openVPNSelections, id: \.self) { sel in
              Text(verbatim: openVPNDisplayName(for: sel)).tag(sel)
            }
          }.labelsHidden()
        }
        GridRow {
          Text(L("settings.name")).foregroundStyle(.secondary)
          TextField(L("settings.ovpnNamePlaceholder"), text: openVPNNameBinding)
        }
        Divider()
        if let item = selectedItem {
          GridRow {
            Text(L("settings.ovpnFile")).foregroundStyle(.secondary)
            Text(verbatim: item.fileName)
              .lineLimit(1).truncationMode(.middle).textSelection(.enabled)
          }
          GridRow {
            Text(L("settings.ovpnGateway")).foregroundStyle(.secondary)
            Text(verbatim: item.profile.remote).lineLimit(1).truncationMode(.middle).textSelection(
              .enabled)
          }
          GridRow {
            Text(L("settings.ovpnTransport")).foregroundStyle(.secondary)
            Text(verbatim: item.profile.transport)
          }
          GridRow {
            Text(L("settings.ovpnServers")).foregroundStyle(.secondary)
            Text(verbatim: String(item.profile.remoteCount))
          }
          GridRow {
            Text(L("settings.authentication")).foregroundStyle(.secondary)
            Text(
              item.profile.requiresCredentials
                ? L("settings.ovpnUser") : L("settings.ovpnCertificate"))
          }
        } else {
          GridRow {
            Text(L("settings.ovpnGateway")).foregroundStyle(.secondary)
            Text(verbatim: openVPN.manual.gateway.isEmpty ? "—" : openVPN.manual.gateway)
              .lineLimit(1).truncationMode(.middle)
          }
          GridRow {
            Text(L("settings.ovpnTransport")).foregroundStyle(.secondary)
            Text(openVPN.manual.tcp ? "TCP" : "UDP")
          }
          GridRow {
            Text(L("settings.authentication")).foregroundStyle(.secondary)
            Text(L("settings.ovpnUser"))
          }
        }
      }.frame(maxWidth: .infinity, alignment: .leading).padding(10)
    }
    if let openVPNError {
      CopyableErrorMessage(text: openVPNError.text).font(.callout).foregroundStyle(.red)
    }
    Text(selectedItem == nil ? L("ovpn.manualHint") : L("settings.ovpnRead")).font(.callout)
      .foregroundStyle(.secondary)
      .fixedSize(horizontal: false, vertical: true)
    GroupBox {
      Toggle(isOn: $reconnect) {
        Text(L("settings.ovpnReconnect")).frame(maxWidth: .infinity, alignment: .leading)
      }.toggleStyle(.switch).controlSize(.small).padding(10)
    }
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
          Text(L("settings.authentication"))
          Text(L("settings.passwordMethod")).foregroundStyle(.secondary)
        }
        GridRow {
          Text(L("settings.protocol"))
          Picker(L("settings.protocol"), selection: draftTLSBinding) {
            Text(L("settings.tlsMac")).tag(true)
            Text(L("settings.tlsRust")).tag(false)
          }.labelsHidden()
        }
        GridRow {
          Text(L("settings.disconnect"))
          Toggle(L("settings.reconnect"), isOn: draftReconnectBinding)
        }
      }.padding(10)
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
