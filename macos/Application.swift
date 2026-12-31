import AppKit
import Network
import SwiftUI

@main @MainActor
struct Desktop {
  private static func waitForEngine(_ engine: Engine, deadline: Date) {
    while engine.running && deadline.timeIntervalSinceNow > 0 {
      RunLoop.main.run(until: Date().addingTimeInterval(0.02))
    }
    if engine.running {
      engine.stop()
      exit(1)
    }
  }

  static func main() {
    if CommandLine.arguments.dropFirst().first == "--check-ovpn" {
      guard CommandLine.arguments.count == 3 else { exit(2) }
      let rawTmp = FileManager.default.temporaryDirectory.path
      let resolvedTmp: String
      if let real = realpath(rawTmp, nil) {
        resolvedTmp = String(cString: real)
        free(real)
      } else {
        resolvedTmp = rawTmp
      }
      let tempDir = URL(fileURLWithPath: resolvedTmp, isDirectory: true)
        .appendingPathComponent("inode-check-ovpn-\(UUID().uuidString)", isDirectory: true)
      defer { try? FileManager.default.removeItem(at: tempDir) }
      do {
        let vpn = OpenVPN(defaults: nil, profilesDirectory: tempDir)
        let candidate = try vpn.prepareImport(URL(fileURLWithPath: CommandLine.arguments[2]))
        let engine = Engine()
        engine.startOpenVPN(candidate.request, checkOnly: true)
        candidate.releaseRequest()
        let deadline = Date().addingTimeInterval(10)
        while engine.running && deadline.timeIntervalSinceNow > 0 {
          RunLoop.main.run(until: Date().addingTimeInterval(0.02))
        }
        guard engine.verified, !engine.running, !engine.problem else {
          engine.stop()
          print(engine.message)
          exit(1)
        }
        try vpn.commitImport(candidate)
        print("OVPN_OK")
      } catch {
        print(OpenVPN.message(for: error).text)
        exit(1)
      }
      return
    }
    // Exercise the same signed process and event path as the Verify button.
    // Never load user preferences, use the vault or create a network interface.
    if CommandLine.arguments.dropFirst().first == "--test-loopback" {
      let args = CommandLine.arguments
      guard args.count == 4 || (args.count == 5 && ["en", "zh-Hans"].contains(args[4])),
        let port = UInt16(args[2]), port > 0, let expected = VPNProfile.normalizedPin(args[3])
      else { exit(2) }
      let languages = LanguageStore.shared
      if args.count == 5 { languages.select(args[4]) }
      guard languages.language == (args.count == 5 ? args[4] : "en"),
        let catalog = languages.catalogs.first(where: { $0.id == languages.language }),
        let authenticated = catalog.strings["log.authenticated"],
        let verified = catalog.strings["log.verified"]
      else { exit(1) }
      var base = VPNProfile()
      base.gateway = "localhost:\(port)"
      base.username = "demo"
      base.reviewImportedGateway = true
      guard var profile = try? base.usingVerification(.system, originalPin: "") else { exit(1) }
      let password = UUID().uuidString
      guard let pending = FirstLogin(profile: profile, verify: true, freshInput: !password.isEmpty),
        FirstLogin(profile: profile, verify: true, freshInput: false) == nil
      else { exit(1) }
      let engine = Engine()
      let deadline = Date().addingTimeInterval(10)
      // The fixture supplies an independent expected digest, never read from
      // the handshake. Only an independently configured profile can switch modes.
      engine.checkCertificate(profile: profile)
      waitForEngine(engine, deadline: deadline)
      guard let review = engine.certificateReview, !engine.certificateChecked,
        review.dates != nil, let action = pending.action(for: profile, review: review), action,
        review.candidate(expected) == nil, expected == review.observed
      else { exit(1) }
      var candidate = profile
      candidate.pin = expected
      candidate.username = ""
      candidate.domain = ""
      // Changing the login identity or destination must invalidate the original action.
      for field in [\VPNProfile.username, \VPNProfile.domain, \VPNProfile.gateway] {
        var edited = profile
        edited[keyPath: field] = field == \VPNProfile.gateway ? "localhost" : "changed"
        guard pending.action(for: edited, review: review) == nil else { exit(1) }
      }
      let probe = Engine()
      probe.checkCertificate(profile: candidate)
      waitForEngine(probe, deadline: deadline)
      guard probe.certificateReview == nil, engine.certificateReview?.id == review.id,
        pending.action(for: profile, review: review) == action,
        probe.certificateVerified, !probe.problem, probe.certificateFingerprint == expected,
        probe.checkedTarget == CertificateReview.Target(candidate)
      else { exit(1) }
      profile.pin = expected
      engine.clearCheck()
      engine.start(profile: profile, password: password, verify: action)
      waitForEngine(engine, deadline: deadline)
      guard engine.verified, !engine.problem, engine.log.address == nil,
        engine.log.entries.contains(where: { $0.text == authenticated }),
        engine.log.entries.last?.text == verified
      else {
        engine.stop()
        exit(1)
      }
      print("VERIFIED \(languages.language)")
      return
    }
    if CommandLine.arguments.dropFirst().first == "--test-loopback-unverified" {
      let args = CommandLine.arguments
      guard args.count == 4, let port = UInt16(args[2]), port > 0,
        let expected = VPNProfile.normalizedPin(args[3])
      else { exit(2) }
      let languages = LanguageStore.shared
      guard let catalog = languages.catalogs.first(where: { $0.id == languages.language }),
        let disabledLog = catalog.strings["log.verificationDisabled"],
        let authenticated = catalog.strings["log.authenticated"],
        let verified = catalog.strings["log.verified"]
      else { exit(1) }
      var base = VPNProfile()
      base.gateway = "localhost:\(port)"
      base.username = "demo"
      base.reviewImportedGateway = true
      guard let profile = try? base.usingVerification(.disabled, originalPin: "") else { exit(1) }
      let engine = Engine()
      let deadline = Date().addingTimeInterval(10)
      engine.checkCertificate(profile: profile)
      waitForEngine(engine, deadline: deadline)
      guard engine.certificateCheck == .unverified, !engine.certificateVerified, !engine.problem,
        engine.certificateReview == nil,
        engine.status?.key == "engine.certificate.unverified",
        engine.certificateDates != nil, engine.certificateFingerprint == expected,
        engine.checkedTarget == CertificateReview.Target(profile.verificationTarget())
      else { exit(1) }
      engine.clearCheck()
      engine.start(profile: profile, password: UUID().uuidString, verify: true)
      waitForEngine(engine, deadline: deadline)
      guard engine.verified, !engine.problem, engine.log.address == nil,
        engine.log.entries.first?.text == disabledLog,
        engine.log.entries.contains(where: { $0.text == authenticated }),
        engine.log.entries.last?.text == verified
      else {
        engine.stop()
        exit(1)
      }
      print("VERIFIED_UNVERIFIED")
      return
    }
    if CommandLine.arguments.count == 2,
      let mode = CommandLine.arguments.last,
      ["--check-config", "--check-certificate"].contains(mode)
    {
      let store = ProfileStore()
      guard store.loadProblem == nil, let profile = store.profiles.first else {
        print(store.loadProblem ?? L("menu.noProfile"))
        exit(1)
      }
      print(
        L(
          "diagnostic.state", String(store.profiles.count),
          String(profile.serverVerification == .system)
        )
      )
      if mode == "--check-certificate" {
        let engine = Engine()
        engine.checkCertificate(profile: profile)
        let deadline = Date().addingTimeInterval(24)
        while engine.running && deadline.timeIntervalSinceNow > 0 {
          RunLoop.main.run(until: Date().addingTimeInterval(0.02))
        }
        if engine.running {
          engine.stop()
          print(L("menu.timeout"))
          exit(1)
        }
        if let dates = engine.certificateDates { print(dates) }
        if let digest = engine.certificateFingerprint { print(L("diagnostic.sha", digest)) }
        print(engine.message)
        if engine.certificateReview?.lifetimeRejected == true {
          print(L("cert.replaceTitle"))
        }
        guard engine.certificateChecked && !engine.problem else { exit(1) }
      }
      return
    }
    if CommandLine.arguments.dropFirst().first?.hasPrefix("--") == true { exit(2) }
    let app = NSApplication.shared
    let delegate = AppDelegate()
    app.setActivationPolicy(.regular)
    app.delegate = delegate
    withExtendedLifetime(delegate) { app.run() }
  }
}

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate, NSMenuDelegate {
  private var window: NSWindow!
  private var item: NSStatusItem!
  private var lastAutoHeight: CGFloat = 0
  private let engine = Engine()
  #if PREVIEW
    private let openVPN = OpenVPN(
      defaults: nil,
      profilesDirectory: URL(fileURLWithPath: "/private/tmp").appendingPathComponent(
        "inode-preview-ovpn-\(UUID().uuidString)", isDirectory: true))
    private let authorization = TunnelAuthorization(defaults: nil) { _ in (0, "NOT_INSTALLED") }
    private let launchAtLogin = LaunchAtLogin(backend: LaunchAtLogin.previewBackend)
    private let advanced = AdvancedSettings(defaults: nil)
  #else
    private let openVPN = OpenVPN()
    private let authorization = TunnelAuthorization()
    private let launchAtLogin = LaunchAtLogin()
    private let advanced = AdvancedSettings()
  #endif
  private let store = ProfileStore()
  private let keychain: KeychainAuthorization
  private let updater = AppUpdater()
  private let menuBridge = MenuBridge()
  private let statusMenu = NSMenu()
  private let pathMonitor = NWPathMonitor()
  private let pathQueue = DispatchQueue(label: "io.github.mozkoe.inode.path-monitor")
  private var quitting = false
  private var pendingWakeReconnect = false
  private var pendingUserSwitchReconnect = false
  private var deferredReconnectTask: Task<Void, Never>?

  override init() {
    #if PREVIEW
      self.keychain = KeychainAuthorization(defaults: nil)
    #else
      self.keychain = KeychainAuthorization(
        defaults: .standard,
        migrateFromExistingSavedPasswords: store.hasAnySavedPassword || openVPN.hasAnySavedPassword)
    #endif
    super.init()
  }

  func applicationDidFinishLaunching(_ notification: Notification) {
    #if PREVIEW
      if let lang = ProcessInfo.processInfo.environment["PREVIEW_LANG"], !lang.isEmpty {
        LanguageStore.shared.select(lang)
      }
    #endif
    makeMenus()
    LanguageStore.shared.didChange = { [weak self] in
      self?.makeMenus()
      self?.updateMenu()
    }
    engine.configureAutoReconnect(store: store, authorization: authorization, keychain: keychain)
    syncAdvancedSettings()
    advanced.changed = { [weak self] in self?.syncAdvancedSettings() }
    #if !PREVIEW
      engine.configureLogStore(LocalConfig())
      engine.onSessionOnline = { [weak self] in
        guard let self else { return }
        self.advanced.connectSound.play()
        if self.advanced.flushDNSOnStateChange { AdvancedSettings.flushDNSCache() }
      }
      engine.onSessionUnexpectedDrop = { [weak self] in
        self?.advanced.disconnectSound.play()
      }
      engine.onSessionDisconnected = { [weak self] in
        guard let self else { return }
        if self.advanced.flushDNSOnStateChange { AdvancedSettings.flushDNSCache() }
      }
    #endif
    let workspaceCenter = NSWorkspace.shared.notificationCenter
    workspaceCenter.addObserver(
      self, selector: #selector(systemWillSleep), name: NSWorkspace.willSleepNotification,
      object: nil)
    workspaceCenter.addObserver(
      self, selector: #selector(systemDidWake), name: NSWorkspace.didWakeNotification,
      object: nil)
    workspaceCenter.addObserver(
      self, selector: #selector(sessionDidResignActive),
      name: NSWorkspace.sessionDidResignActiveNotification, object: nil)
    workspaceCenter.addObserver(
      self, selector: #selector(sessionDidBecomeActive),
      name: NSWorkspace.sessionDidBecomeActiveNotification, object: nil)
    let distributedCenter = DistributedNotificationCenter.default()
    distributedCenter.addObserver(
      self, selector: #selector(screenDidLock), name: Notification.Name("com.apple.screenIsLocked"),
      object: nil)
    distributedCenter.addObserver(
      self, selector: #selector(screenDidUnlock),
      name: Notification.Name("com.apple.screenIsUnlocked"), object: nil)
    pathMonitor.pathUpdateHandler = { [weak self] path in
      let satisfied = path.status == .satisfied
      let interfaces = path.availableInterfaces
        .filter { !$0.name.hasPrefix("utun") }
        .map(\.name)
        .sorted()
        .joined(separator: ",")
      let signature = "\(satisfied)|\(interfaces)"
      Task { @MainActor [weak self] in
        self?.engine.handleNetworkPath(satisfied: satisfied, signature: signature)
      }
    }
    pathMonitor.start(queue: pathQueue)
    let content = NSHostingView(
      rootView: ClientView(
        engine: engine, store: store, openVPN: openVPN, authorization: authorization,
        keychain: keychain, launchAtLogin: launchAtLogin, advanced: advanced, updater: updater,
        menuBridge: menuBridge))
    content.safeAreaRegions = []
    let minSize = NSSize(width: 360, height: 300)
    let initialHeight: CGFloat = openVPN.protocolTabOrder.count > 1 ? 498 : 458
    let initialSize = NSSize(width: 360, height: initialHeight)
    window = NSWindow(
      contentRect: NSRect(origin: .zero, size: initialSize),
      styleMask: [.titled, .closable, .miniaturizable, .resizable, .fullSizeContentView],
      backing: .buffered, defer: false)
    window.title = "iNodeClientRust"
    window.titlebarAppearsTransparent = true
    window.titleVisibility = .hidden
    window.isReleasedWhenClosed = false
    window.isMovableByWindowBackground = true
    window.appearance = NSAppearance(named: .aqua)
    window.collectionBehavior.insert(.fullScreenPrimary)
    window.contentView = content
    window.contentMinSize = minSize
    window.setContentSize(initialSize)
    lastAutoHeight = initialHeight
    window.center()
    engine.changed = { [weak self] in self?.updateMenu() }
    openVPN.changed = { [weak self] in self?.updateMenu() }
    store.changed = { [weak self] in self?.updateMenu() }
    menuBridge.onStateChanged = { [weak self] in self?.updateMenu() }
    menuBridge.onBringToFront = { [weak self] in self?.showWindow() }
    menuBridge.onPreferredHeightChanged = { [weak self] height in
      self?.adjustWindowHeight(to: height)
    }
    updateMenu()
    #if PREVIEW
      window.orderFrontRegardless()
      DispatchQueue.main.asyncAfter(deadline: .now() + 0.45) {
        let rect = content.bounds
        guard let bmp = content.bitmapImageRepForCachingDisplay(in: rect) else { exit(2) }
        content.cacheDisplay(in: rect, to: bmp)
        let out = ProcessInfo.processInfo.environment["PREVIEW_OUT"] ?? "target/preview.png"
        try? bmp.representation(using: .png, properties: [:])?.write(
          to: URL(fileURLWithPath: out))
        NSApp.terminate(nil)
      }
    #else
      showWindow()
    #endif
  }

  private func makeMenus() {
    let main = NSMenu()
    let appMenu = NSMenu()
    main.addItem(withTitle: "", action: nil, keyEquivalent: "").submenu = appMenu
    appMenu.addItem(
      withTitle: L("menu.about"),
      action: #selector(showAbout), keyEquivalent: ""
    ).target = self
    appMenu.addItem(
      withTitle: L("menu.checkUpdates"),
      action: #selector(checkUpdates), keyEquivalent: ""
    ).target = self
    appMenu.addItem(
      withTitle: L("client.settings") + "…", action: #selector(showSettings),
      keyEquivalent: ","
    ).target = self
    appMenu.addItem(.separator())
    appMenu.addItem(
      withTitle: L("menu.hide"), action: #selector(NSApplication.hide(_:)), keyEquivalent: "h"
    )
    appMenu.addItem(
      withTitle: L("menu.quit"), action: #selector(NSApplication.terminate(_:)),
      keyEquivalent: "q")
    let edit = NSMenu(title: L("menu.edit"))
    main.addItem(withTitle: "", action: nil, keyEquivalent: "").submenu = edit
    for (title, action, key) in [
      (L("menu.undo"), "undo:", "z"), (L("menu.cut"), "cut:", "x"), (L("menu.copy"), "copy:", "c"),
      (L("menu.paste"), "paste:", "v"),
      (L("menu.all"), "selectAll:", "a"),
    ] {
      edit.addItem(withTitle: title, action: Selector(action), keyEquivalent: key)
    }
    let windows = NSMenu(title: L("menu.window"))
    main.addItem(withTitle: "", action: nil, keyEquivalent: "").submenu = windows
    windows.addItem(
      withTitle: L("menu.close"), action: #selector(NSWindow.performClose(_:)), keyEquivalent: "w")
    windows.addItem(withTitle: L("menu.show"), action: #selector(showWindow), keyEquivalent: "1")
      .target =
      self
    NSApp.mainMenu = main

    if item == nil {
      item = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
      statusMenu.autoenablesItems = false
      statusMenu.delegate = self
      item.menu = statusMenu
    }
    populateQuickMenu(statusMenu, includeQuit: true, useColoredHeader: true)
  }

  private var statusTitle: String {
    (openVPN.selected ? "OpenVPN" : "H3C SSL") + " · " + engine.label
  }

  private var isStatusGreen: Bool {
    engine.online
  }

  private var currentProfileDisplayName: String {
    let raw: String
    if openVPN.selected {
      raw = openVPN.activeTitle
    } else if !menuBridge.activeH3CProfileName.isEmpty {
      raw = menuBridge.activeH3CProfileName
    } else {
      raw = store.profiles.first?.name ?? L("profile.name")
    }
    return Self.truncatedMenuText(raw, limit: 24)
  }

  private static func truncatedMenuText(_ text: String, limit: Int) -> String {
    guard text.count > limit else { return text }
    return String(text.prefix(max(1, limit - 1))) + "…"
  }

  private func populateQuickMenu(
    _ menu: NSMenu, includeQuit: Bool, useColoredHeader: Bool
  ) {
    menu.removeAllItems()
    menu.autoenablesItems = false

    let headerTitle = statusTitle
    let headerItem = NSMenuItem(title: headerTitle, action: nil, keyEquivalent: "")
    headerItem.isEnabled = false
    if useColoredHeader {
      headerItem.view = MenuStatusHeaderView(title: headerTitle, activeGreen: isStatusGreen)
    }
    menu.addItem(headerItem)
    menu.addItem(.separator())

    let actionItem: NSMenuItem
    if engine.active {
      let disconnectTitle =
        engine.online ? L("menu.disconnect") : L("client.cancelConnect")
      actionItem = NSMenuItem(
        title: disconnectTitle, action: #selector(disconnect), keyEquivalent: "")
      actionItem.isEnabled = engine.state != "STOPPING"
    } else {
      let connectTitle =
        menuBridge.hasConnectedOnce ? L("menu.continueConnect") : L("menu.connect")
      actionItem = NSMenuItem(
        title: connectTitle, action: #selector(quickConnect), keyEquivalent: "")
      actionItem.isEnabled = true
    }
    actionItem.target = self
    menu.addItem(actionItem)

    let enabledProtocols = openVPN.enabledProtocols
    let profileItem = NSMenuItem(
      title: L("menu.profile", currentProfileDisplayName), action: nil, keyEquivalent: "")
    profileItem.isEnabled = !engine.active
    let profileMenu = NSMenu()
    profileMenu.autoenablesItems = false
    let showSections = enabledProtocols.count > 1
    for (index, proto) in enabledProtocols.enumerated() {
      if showSections {
        if index > 0 { profileMenu.addItem(.separator()) }
        let categoryItem = NSMenuItem(title: proto.title, action: nil, keyEquivalent: "")
        categoryItem.isEnabled = false
        profileMenu.addItem(categoryItem)
      }
      switch proto {
      case .h3c:
        if store.profiles.isEmpty {
          let entry = NSMenuItem(
            title: Self.truncatedMenuText(L("profile.name"), limit: 36),
            action: #selector(switchH3CProfileFromMenu(_:)), keyEquivalent: "")
          entry.target = self
          entry.representedObject = nil
          entry.state = !openVPN.selected ? .on : .off
          entry.isEnabled = !engine.active
          profileMenu.addItem(entry)
        } else {
          for p in store.profiles {
            let entry = NSMenuItem(
              title: Self.truncatedMenuText(p.name, limit: 36),
              action: #selector(switchH3CProfileFromMenu(_:)), keyEquivalent: "")
            entry.target = self
            entry.representedObject = p.id
            entry.state = (!openVPN.selected && p.id == menuBridge.activeH3CProfileID) ? .on : .off
            entry.isEnabled = !engine.active
            profileMenu.addItem(entry)
          }
        }
      case .openvpn:
        let manualEntry = NSMenuItem(
          title: Self.truncatedMenuText(openVPN.manualTitle, limit: 36),
          action: #selector(switchOpenVPNProfileFromMenu(_:)), keyEquivalent: "")
        manualEntry.target = self
        manualEntry.representedObject = nil
        manualEntry.state = (openVPN.selected && openVPN.useManual) ? .on : .off
        manualEntry.isEnabled = !engine.active
        profileMenu.addItem(manualEntry)
        for item in openVPN.profiles {
          let entry = NSMenuItem(
            title: Self.truncatedMenuText(item.name, limit: 36),
            action: #selector(switchOpenVPNProfileFromMenu(_:)), keyEquivalent: "")
          entry.target = self
          entry.representedObject = item.id
          entry.state =
            (openVPN.selected && !openVPN.useManual && openVPN.selectedProfileID == item.id)
            ? .on : .off
          entry.isEnabled = !engine.active
          profileMenu.addItem(entry)
        }
      }
    }
    profileItem.submenu = profileMenu
    menu.addItem(profileItem)

    menu.addItem(.separator())

    let settingsItem = NSMenuItem(
      title: L("client.settings") + "…", action: #selector(showSettings),
      keyEquivalent: includeQuit ? "," : "")
    settingsItem.target = self
    menu.addItem(settingsItem)

    if includeQuit {
      menu.addItem(
        withTitle: L("menu.quit"), action: #selector(NSApplication.terminate(_:)),
        keyEquivalent: "q")
    }
  }

  private func updateMenu() {
    let online = engine.online
    let active = engine.active
    let title = statusTitle
    let symbol =
      online ? "checkmark.shield.fill" : (active ? "arrow.triangle.2.circlepath" : "lock.shield")
    let config = NSImage.SymbolConfiguration(pointSize: 17, weight: .regular)
    let image = NSImage(systemSymbolName: symbol, accessibilityDescription: title)?
      .withSymbolConfiguration(config)
    image?.isTemplate = true
    item.button?.image = image
    item.button?.appearsDisabled = !active
    item.button?.toolTip = title
  }

  func menuNeedsUpdate(_ menu: NSMenu) {
    guard menu === statusMenu else { return }
    populateQuickMenu(menu, includeQuit: true, useColoredHeader: true)
  }

  func applicationDockMenu(_ sender: NSApplication) -> NSMenu? {
    let dockMenu = NSMenu()
    populateQuickMenu(dockMenu, includeQuit: false, useColoredHeader: false)
    return dockMenu
  }

  @objc private func quickConnect() {
    menuBridge.connectFromMenu?()
  }

  @objc private func switchH3CProfileFromMenu(_ sender: NSMenuItem) {
    let id = sender.representedObject as? UUID
    menuBridge.selectH3CProfileFromMenu?(id)
  }

  @objc private func switchOpenVPNProfileFromMenu(_ sender: NSMenuItem) {
    let id = sender.representedObject as? UUID
    menuBridge.selectOpenVPNProfileFromMenu?(id)
  }
  private func adjustWindowHeight(to rawHeight: CGFloat) {
    guard let window, !window.styleMask.contains(.fullScreen) else { return }
    let targetHeight = round(min(max(rawHeight, 300), 680))
    let currentContentHeight = window.contentRect(forFrameRect: window.frame).height
    let userResized = lastAutoHeight > 0 && abs(currentContentHeight - lastAutoHeight) > 14
    guard !userResized else { return }
    guard abs(currentContentHeight - targetHeight) >= 2 else {
      lastAutoHeight = targetHeight
      return
    }
    var frame = window.frame
    let targetFrame = window.frameRect(
      forContentRect: NSRect(
        x: 0, y: 0, width: window.contentRect(forFrameRect: frame).width, height: targetHeight))
    frame.origin.y += frame.height - targetFrame.height
    frame.size.height = targetFrame.height
    if let visible = (window.screen ?? NSScreen.main)?.visibleFrame {
      frame.origin.y = max(visible.minY, min(frame.origin.y, visible.maxY - frame.height))
    }
    lastAutoHeight = targetHeight
    window.setFrame(frame, display: true, animate: false)
  }

  private func syncAdvancedSettings() {
    engine.reconnectOnNetworkChange = advanced.reconnectOnNetworkChange
    engine.reconnectOnWake = advanced.reconnectOnWake
  }

  private func scheduleLifecycleReconnect() {
    deferredReconnectTask?.cancel()
    deferredReconnectTask = Task { [weak self] in
      // Give macOS networking and any in-flight sleep disconnect a brief moment to settle.
      try? await Task.sleep(nanoseconds: 1_000_000_000)
      let deadline = Date().addingTimeInterval(10)
      while !Task.isCancelled, let self,
        (!self.engine.isNetworkSatisfied || self.engine.active), Date() < deadline
      {
        try? await Task.sleep(nanoseconds: 300_000_000)
      }
      guard !Task.isCancelled, let self, !self.engine.active else { return }
      self.menuBridge.autoReconnectFromLifecycle?()
    }
  }

  @objc private func systemWillSleep() {
    deferredReconnectTask?.cancel()
    deferredReconnectTask = nil
    if advanced.disconnectOnSleep && engine.active {
      pendingWakeReconnect = advanced.reconnectOnWake
      engine.stop()
    } else {
      pendingWakeReconnect = false
    }
    engine.handleWillSleep()
  }

  @objc private func systemDidWake() {
    engine.handleDidWake()
    if pendingWakeReconnect {
      pendingWakeReconnect = false
      if advanced.reconnectOnWake {
        scheduleLifecycleReconnect()
      }
    }
  }

  @objc private func sessionDidResignActive() {
    deferredReconnectTask?.cancel()
    deferredReconnectTask = nil
    if advanced.disconnectOnUserSwitch && engine.active {
      pendingUserSwitchReconnect = advanced.reconnectOnUserSwitch
      engine.stop()
    } else {
      pendingUserSwitchReconnect = false
    }
  }

  @objc private func sessionDidBecomeActive() {
    if pendingUserSwitchReconnect {
      pendingUserSwitchReconnect = false
      if advanced.reconnectOnUserSwitch {
        scheduleLifecycleReconnect()
      }
    }
  }
  @objc private func screenDidLock() { engine.handleScreenLock(true) }
  @objc private func screenDidUnlock() { engine.handleScreenLock(false) }
  @objc private func showWindow() {
    NSApp.activate(ignoringOtherApps: true)
    window.makeKeyAndOrderFront(nil)
  }
  @objc private func showAbout() {
    showWindow()
    NotificationCenter.default.post(name: .vpnShowAbout, object: nil)
  }
  @objc private func checkUpdates() {
    showWindow()
    NotificationCenter.default.post(name: .vpnCheckUpdates, object: nil)
  }
  @objc private func showSettings() {
    showWindow()
    NotificationCenter.default.post(name: .vpnShowSettings, object: nil)
  }
  @objc private func disconnect() { engine.stop() }
  func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { false }
  func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool
  {
    NSApp.activate(ignoringOtherApps: true)
    if let settingsWin = SettingsWindowController.activeWindow,
      settingsWin.isVisible && !settingsWin.isMiniaturized
    {
      window.orderFront(nil)
      settingsWin.order(.above, relativeTo: window.windowNumber)
      settingsWin.makeKeyAndOrderFront(nil)
      DispatchQueue.main.async { [weak self, weak settingsWin] in
        guard let self, let settingsWin, settingsWin.isVisible, !settingsWin.isMiniaturized
        else { return }
        settingsWin.order(.above, relativeTo: self.window.windowNumber)
        settingsWin.makeKeyAndOrderFront(nil)
      }
      return false
    }
    showWindow()
    return false
  }
  func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
    if authorization.busy {
      authorization.onIdle = { sender.reply(toApplicationShouldTerminate: true) }
      return .terminateLater
    }
    guard engine.running else {
      engine.cancelAutoReconnect()
      return .terminateNow
    }
    if !quitting {
      quitting = true
      engine.onFinish = { sender.reply(toApplicationShouldTerminate: true) }
      engine.stop()
    }
    return .terminateLater
  }
}

/// Renders the non-interactive menu bar status row with guaranteed green/gray text color
/// (AppKit overrides custom foregroundColor in `attributedTitle` on disabled menu items).
@MainActor
private final class MenuStatusHeaderView: NSView {
  private static let activeGreenColor = NSColor(name: nil) { appearance in
    let match = appearance.bestMatch(from: [.darkAqua, .aqua])
    return match == .darkAqua
      ? NSColor(red: 0.25, green: 0.85, blue: 0.45, alpha: 1)
      : NSColor(red: 0.05, green: 0.54, blue: 0.24, alpha: 1)
  }

  init(title: String, activeGreen: Bool) {
    let label = NSTextField(labelWithString: title)
    label.font =
      activeGreen
      ? NSFont.systemFont(ofSize: 13, weight: .medium)
      : NSFont.menuFont(ofSize: 13)
    label.textColor = activeGreen ? Self.activeGreenColor : .secondaryLabelColor
    label.lineBreakMode = .byTruncatingTail
    label.sizeToFit()
    let horizontalInset: CGFloat = 14
    let verticalInset: CGFloat = 3
    let width = max(200, ceil(label.frame.width) + horizontalInset * 2)
    let height = max(22, ceil(label.frame.height) + verticalInset * 2)
    super.init(frame: NSRect(x: 0, y: 0, width: width, height: height))
    autoresizingMask = [.width]
    label.frame = NSRect(
      x: horizontalInset,
      y: floor((height - label.frame.height) / 2),
      width: width - horizontalInset * 2,
      height: label.frame.height)
    label.autoresizingMask = [.width]
    addSubview(label)
  }

  @available(*, unavailable)
  required init?(coder: NSCoder) { fatalError() }
}
