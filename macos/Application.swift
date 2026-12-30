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
      do {
        let vpn = OpenVPN(defaults: nil)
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
final class AppDelegate: NSObject, NSApplicationDelegate {
  private var window: NSWindow!
  private var item: NSStatusItem!
  private let engine = Engine()
  #if PREVIEW
    private let openVPN = OpenVPN(defaults: nil)
    private let authorization = TunnelAuthorization(defaults: nil) { _ in (0, "NOT_INSTALLED") }
  #else
    private let openVPN = OpenVPN()
    private let authorization = TunnelAuthorization()
  #endif
  private let store = ProfileStore()
  private let updater = AppUpdater()
  private let stateItem = NSMenuItem()
  private let stopItem = NSMenuItem(
    title: L("menu.disconnect"), action: #selector(disconnect), keyEquivalent: "")
  private let pathMonitor = NWPathMonitor()
  private let pathQueue = DispatchQueue(label: "io.github.mozkoe.inode.path-monitor")
  private var quitting = false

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
    engine.configureAutoReconnect(store: store, authorization: authorization)
    #if !PREVIEW
      engine.configureLogStore(LocalConfig())
    #endif
    let workspaceCenter = NSWorkspace.shared.notificationCenter
    workspaceCenter.addObserver(
      self, selector: #selector(systemWillSleep), name: NSWorkspace.willSleepNotification,
      object: nil)
    workspaceCenter.addObserver(
      self, selector: #selector(systemDidWake), name: NSWorkspace.didWakeNotification,
      object: nil)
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
        updater: updater))
    content.safeAreaRegions = []
    let minSize = NSSize(width: 440, height: 532)
    window = NSWindow(
      contentRect: NSRect(origin: .zero, size: minSize),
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
    window.setContentSize(minSize)
    window.center()
    engine.changed = { [weak self] in self?.updateMenu() }
    openVPN.changed = { [weak self] in self?.updateMenu() }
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

    if item == nil { item = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength) }
    stateItem.menu?.removeItem(stateItem)
    stopItem.menu?.removeItem(stopItem)
    stopItem.title = L("menu.disconnect")
    let menu = NSMenu()
    menu.autoenablesItems = false
    stateItem.isEnabled = false
    menu.addItem(stateItem)
    menu.addItem(.separator())
    menu.addItem(withTitle: L("menu.open"), action: #selector(showWindow), keyEquivalent: "")
      .target =
      self
    stopItem.target = self
    menu.addItem(stopItem)
    menu.addItem(.separator())
    menu.addItem(
      withTitle: L("menu.quit"), action: #selector(NSApplication.terminate(_:)),
      keyEquivalent: "q")
    item.menu = menu
  }
  private func updateMenu() {
    let online = engine.online
    let active = engine.active
    let title = (openVPN.selected ? "OpenVPN" : "H3C SSL") + " · " + engine.label
    let symbol =
      online ? "checkmark.shield.fill" : (active ? "arrow.triangle.2.circlepath" : "lock.shield")
    let config = NSImage.SymbolConfiguration(pointSize: 17, weight: .regular)
    let image = NSImage(systemSymbolName: symbol, accessibilityDescription: title)?
      .withSymbolConfiguration(config)
    image?.isTemplate = true
    item.button?.image = image
    item.button?.toolTip = title
    stateItem.title = title
    stopItem.isEnabled = active && engine.state != "STOPPING"
  }
  @objc private func systemWillSleep() { engine.handleWillSleep() }
  @objc private func systemDidWake() { engine.handleDidWake() }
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
