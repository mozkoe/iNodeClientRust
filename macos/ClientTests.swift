#if PROFILE_TEST
  import Foundation

  @MainActor
  enum ClientTests {
    static func run() async throws {
      let suite = "io.github.mozkoe.tests." + UUID().uuidString
      let preferences = UserDefaults(suiteName: suite)!
      defer { preferences.removePersistentDomain(forName: suite) }
      try language(preferences)
      try await tunnelAuthorization(preferences)
      try await autoReconnect()
      try await appUpdater()
      firstLogin()
      try gatewayApprovals()
      try OVPNProfileTests.run()
      try ManualOpenVPNTests.run()
    }

    static func language(_ preferences: UserDefaults) throws {
      let dir = URL(fileURLWithPath: "macos/Locales")
      let store = LanguageStore(directory: dir, defaults: preferences)
      var changed = 0
      store.didChange = { changed += 1 }
      precondition(store.language == "en")
      store.select("zh-Hans")
      store.select("zh-Hans")
      store.select("../en")
      precondition(changed == 1 && store.language == "zh-Hans")
      let restored = LanguageStore(directory: dir, defaults: preferences)
      precondition(restored.language == "zh-Hans")
      preferences.set("not-installed", forKey: "InterfaceLanguage")
      precondition(LanguageStore(directory: dir, defaults: preferences).language == "en")
      precondition(store.string("about.version", ["🔒 {1}", "20602"]).contains("🔒 {1}"))
      let shared = LanguageStore.shared
      precondition(shared.language == "en")
      shared.select("zh-Hans")
      defer { shared.select("en") }
      var profile = VPNProfile()
      profile.name = "用户自定义 {1}"
      profile.gateway = "vpn.example.org:443"
      let previous = profile
      let engine = Engine()
      let dates = AppMessage("engine.certificate.validity", "2026-01-01", "2026-12-31")
      let keychain = AppMessage("profile.keychainAccess", "-123")
      engine.notice(Engine.errors["CERT_LIFETIME"], error: true)
      let original = engine.message
      var log = ConnectionLog(username: "demo")
      ["AUTHENTICATING", "HANDSHAKE", "VPN_IPV4 192.0.2.1", "ONLINE"].forEach { log.receive($0) }
      for catalog in shared.catalogs {
        shared.select(catalog.id)
        precondition(engine.message == catalog.strings["engine.error.certificateLifetime"])
        precondition(engine.log.entries.last?.text == engine.message)
        precondition(engine.label == catalog.strings["engine.label.idle"])
        precondition(log.entries[2].text == catalog.strings["log.authenticated"])
        precondition(log.entries[1].text.contains("[d***]"))
        precondition(log.entries.last!.text.contains("192.0.2.1"))
        precondition(dates.text.contains("2026-01-01") && keychain.text.contains("-123"))
        precondition(profile == previous && VPNProfile().name == catalog.strings["profile.name"])
      }
      shared.select("en")
      precondition(engine.message != original && dates.text.contains(" to "))
      shared.select("zh-Hans")
      precondition(engine.message == original && dates.text.contains(" 至 "))
      print(
        "Language fallback, persistence, argument safety and live log/error translation passed.")
    }

    static func gatewayApprovals() throws {
      var p = VPNProfile()
      p.gateway = "vpn.example.org:443"
      p.username = "demo"
      p = try p.usingVerification(.system, originalPin: "")
      let first = String(repeating: "ab", count: 32)
      let second = String(repeating: "cd", count: 32)
      let seen = GatewayFingerprint(sha256: first, systemVerified: false)
      let good = GatewayFingerprint(sha256: first, systemVerified: true)
      let target = CertificateReview.Target(p)
      let attempt = FirstLogin(profile: p, verify: false)
      func approval(
        _ digest: String?, prior: GatewayFingerprint?, fresh: Bool,
        checked: Bool = true
      ) -> GatewayApproval? {
        GatewayApproval(
          attempt: attempt, profile: p, checkedTarget: checked ? target : nil,
          digest: digest, dates: nil, previous: prior, freshInput: fresh)
      }
      precondition(approval(nil, prior: nil, fresh: true) == nil)
      precondition(approval("abc", prior: nil, fresh: true) == nil)
      precondition(approval(first, prior: good, fresh: true, checked: false) == nil)
      let initial = approval(first, prior: nil, fresh: true)!
      precondition(initial.needsConfirmation && initial.resume && !initial.changed)
      let saved = approval(first, prior: good, fresh: false)!
      precondition(!saved.needsConfirmation && saved.resume && saved.current == good)
      let observed = approval(first, prior: seen, fresh: false)!
      precondition(observed.needsConfirmation && !observed.resume)
      let changed = approval(second, prior: good, fresh: true)!
      precondition(changed.needsConfirmation && !changed.resume && changed.changed)
      precondition(!initial.matches(profile: p, checkedTarget: target, digest: second))
      precondition(!initial.matches(profile: p, checkedTarget: nil, digest: first))
      let rejected = CertificateReview(
        target: target, observed: first, dates: nil, failure: Engine.errors["TRUST"]!)
      precondition(rejected.candidate(first) == nil)
      let late = CertificateReview(
        target: target, observed: first, dates: nil,
        failure: AppMessage("engine.error.certificateLifetimeLater"))
      precondition(late.lifetimeRejected && late.candidate(first) == nil)
      let engine = Engine()
      engine.start(
        profile: p, password: UUID().uuidString, verify: false, confirmedSystemLeaf: first)
      precondition(!engine.running && engine.problem && engine.status?.key == "cert.unconfirmed")
      p.username = "changed"
      precondition(approval(first, prior: nil, fresh: true) == nil)
      precondition(!initial.matches(profile: p, checkedTarget: target, digest: first))
      p.username = "demo"
      p.pin = second
      precondition(approval(first, prior: good, fresh: true) == nil)
      let disabled = try p.usingVerification(.disabled, originalPin: p.pin)
      precondition(FirstLogin(profile: disabled, verify: false, freshInput: true) == nil)
      precondition(
        GatewayApproval(
          attempt: FirstLogin(profile: disabled, verify: false), profile: disabled,
          checkedTarget: CertificateReview.Target(disabled), digest: first, dates: nil,
          previous: good, freshInput: true) == nil)
      let disabledEngine = Engine()
      disabledEngine.start(
        profile: disabled, password: UUID().uuidString, verify: false, confirmedSystemLeaf: first)
      precondition(
        !disabledEngine.running && disabledEngine.problem
          && disabledEngine.status?.key == "cert.unconfirmed")
      print("Gateway approval, diagnostic isolation, re-entry and rotation tests passed.")
    }

    static func firstLogin() {
      var p = VPNProfile()
      p.gateway = "vpn.example.org:443"
      p.username = "café"
      p.domain = "example"
      p = try! p.usingVerification(.system, originalPin: "")
      let leaf = String(repeating: "12", count: 32)
      let review = CertificateReview(
        target: .init(p), observed: leaf, dates: nil, failure: Engine.errors["TRUST"]!)
      let longLived = CertificateReview(
        target: .init(p), observed: leaf, dates: nil,
        failure: Engine.errors["CERT_LIFETIME"]!)
      precondition(review.verification == .system && longLived.verification == .system)
      precondition(
        longLived.diagnostics.contains(p.gateway) && longLived.diagnostics.contains(leaf))
      precondition(!longLived.diagnostics.contains(p.username))
      precondition(longLived.lifetimeRejected && longLived.candidate(leaf) == nil)
      precondition(
        longLived.verifiedPin(input: leaf, checked: true, returned: leaf, current: p) == nil)
      func checkDismiss(_ login: FirstLogin?, _ current: VPNProfile, retaining: Bool) {
        let draft = UUID().uuidString
        var password = draft
        var edited = true
        var pending = login
        FirstLogin.cancel(&pending, profile: current, password: &password, edited: &edited)
        precondition(pending == nil && edited == retaining)
        precondition(password == (retaining ? draft : ""))
      }
      p.savePassword = true
      for verify in [true, false] {
        let action = FirstLogin(profile: p, verify: verify, freshInput: true)!
        precondition(action.action(for: p, review: review) == verify)
        precondition(FirstLogin(profile: p, verify: verify, freshInput: false) == nil)
        checkDismiss(action, p, retaining: true)
        var optedOut = p
        optedOut.savePassword = false
        checkDismiss(action, optedOut, retaining: false)
        optedOut = p
        optedOut.saveUsername = false
        checkDismiss(action, optedOut, retaining: false)
        for change in [
          { (p: inout VPNProfile) in p.id = UUID() }, { $0.pin = leaf }, { $0.domain = "" },
          { $0.username = "cafe\u{301}" }, { $0.gateway = "vpn.example.org:8443" },
          { $0.tls12Only.toggle() },
        ] {
          var edited = p
          change(&edited)
          precondition(action.action(for: edited, review: review) == nil)
          checkDismiss(action, edited, retaining: false)
        }
      }
      p.pin = leaf
      let pinned = CertificateReview(
        target: .init(p), observed: leaf, dates: nil, failure: Engine.errors["TRUST"]!)
      precondition(pinned.verification == .pinned)
      checkDismiss(nil, p, retaining: true)
      precondition(FirstLogin(profile: p, verify: false, freshInput: true) == nil)
      print("First-login action and credential boundaries passed.")
    }

    static func tunnelAuthorization(_ preferences: UserDefaults) async throws {
      // Fresh install defaults to unset authorization preference and minimal Keychain access.
      let keychain = KeychainAuthorization(defaults: preferences)
      precondition(!keychain.isAuthorized)
      keychain.authorize()
      precondition(keychain.isAuthorized && KeychainAuthorization(defaults: preferences).isAuthorized)
      keychain.revoke()
      precondition(!keychain.isAuthorized && !KeychainAuthorization(defaults: preferences).isAuthorized)
      // Explicit opt-out must stay off even if saved passwords exist.
      precondition(
        !KeychainAuthorization(defaults: preferences, migrateFromExistingSavedPasswords: true)
          .isAuthorized)
      keychain.authorize()

      // Upgrading from an earlier version with existing saved passwords preserves Keychain opt-in.
      let upgradeKeychainSuite = "io.github.mozkoe.keychain.upgrade." + UUID().uuidString
      let upgradeKeychainPrefs = UserDefaults(suiteName: upgradeKeychainSuite)!
      defer { upgradeKeychainPrefs.removePersistentDomain(forName: upgradeKeychainSuite) }
      let migratedKeychain = KeychainAuthorization(
        defaults: upgradeKeychainPrefs, migrateFromExistingSavedPasswords: true)
      precondition(
        migratedKeychain.isAuthorized
          && KeychainAuthorization(defaults: upgradeKeychainPrefs).isAuthorized)

      let auth = TunnelAuthorization(defaults: preferences, serviceVersion: "1.0.0") { command in
        switch command {
        case .status: return (0, "NOT_INSTALLED\nTARGET_VERSION 1.0.0\nTARGET_HASH 2222bbbb")
        case .install: return (0, "INSTALLED")
        case .uninstall: return (0, "NOT_INSTALLED")
        }
      }
      precondition(
        auth.mode == nil && auth.needsModeChoice && !auth.hasChosenMode && !auth.useDaemon
          && auth.daemonStatus == .checking)
      precondition(!auth.showingUpdatePrompt)
      auth.refreshStatus()
      while auth.daemonStatus == .checking { try await Task.sleep(nanoseconds: 10_000_000) }
      // Never prompt for daemon install on startup when not installed.
      precondition(
        auth.daemonStatus == .notInstalled && !auth.showingUpdatePrompt
          && auth.targetVersionText == "1.0.0")

      // Outdated installed helper with an independent service version triggers an explicit update prompt.
      let updateSuite = "io.github.mozkoe.tests." + UUID().uuidString
      let updatePrefs = UserDefaults(suiteName: updateSuite)!
      defer { updatePrefs.removePersistentDomain(forName: updateSuite) }
      let outdated = TunnelAuthorization(defaults: updatePrefs, serviceVersion: "1.0.0") { _ in
        (
          0,
          "NEEDS_UPDATE\nINSTALLED_VERSION 0.2.11\nTARGET_VERSION 1.0.0\nINSTALLED_HASH 1111aaaa\nTARGET_HASH 2222bbbb"
        )
      }
      outdated.refreshStatus()
      while outdated.daemonStatus == .checking { try await Task.sleep(nanoseconds: 10_000_000) }
      precondition(
        outdated.daemonStatus == .needsUpdate && outdated.hasServiceUpdate
          && outdated.showingUpdatePrompt && outdated.installedVersionText == "0.2.11"
          && outdated.targetVersionText == "1.0.0")
      outdated.dismissUpdatePrompt()
      precondition(!outdated.showingUpdatePrompt)

      // Dismissing the same mismatch suppresses repeat alerts on relaunch, while a newer service version alerts again.
      let relaunchedSame = TunnelAuthorization(defaults: updatePrefs, serviceVersion: "1.0.0") {
        _ in
        (
          0,
          "NEEDS_UPDATE\nINSTALLED_VERSION 0.2.11\nTARGET_VERSION 1.0.0\nINSTALLED_HASH 1111aaaa\nTARGET_HASH 2222bbbb"
        )
      }
      relaunchedSame.refreshStatus()
      while relaunchedSame.daemonStatus == .checking {
        try await Task.sleep(nanoseconds: 10_000_000)
      }
      precondition(relaunchedSame.hasServiceUpdate && !relaunchedSame.showingUpdatePrompt)

      let relaunchedNewer = TunnelAuthorization(defaults: updatePrefs, serviceVersion: "1.1.0") {
        _ in
        (
          0,
          "NEEDS_UPDATE\nINSTALLED_VERSION 0.2.11\nTARGET_VERSION 1.1.0\nINSTALLED_HASH 1111aaaa\nTARGET_HASH 3333cccc"
        )
      }
      relaunchedNewer.refreshStatus()
      while relaunchedNewer.daemonStatus == .checking {
        try await Task.sleep(nanoseconds: 10_000_000)
      }
      precondition(
        relaunchedNewer.hasServiceUpdate && relaunchedNewer.showingUpdatePrompt
          && relaunchedNewer.targetVersionText == "1.1.0")

      // Fresh launch when daemon is already installed must never show an update prompt.
      let installedSuite = "io.github.mozkoe.tests." + UUID().uuidString
      let installedPrefs = UserDefaults(suiteName: installedSuite)!
      defer { installedPrefs.removePersistentDomain(forName: installedSuite) }
      let alreadyInstalled = TunnelAuthorization(defaults: installedPrefs, serviceVersion: "1.0.0")
      { _ in
        (0, "INSTALLED\nINSTALLED_VERSION 1.0.0\nTARGET_VERSION 1.0.0")
      }
      alreadyInstalled.refreshStatus()
      while alreadyInstalled.daemonStatus == .checking {
        try await Task.sleep(nanoseconds: 10_000_000)
      }
      precondition(
        alreadyInstalled.daemonStatus == .installed && !alreadyInstalled.showingUpdatePrompt
          && alreadyInstalled.installedVersionText == "1.0.0"
          && alreadyInstalled.mode == .daemon)

      auth.selectMode(.daemon)
      precondition(auth.mode == .daemon && auth.hasChosenMode && auth.useDaemon)
      let restored = TunnelAuthorization(defaults: preferences, serviceVersion: "1.0.0") { _ in
        (0, "INSTALLED")
      }
      precondition(restored.mode == .daemon && restored.useDaemon)

      var becameIdle = false
      auth.onIdle = { becameIdle = true }
      auth.installDaemon()
      while auth.busy { try await Task.sleep(nanoseconds: 10_000_000) }
      precondition(
        becameIdle && auth.daemonStatus == .installed && auth.mode == .daemon
          && auth.installedVersion == "1.0.0"
          && auth.notice?.key == "settings.authInstalled" && !auth.isError)

      auth.uninstallDaemon()
      while auth.busy { try await Task.sleep(nanoseconds: 10_000_000) }
      precondition(
        auth.daemonStatus == .notInstalled && auth.mode == .manual
          && auth.notice?.key == "settings.authUninstalled" && !auth.isError)

      let cancelled = TunnelAuthorization(defaults: nil, serviceVersion: "1.0.0") { command in
        command == .status ? (0, "NOT_INSTALLED") : (0, "CANCELLED")
      }
      cancelled.installDaemon()
      while cancelled.busy { try await Task.sleep(nanoseconds: 10_000_000) }
      precondition(
        cancelled.daemonStatus == .notInstalled && cancelled.notice == nil && !cancelled.isError)

      let failing = TunnelAuthorization(defaults: nil, serviceVersion: "1.0.0") { command in
        command == .status ? (0, "NEEDS_UPDATE") : (1, "")
      }
      failing.installDaemon()
      while failing.busy { try await Task.sleep(nanoseconds: 10_000_000) }
      precondition(
        failing.daemonStatus == .needsUpdate && failing.mode == .daemon
          && failing.notice?.key == "settings.authInstallFailed" && failing.isError)

      preferences.set("bogus-mode", forKey: "TunnelAuthorizationMode")
      precondition(
        TunnelAuthorization(defaults: preferences, serviceVersion: "1.0.0") { _ in (0, "") }.mode
          == nil)
      precondition(TunnelDaemonStatus.parse("INSTALLED") == .installed)
      precondition(TunnelDaemonStatus.parse("NEEDS_UPDATE") == .needsUpdate)
      precondition(TunnelDaemonStatus.parse("NOT_INSTALLED") == .notInstalled)
      precondition(TunnelDaemonStatus.parse("OTHER") == .unavailable)

      let diffVersions = TunnelDaemonDetails.parse(
        "NEEDS_UPDATE\nINSTALLED_VERSION 0.2.11\nTARGET_VERSION 1.0.0\nINSTALLED_HASH 1111aaaa\nTARGET_HASH 2222bbbb"
      )
      precondition(
        diffVersions.status == .needsUpdate && diffVersions.installedVersion == "0.2.11"
          && diffVersions.targetVersion == "1.0.0")

      let sameVersionDiffHash = TunnelAuthorization(defaults: nil, serviceVersion: "1.0.0") { _ in
        (
          0,
          "NEEDS_UPDATE\nINSTALLED_VERSION 1.0.0\nTARGET_VERSION 1.0.0\nINSTALLED_HASH 1111aaaa\nTARGET_HASH 2222bbbb"
        )
      }
      sameVersionDiffHash.refreshStatus()
      while sameVersionDiffHash.daemonStatus == .checking {
        try await Task.sleep(nanoseconds: 10_000_000)
      }
      precondition(
        sameVersionDiffHash.installedVersionText == "1.0.0 (1111aaaa)"
          && sameVersionDiffHash.targetVersionText == "1.0.0 (2222bbbb)")

      // LaunchAtLogin defaults to unchecked and tracks register/unregister/approval/failure states.
      final class MockLoginState: @unchecked Sendable {
        var status: LaunchAtLoginStatus = .disabled
        var shouldFail = false
      }
      let loginState = MockLoginState()
      let login = LaunchAtLogin(
        backend: .init(
          status: { loginState.status },
          register: {
            if loginState.shouldFail { throw AppMessage("settings.launchAtLoginFailed") }
            loginState.status = .enabled
          },
          unregister: {
            if loginState.shouldFail { throw AppMessage("settings.launchAtLoginFailed") }
            loginState.status = .disabled
          },
          openSettings: {}
        )
      )
      precondition(!login.isEnabled && !login.needsApproval && login.error == nil)
      login.setEnabled(true)
      precondition(login.isEnabled && !login.needsApproval && login.error == nil)
      login.setEnabled(false)
      precondition(!login.isEnabled && login.error == nil)
      loginState.status = .requiresApproval
      login.refresh()
      precondition(login.isEnabled && login.needsApproval)
      loginState.shouldFail = true
      login.setEnabled(false)
      precondition(login.error?.key == "settings.launchAtLoginFailed")
      login.clearError()
      precondition(login.error == nil)

      // AdvancedSettings defaults, persistence, dependent user-switch toggle, and sound validation.
      let advSuite = "io.github.mozkoe.adv." + UUID().uuidString
      let advPrefs = UserDefaults(suiteName: advSuite)!
      defer { advPrefs.removePersistentDomain(forName: advSuite) }
      let adv = AdvancedSettings(defaults: advPrefs)
      precondition(
        !adv.connectOnLaunch && adv.reconnectOnNetworkChange && !adv.flushDNSOnStateChange
          && !adv.disconnectOnSleep && adv.reconnectOnWake && !adv.disconnectOnUserSwitch
          && !adv.reconnectOnUserSwitch && adv.connectSound == .none
          && adv.disconnectSound == .none)
      adv.connectOnLaunch = true
      adv.reconnectOnNetworkChange = false
      adv.flushDNSOnStateChange = true
      adv.disconnectOnSleep = true
      adv.reconnectOnWake = false
      adv.disconnectOnUserSwitch = true
      adv.reconnectOnUserSwitch = true
      adv.connectSound = .glass
      adv.disconnectSound = .basso
      let advReloaded = AdvancedSettings(defaults: advPrefs)
      precondition(
        advReloaded.connectOnLaunch && !advReloaded.reconnectOnNetworkChange
          && advReloaded.flushDNSOnStateChange && advReloaded.disconnectOnSleep
          && !advReloaded.reconnectOnWake && advReloaded.disconnectOnUserSwitch
          && advReloaded.reconnectOnUserSwitch && advReloaded.connectSound == .glass
          && advReloaded.disconnectSound == .basso)
      // Turning off disconnectOnUserSwitch automatically clears reconnectOnUserSwitch.
      advReloaded.disconnectOnUserSwitch = false
      precondition(!advReloaded.reconnectOnUserSwitch)
      // Unknown sound names fall back safely to .none.
      advPrefs.set("NonExistentSound", forKey: "Advanced.ConnectSound")
      precondition(AdvancedSettings(defaults: advPrefs).connectSound == .none)

      // Engine session lifecycle callbacks fire once on online, unexpected drop, and disconnect.
      var onlineHits = 0
      var dropHits = 0
      var disconnectHits = 0
      let probeEngine = Engine()
      probeEngine.onSessionOnline = { onlineHits += 1 }
      probeEngine.onSessionUnexpectedDrop = { dropHits += 1 }
      probeEngine.onSessionDisconnected = { disconnectHits += 1 }
      var sample = VPNProfile()
      sample.gateway = "vpn.example.org:443"
      sample.username = "demo"
      sample.reconnect = false
      probeEngine.simulateSessionStateForTesting(profile: sample, running: true, online: false)
      probeEngine.simulateConsumeForTesting("ONLINE")
      precondition(onlineHits == 1 && dropHits == 0)
      probeEngine.simulateConsumeForTesting("RECONNECTING")
      probeEngine.simulateConsumeForTesting("RECONNECTING")
      precondition(dropHits == 1)
      probeEngine.simulateFinishForTesting()
      precondition(dropHits == 1 && disconnectHits == 1)
      print("Tunnel authorization, service versioning, keychain, launch-at-login and advanced settings passed.")
    }

    static func autoReconnect() async throws {
      func waitUntil(_ condition: @MainActor () -> Bool) async throws {
        let deadline = Date().addingTimeInterval(2.0)
        while !condition() && Date() < deadline {
          try await Task.sleep(nanoseconds: 10_000_000)
        }
        precondition(condition())
      }

      var base = VPNProfile()
      base.gateway = "vpn.example.org:443"
      base.username = "demo"
      base.saveUsername = true
      base.savePassword = true
      base.reconnect = true
      let secret = "synthetic-" + UUID().uuidString

      // 1. Session expiry after ONLINE enters awaitingReconnect, waits while asleep,
      //    and auto-relogins cleanly upon wake.
      do {
        let engine = Engine()
        var launched: [(VPNProfile, String, String?, Bool)] = []
        engine.configureAutoReconnectForTesting(
          hooks: AutoReconnectHooks(
            password: { _ in secret },
            fingerprint: { _ in nil },
            useDaemon: { true },
            launchCheck: { _ in preconditionFailure("Disabled mode must not run preflight") },
            launchSession: { p, pwd, leaf, daemon in
              launched.append((p, pwd, leaf, daemon))
              engine.simulateSessionStateForTesting(profile: p, running: true)
            }
          )
        )
        engine.handleWillSleep()
        engine.simulateSessionStateForTesting(profile: base, running: true, online: true)
        engine.simulateConsumeForTesting("SESSION_EXPIRED")
        engine.simulateFinishForTesting()
        precondition(engine.awaitingReconnect && engine.active && !engine.running)
        precondition(engine.state == "RECONNECTING" && !engine.problem)
        precondition(engine.log.entries.contains { $0.text == L("log.reauthenticating") })
        try await Task.sleep(nanoseconds: 40_000_000)
        precondition(launched.isEmpty)  // Never launches while asleep

        engine.handleDidWake()
        try await waitUntil { launched.count == 1 }
        precondition(
          launched[0].1 == secret && launched[0].2 == nil && launched[0].3 == true)

        // Transient NETWORK failure during wake keeps awaitingReconnect and retries.
        engine.simulateConsumeForTesting("NETWORK")
        engine.simulateFinishForTesting()
        precondition(engine.awaitingReconnect && !engine.problem)
        try await waitUntil { launched.count == 2 }

        // Reaching ONLINE finishes auto-reconnect cleanly and logs restoration.
        engine.simulateConsumeForTesting("VPN_IPV4 192.0.2.9")
        engine.simulateConsumeForTesting("ONLINE")
        precondition(engine.online && !engine.awaitingReconnect && engine.active)
        precondition(engine.log.address == "192.0.2.9")
        precondition(engine.log.entries.last?.text.contains("192.0.2.9") == true)
      }

      // 2. Network offline and screen lock / Keychain -25308 deferrals wait cleanly.
      do {
        let engine = Engine()
        var daemonMode = false
        var keychainLocked = true
        var launches = 0
        engine.configureAutoReconnectForTesting(
          hooks: AutoReconnectHooks(
            password: { _ in
              if keychainLocked {
                throw AppMessage("profile.keychainAccess", String(errSecInteractionNotAllowed))
              }
              return secret
            },
            fingerprint: { _ in nil },
            useDaemon: { daemonMode },
            launchCheck: { _ in preconditionFailure() },
            launchSession: { p, _, _, _ in
              launches += 1
              engine.simulateSessionStateForTesting(profile: p, running: true)
            }
          )
        )
        engine.handleNetworkPath(satisfied: false, signature: "false|")
        engine.handleScreenLock(true)
        engine.simulateSessionStateForTesting(profile: base, running: true, online: true)
        engine.simulateConsumeForTesting("LOST")
        engine.simulateFinishForTesting()
        precondition(engine.awaitingReconnect)
        try await Task.sleep(nanoseconds: 40_000_000)
        precondition(launches == 0)

        // Network returns, but screen is locked and manual auth requires unlock.
        engine.handleNetworkPath(satisfied: true, signature: "true|en0")
        try await Task.sleep(nanoseconds: 40_000_000)
        precondition(launches == 0 && engine.awaitingReconnect)

        // Even with daemon mode, Keychain -25308 while locked waits instead of aborting.
        daemonMode = true
        engine.handleDidWake()
        try await Task.sleep(nanoseconds: 40_000_000)
        precondition(launches == 0 && engine.awaitingReconnect)

        // Unlocking screen and Keychain immediately completes reconnect.
        keychainLocked = false
        engine.handleScreenLock(false)
        try await waitUntil { launches == 1 }
      }

      // 3. Terminal errors (AUTH, DEVICE) and user cancellation stop auto-relogin immediately.
      for code in ["AUTH", "DEVICE", "ROUTE_CONFLICT"] {
        let engine = Engine()
        var launches = 0
        engine.configureAutoReconnectForTesting(
          hooks: AutoReconnectHooks(
            password: { _ in secret },
            fingerprint: { _ in nil },
            useDaemon: { true },
            launchCheck: { _ in },
            launchSession: { p, _, _, _ in
              launches += 1
              engine.simulateSessionStateForTesting(profile: p, running: true)
            }
          )
        )
        engine.simulateSessionStateForTesting(profile: base, running: true, online: true)
        engine.simulateConsumeForTesting("SESSION_EXPIRED")
        engine.simulateFinishForTesting()
        try await waitUntil { launches == 1 }
        engine.simulateConsumeForTesting(code)
        engine.simulateFinishForTesting()
        precondition(!engine.awaitingReconnect && !engine.active && engine.problem)
        precondition(engine.state == "IDLE")
      }

      // 4. System verification mode runs preflight first and blocks rotated certificates.
      do {
        let system = try base.usingVerification(.system, originalPin: "")
        let leafA = String(repeating: "aa", count: 32)
        let leafB = String(repeating: "bb", count: 32)
        let engine = Engine()
        var checks = 0
        var launches = 0
        var saved = GatewayFingerprint(sha256: leafA, systemVerified: true)
        engine.configureAutoReconnectForTesting(
          hooks: AutoReconnectHooks(
            password: { _ in secret },
            fingerprint: { _ in saved },
            useDaemon: { true },
            launchCheck: { p in
              checks += 1
              engine.simulateSessionStateForTesting(profile: p, running: true, preflight: true)
            },
            launchSession: { p, _, leaf, _ in
              launches += 1
              precondition(leaf == leafA)
              engine.simulateSessionStateForTesting(profile: p, running: true)
            }
          )
        )
        engine.simulateSessionStateForTesting(profile: system, running: true, online: true)
        engine.simulateConsumeForTesting("SESSION_EXPIRED")
        engine.simulateFinishForTesting()
        try await waitUntil { checks == 1 }
        precondition(launches == 0)

        // Matching verified leaf proceeds to launchSession.
        engine.simulateFinishForTesting(
          target: CertificateReview.Target(system), certificateVerified: true, fingerprint: leafA)
        precondition(launches == 1)

        // If the certificate rotated on a subsequent expiry, abort without sending credentials.
        engine.simulateConsumeForTesting("ONLINE")
        engine.simulateConsumeForTesting("SESSION_EXPIRED")
        engine.simulateFinishForTesting()
        try await waitUntil { checks == 2 }
        saved = GatewayFingerprint(sha256: leafA, systemVerified: true)
        engine.simulateFinishForTesting(
          target: CertificateReview.Target(system), certificateVerified: true, fingerprint: leafB)
        precondition(launches == 1 && !engine.awaitingReconnect && !engine.active && engine.problem)
        precondition(engine.status?.key == "cert.changedTitle")
      }

      // 5. Non-eligible profiles (reconnect off or unsaved password) and stop() never auto-relogin.
      do {
        var noReconnect = base
        noReconnect.reconnect = false
        let engine = Engine()
        engine.configureAutoReconnectForTesting(
          hooks: AutoReconnectHooks(
            password: { _ in secret }, fingerprint: { _ in nil }, useDaemon: { true },
            launchCheck: { _ in preconditionFailure() },
            launchSession: { _, _, _, _ in preconditionFailure() }
          )
        )
        engine.simulateSessionStateForTesting(profile: noReconnect, running: true, online: true)
        engine.simulateConsumeForTesting("SESSION_EXPIRED")
        engine.simulateFinishForTesting()
        precondition(!engine.awaitingReconnect && engine.state == "IDLE")

        var unsaved = base
        unsaved.savePassword = false
        engine.simulateSessionStateForTesting(profile: unsaved, running: true, online: true)
        engine.simulateConsumeForTesting("SESSION_EXPIRED")
        engine.simulateFinishForTesting()
        precondition(!engine.awaitingReconnect && engine.state == "IDLE")

        // User stop() cancels awaitingReconnect immediately.
        engine.handleWillSleep()
        engine.simulateSessionStateForTesting(profile: base, running: true, online: true)
        engine.simulateConsumeForTesting("SESSION_EXPIRED")
        engine.simulateFinishForTesting()
        precondition(engine.awaitingReconnect && engine.active)
        engine.stop()
        precondition(!engine.awaitingReconnect && !engine.active && engine.state == "IDLE")
        precondition(engine.status?.key == "engine.disconnected")
      }

      print("Sleep/wake, network, screen-lock and certificate-guarded auto-relogin passed.")
    }

    static func appUpdater() async throws {
      // 1. Semantic version ordering (numeric, not lexicographic).
      precondition(SemanticVersion("v0.2.10")! > SemanticVersion("v0.2.9")!)
      precondition(SemanticVersion("1.0.0")! > SemanticVersion("0.9.99")!)
      precondition(SemanticVersion("v0.2.10") == SemanticVersion("0.2.10"))
      precondition(SemanticVersion("invalid") == nil)
      precondition(SemanticVersion("0.2") == nil)

      // 2. Trusted host & safe relative path checks.
      precondition(
        AppUpdater.isTrustedDownloadURL(
          "https://github.com/mozkoe/iNodeClientRust/releases/download/v0.2.11/a.dmg") != nil)
      precondition(
        AppUpdater.isTrustedDownloadURL("http://github.com/mozkoe/iNodeClientRust/a.dmg") == nil)
      precondition(AppUpdater.isTrustedDownloadURL("https://evil.example/a.dmg") == nil)
      precondition(AppUpdater.isSafeRelativePath("Contents/MacOS/iNodeClientRust"))
      for unsafe in ["", "/etc/passwd", "../evil", "Contents/../evil", "a\\b", "a//b"] {
        precondition(!AppUpdater.isSafeRelativePath(unsafe))
      }

      // 3. GitHub Release parsing prefers incremental delta over full ZIP/DMG and keeps fallback.
      let releaseJSON = """
        {
          "tag_name": "v0.2.11",
          "name": "v0.2.11",
          "body": "Incremental update test release",
          "published_at": "2026-12-30T09:00:00Z",
          "html_url": "https://github.com/mozkoe/iNodeClientRust/releases/tag/v0.2.11",
          "draft": false,
          "prerelease": false,
          "assets": [
            {
              "name": "iNodeClientRust-0.2.11-arm64.dmg",
              "size": 6800000,
              "browser_download_url": "https://github.com/mozkoe/iNodeClientRust/releases/download/v0.2.11/iNodeClientRust-0.2.11-arm64.dmg",
              "digest": "sha256:\(String(repeating: "aa", count: 32))"
            },
            {
              "name": "iNodeClientRust-0.2.10-to-0.2.11-arm64.delta.zip",
              "size": 1200000,
              "browser_download_url": "https://github.com/mozkoe/iNodeClientRust/releases/download/v0.2.11/iNodeClientRust-0.2.10-to-0.2.11-arm64.delta.zip",
              "digest": "sha256:\(String(repeating: "bb", count: 32))"
            }
          ]
        }
        """
      let updater = AppUpdater(currentVersion: "0.2.10") { _ in Data(releaseJSON.utf8) }
      updater.checkForUpdates()
      let deadline = Date().addingTimeInterval(2.0)
      while updater.busy && Date() < deadline {
        try await Task.sleep(nanoseconds: 10_000_000)
      }
      guard case .available(let candidate) = updater.state else {
        preconditionFailure("Expected available update state")
      }
      precondition(
        candidate.version == SemanticVersion("0.2.11")
          && candidate.packageKind == .delta
          && candidate.asset?.name == "iNodeClientRust-0.2.10-to-0.2.11-arm64.delta.zip"
          && candidate.fallbackKind == .dmg
          && candidate.fallbackAsset?.name == "iNodeClientRust-0.2.11-arm64.dmg"
          && candidate.publishedAt != nil)

      // When already on 0.2.11, reports upToDate.
      let upToDateUpdater = AppUpdater(currentVersion: "0.2.11") { _ in Data(releaseJSON.utf8) }
      upToDateUpdater.checkForUpdates()
      while upToDateUpdater.busy {
        try await Task.sleep(nanoseconds: 10_000_000)
      }
      guard case .upToDate(let latest, let published) = upToDateUpdater.state else {
        preconditionFailure("Expected upToDate state")
      }
      precondition(latest == "0.2.11" && published != nil)

      // 4. End-to-end incremental delta reconstruction + tamper rejection.
      let fm = FileManager.default
      let root = fm.temporaryDirectory.appendingPathComponent(
        "inode-delta-test-" + UUID().uuidString, isDirectory: true)
      defer { try? fm.removeItem(at: root) }
      let baseApp = root.appendingPathComponent("old.app", isDirectory: true)
      let deltaSrc = root.appendingPathComponent("delta-src", isDirectory: true)
      let payloadDir = deltaSrc.appendingPathComponent("payload/Contents", isDirectory: true)
      try fm.createDirectory(
        at: baseApp.appendingPathComponent("Contents/Resources"), withIntermediateDirectories: true)
      try fm.createDirectory(at: payloadDir, withIntermediateDirectories: true)

      let unchangedURL = baseApp.appendingPathComponent("Contents/Resources/static.bin")
      try Data("unchanged-icon-bytes".utf8).write(to: unchangedURL)
      let unchangedHash = try AppUpdater.sha256Hex(of: unchangedURL)

      let updatedURL = payloadDir.appendingPathComponent("Info.plist")
      try Data("updated-plist-v2".utf8).write(to: updatedURL)
      let updatedHash = try AppUpdater.sha256Hex(of: updatedURL)

      let manifest = DeltaManifest(
        version: 1, fromVersion: "0.2.10", toVersion: "0.2.11", arch: "arm64",
        baseFiles: ["Contents/Resources/static.bin": unchangedHash],
        files: [
          .init(
            path: "Contents/Resources/static.bin", mode: .copy, sha256: unchangedHash,
            permissions: 0o644),
          .init(
            path: "Contents/Info.plist", mode: .replace, sha256: updatedHash, permissions: 0o644),
        ],
        removed: [])
      try JSONEncoder().encode(manifest).write(
        to: deltaSrc.appendingPathComponent("delta-manifest.json"))

      let deltaZip = root.appendingPathComponent("patch.delta.zip")
      let zipTask = Process()
      zipTask.executableURL = URL(fileURLWithPath: "/usr/bin/ditto")
      zipTask.arguments = ["-c", "-k", "--norsrc", "--noextattr", deltaSrc.path, deltaZip.path]
      try zipTask.run()
      zipTask.waitUntilExit()
      precondition(zipTask.terminationStatus == 0)

      let workDir = root.appendingPathComponent("work", isDirectory: true)
      try fm.createDirectory(at: workDir, withIntermediateDirectories: true)
      let rebuilt = try AppUpdater.applyDeltaArchive(
        deltaZip: deltaZip, baseApp: baseApp, workDir: workDir)
      let rebuiltStatic = try Data(
        contentsOf: rebuilt.appendingPathComponent("Contents/Resources/static.bin"))
      let rebuiltPlist = try Data(
        contentsOf: rebuilt.appendingPathComponent("Contents/Info.plist"))
      precondition(rebuiltStatic == Data("unchanged-icon-bytes".utf8))
      precondition(rebuiltPlist == Data("updated-plist-v2".utf8))

      // Modifying the base file must fail with deltaIncompatible (triggering full fallback).
      try Data("tampered-base".utf8).write(to: unchangedURL)
      let workDir2 = root.appendingPathComponent("work2", isDirectory: true)
      try fm.createDirectory(at: workDir2, withIntermediateDirectories: true)
      do {
        _ = try AppUpdater.applyDeltaArchive(deltaZip: deltaZip, baseApp: baseApp, workDir: workDir2)
        preconditionFailure("Expected deltaIncompatible on base mismatch")
      } catch AppUpdaterError.deltaIncompatible {
        // Expected
      }
      print("GitHub Release check, semantic versioning and incremental delta patch tests passed.")

      // 5. Multi-select & drag-reordered VPN protocols + last-used mode restoration on launch.
      let protoSuite = "io.github.mozkoe.proto." + UUID().uuidString
      let protoPrefs = UserDefaults(suiteName: protoSuite)!
      defer { protoPrefs.removePersistentDomain(forName: protoSuite) }
      let fresh = OpenVPN(defaults: protoPrefs)
      precondition(
        fresh.defaultProtocol == .h3c && !fresh.selected
          && fresh.protocolOrder == [.h3c, .openvpn]
          && fresh.enabledProtocols == [.h3c, .openvpn]
          && fresh.protocolTabOrder == [.h3c, .openvpn])
      // Switching to OpenVPN without reordering remembers last used mode, keeping H3C first.
      fresh.selectProtocol(true)
      let afterUseOpenVPN = OpenVPN(defaults: protoPrefs)
      precondition(
        afterUseOpenVPN.defaultProtocol == .h3c && afterUseOpenVPN.selected
          && afterUseOpenVPN.protocolTabOrder == [.h3c, .openvpn])
      // Reordering OpenVPN to first place moves OpenVPN to the first tab and applies immediately.
      afterUseOpenVPN.moveProtocol(.openvpn, to: .h3c, applyNow: true)
      precondition(
        afterUseOpenVPN.defaultProtocol == .openvpn && afterUseOpenVPN.selected
          && afterUseOpenVPN.protocolOrder == [.openvpn, .h3c]
          && afterUseOpenVPN.protocolTabOrder == [.openvpn, .h3c])
      // Switching back to H3C SSL keeps OpenVPN first, and next launch restores last used H3C SSL.
      afterUseOpenVPN.selectProtocol(false)
      precondition(!afterUseOpenVPN.selected && afterUseOpenVPN.defaultProtocol == .openvpn)
      let relaunched = OpenVPN(defaults: protoPrefs)
      precondition(
        relaunched.defaultProtocol == .openvpn && !relaunched.selected
          && relaunched.protocolOrder == [.openvpn, .h3c]
          && relaunched.protocolTabOrder == [.openvpn, .h3c])
      // Disabling H3C SSL switches immediately to OpenVPN; disabling the last remaining protocol is blocked.
      precondition(relaunched.toggleProtocol(.h3c, applyNow: true))
      precondition(
        relaunched.selected && relaunched.enabledProtocols == [.openvpn]
          && relaunched.protocolOrder == [.openvpn, .h3c])
      precondition(!relaunched.canDisableProtocol(.openvpn))
      precondition(!relaunched.toggleProtocol(.openvpn, applyNow: true))
      precondition(relaunched.enabledProtocols == [.openvpn])
      // Attempting to select a disabled protocol is ignored.
      relaunched.selectProtocol(false)
      precondition(relaunched.selected)
      // Relaunch with H3C disabled ignores any stale last-used H3C value and stays on OpenVPN.
      protoPrefs.set("h3c", forKey: "VPNProtocol")
      let singleProtoRelaunch = OpenVPN(defaults: protoPrefs)
      precondition(
        singleProtoRelaunch.selected && singleProtoRelaunch.enabledProtocols == [.openvpn]
          && singleProtoRelaunch.protocolTabOrder == [.openvpn])
      // Re-enabling H3C restores it in its configured order.
      precondition(singleProtoRelaunch.toggleProtocol(.h3c, applyNow: true))
      precondition(singleProtoRelaunch.enabledProtocols == [.openvpn, .h3c])
      // Legacy DefaultVPNProtocol migration without new order/enabled keys.
      let legacySuite = "io.github.mozkoe.proto.legacy." + UUID().uuidString
      let legacyPrefs = UserDefaults(suiteName: legacySuite)!
      defer { legacyPrefs.removePersistentDomain(forName: legacySuite) }
      legacyPrefs.set("openvpn", forKey: "DefaultVPNProtocol")
      let migrated = OpenVPN(defaults: legacyPrefs)
      precondition(
        migrated.defaultProtocol == .openvpn && migrated.selected
          && migrated.protocolOrder == [.openvpn, .h3c]
          && migrated.enabledProtocols == [.openvpn, .h3c])
      print("Multi-select & reorderable VPN protocol preferences passed.")
    }
  }
#endif
