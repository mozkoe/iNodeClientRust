import AppKit
import Combine
import Foundation

enum AlertSound: String, CaseIterable, Identifiable {
  case none
  case glass = "Glass"
  case ping = "Ping"
  case pop = "Pop"
  case tink = "Tink"
  case hero = "Hero"
  case submarine = "Submarine"
  case basso = "Basso"
  case funk = "Funk"
  case sosumi = "Sosumi"

  var id: Self { self }

  var title: String {
    switch self {
    case .none: return L("settings.soundNone")
    default: return rawValue
    }
  }

  static let connectChoices: [AlertSound] = [
    .none, .glass, .ping, .pop, .tink, .hero, .submarine,
  ]
  static let disconnectChoices: [AlertSound] = [
    .none, .basso, .funk, .sosumi, .glass, .ping,
  ]

  @MainActor
  func play() {
    guard self != .none else { return }
    NSSound(named: NSSound.Name(rawValue))?.play()
  }
}

/// Universal VPN lifecycle and alert preferences shared by H3C SSL and OpenVPN.
@MainActor
final class AdvancedSettings: ObservableObject {
  private enum Keys {
    static let connectOnLaunch = "Advanced.ConnectOnLaunch"
    static let reconnectOnNetworkChange = "Advanced.ReconnectOnNetworkChange"
    static let flushDNSOnStateChange = "Advanced.FlushDNSOnStateChange"
    static let disconnectOnSleep = "Advanced.DisconnectOnSleep"
    static let reconnectOnWake = "Advanced.ReconnectOnWake"
    static let disconnectOnUserSwitch = "Advanced.DisconnectOnUserSwitch"
    static let reconnectOnUserSwitch = "Advanced.ReconnectOnUserSwitch"
    static let connectSound = "Advanced.ConnectSound"
    static let disconnectSound = "Advanced.DisconnectSound"
  }

  private let defaults: UserDefaults?
  var changed: (() -> Void)?

  @Published var connectOnLaunch: Bool {
    didSet {
      defaults?.set(connectOnLaunch, forKey: Keys.connectOnLaunch)
      changed?()
    }
  }

  @Published var reconnectOnNetworkChange: Bool {
    didSet {
      defaults?.set(reconnectOnNetworkChange, forKey: Keys.reconnectOnNetworkChange)
      changed?()
    }
  }

  @Published var flushDNSOnStateChange: Bool {
    didSet {
      defaults?.set(flushDNSOnStateChange, forKey: Keys.flushDNSOnStateChange)
      changed?()
    }
  }

  @Published var disconnectOnSleep: Bool {
    didSet {
      defaults?.set(disconnectOnSleep, forKey: Keys.disconnectOnSleep)
      changed?()
    }
  }

  @Published var reconnectOnWake: Bool {
    didSet {
      defaults?.set(reconnectOnWake, forKey: Keys.reconnectOnWake)
      changed?()
    }
  }

  @Published var disconnectOnUserSwitch: Bool {
    didSet {
      defaults?.set(disconnectOnUserSwitch, forKey: Keys.disconnectOnUserSwitch)
      if !disconnectOnUserSwitch && reconnectOnUserSwitch {
        reconnectOnUserSwitch = false
      }
      changed?()
    }
  }

  @Published var reconnectOnUserSwitch: Bool {
    didSet {
      defaults?.set(reconnectOnUserSwitch, forKey: Keys.reconnectOnUserSwitch)
      changed?()
    }
  }

  @Published var connectSound: AlertSound {
    didSet {
      defaults?.set(connectSound.rawValue, forKey: Keys.connectSound)
      changed?()
    }
  }

  @Published var disconnectSound: AlertSound {
    didSet {
      defaults?.set(disconnectSound.rawValue, forKey: Keys.disconnectSound)
      changed?()
    }
  }

  init(defaults: UserDefaults? = .standard) {
    self.defaults = defaults
    connectOnLaunch = defaults?.object(forKey: Keys.connectOnLaunch) as? Bool ?? false
    reconnectOnNetworkChange =
      defaults?.object(forKey: Keys.reconnectOnNetworkChange) as? Bool ?? true
    flushDNSOnStateChange =
      defaults?.object(forKey: Keys.flushDNSOnStateChange) as? Bool ?? false
    disconnectOnSleep = defaults?.object(forKey: Keys.disconnectOnSleep) as? Bool ?? false
    reconnectOnWake = defaults?.object(forKey: Keys.reconnectOnWake) as? Bool ?? true
    let savedUserSwitchDisconnect =
      defaults?.object(forKey: Keys.disconnectOnUserSwitch) as? Bool ?? false
    disconnectOnUserSwitch = savedUserSwitchDisconnect
    reconnectOnUserSwitch =
      savedUserSwitchDisconnect
      && (defaults?.object(forKey: Keys.reconnectOnUserSwitch) as? Bool ?? false)
    if let raw = defaults?.string(forKey: Keys.connectSound),
      let sound = AlertSound(rawValue: raw), AlertSound.connectChoices.contains(sound)
    {
      connectSound = sound
    } else {
      connectSound = .none
    }
    if let raw = defaults?.string(forKey: Keys.disconnectSound),
      let sound = AlertSound(rawValue: raw), AlertSound.disconnectChoices.contains(sound)
    {
      disconnectSound = sound
    } else {
      disconnectSound = .none
    }
  }

  /// Unprivileged macOS user-space DNS cache flush. Does not modify DNS servers.
  nonisolated static func flushDNSCache() {
    DispatchQueue.global(qos: .utility).async {
      let task = Process()
      task.executableURL = URL(fileURLWithPath: "/usr/bin/dscacheutil")
      task.arguments = ["-flushcache"]
      task.standardInput = FileHandle.nullDevice
      task.standardOutput = FileHandle.nullDevice
      task.standardError = FileHandle.nullDevice
      do {
        try task.run()
        task.waitUntilExit()
      } catch {}
    }
  }
}
