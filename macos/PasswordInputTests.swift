#if PASSWORD_INPUT_TEST
  import AppKit
  import SwiftUI

  @MainActor
  private final class Fixture: ObservableObject {
    @Published var text = UUID().uuidString
    @Published var visible = false
  }

  private struct TestForm: View {
    @ObservedObject var fixture: Fixture
    var input: PasswordInput {
      PasswordInput(
        text: $fixture.text, visible: $fixture.visible,
        submit: { preconditionFailure("Unexpected submission") }
      )
    }
    var body: some View { input.frame(width: 360, height: 112) }
  }

  @main
  @MainActor
  private struct PasswordInputTests {
    static func main() {
      NSApplication.shared.setActivationPolicy(.prohibited)
      for catalog in LanguageStore.shared.catalogs {
        LanguageStore.shared.select(catalog.id)
        interaction(Fixture())
      }
      print("Password icons, colors, toggling, content retention and masking on focus loss passed.")
    }

    static func interaction(_ fixture: Fixture) {
      // Keep all synthetic events local to a nonactivating, transparent test window.
      let host = NSHostingView(rootView: TestForm(fixture: fixture))
      let window = NSWindow(
        contentRect: NSRect(x: -5000, y: -5000, width: 360, height: 112),
        styleMask: [.titled], backing: .buffered, defer: false)
      window.isReleasedWhenClosed = false
      window.contentView = host
      window.isExcludedFromWindowsMenu = true
      window.alphaValue = 0
      window.orderBack(nil)
      defer { window.close() }

      func passwordField(in view: NSView) -> NSTextField? {
        if let field = view as? NSTextField { return field }
        for child in view.subviews {
          if let field = passwordField(in: child) { return field }
        }
        return nil
      }

      func wait(_ message: String, until ready: () -> Bool) {
        let deadline = Date().addingTimeInterval(1)
        repeat {
          host.layoutSubtreeIfNeeded()
          if ready() { return }
          RunLoop.main.run(until: Date().addingTimeInterval(0.005))
        } while Date() < deadline
        preconditionFailure(message)
      }

      func click() {
        guard let field = passwordField(in: host) else {
          preconditionFailure("Missing password input")
        }
        let row = field.convert(field.bounds, to: host)
        let x = host.bounds.maxX - 12
        let point = host.convert(NSPoint(x: x, y: row.midY), to: nil)
        for type in [NSEvent.EventType.leftMouseDown, .leftMouseUp] {
          let event = NSEvent.mouseEvent(
            with: type, location: point, modifierFlags: [],
            timestamp: ProcessInfo.processInfo.systemUptime,
            windowNumber: window.windowNumber, context: nil, eventNumber: 1, clickCount: 1,
            pressure: 1)!
          window.sendEvent(event)
        }
      }

      let original = fixture.text
      func expectIcon(symbol: String, color: Color, action: String, state: String) {
        let mode = host.rootView.input.mode
        precondition(mode.symbol == symbol && mode.color == color)
        precondition(mode.action == action && mode.state == state)
        precondition(NSImage(systemSymbolName: mode.symbol, accessibilityDescription: nil) != nil)
      }
      func expectHidden() {
        wait("Expected a masked field") {
          !fixture.visible && passwordField(in: host) is NSSecureTextField
        }
        expectIcon(
          symbol: "eye.slash", color: .gray, action: L("password.show"), state: L("password.hidden")
        )
        precondition(fixture.text == original)
      }
      func reveal() {
        expectHidden()
        click()
        wait("Eye did not reveal the field") {
          guard let field = passwordField(in: host) else { return false }
          return fixture.visible && !(field is NSSecureTextField) && field.stringValue == original
        }
        expectIcon(
          symbol: "eye", color: .blue, action: L("password.hide"), state: L("password.shown"))
        precondition(fixture.text == original)
      }

      for _ in 0..<5 {
        reveal()
        click()
        expectHidden()
      }
      // This process never activates. Deliver window/app focus changes locally.
      for event in [
        NSWindow.didResignKeyNotification, NSApplication.didResignActiveNotification,
        NSWindow.willCloseNotification,
      ] {
        reveal()
        let source: AnyObject = event == NSApplication.didResignActiveNotification ? NSApp : window
        NotificationCenter.default.post(name: event, object: source)
        expectHidden()
      }
    }
  }
#endif
