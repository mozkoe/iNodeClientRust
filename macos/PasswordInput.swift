import AppKit
import SwiftUI

struct PasswordInput: View {
  @ObservedObject private var languages = LanguageStore.shared
  @Binding var text: String
  @Binding var visible: Bool
  var placeholder: String? = nil
  var accessibilityTitle: String? = nil
  let submit: () -> Void
  @FocusState private var focus: Mode?

  enum Mode {
    case hidden, shown

    var symbol: String { self == .shown ? "eye" : "eye.slash" }
    var color: Color { self == .shown ? .blue : .gray }
    var action: String { self == .shown ? L("password.hide") : L("password.show") }
    var state: String { self == .shown ? L("password.shown") : L("password.hidden") }
  }

  var mode: Mode { visible ? .shown : .hidden }

  var body: some View {
    HStack(spacing: 5) {
      Group {
        if visible {
          TextField(placeholder ?? L("password.placeholder"), text: $text)
            .autocorrectionDisabled()
            .focused($focus, equals: .shown)
            .onAppear { if visible { focus = .shown } }
        } else {
          SecureField(placeholder ?? L("password.placeholder"), text: $text)
            .textContentType(.password)
            .focused($focus, equals: .hidden)
        }
      }
      .lineLimit(1)
      .accessibilityLabel(accessibilityTitle ?? L("password.label"))
      .privacySensitive()
      .onSubmit {
        hide()
        submit()
      }
      Button {
        visible.toggle()
        if !visible { focus = .hidden }
      } label: {
        Image(systemName: mode.symbol)
          .foregroundStyle(mode.color)
          .frame(width: 24, height: 26).contentShape(Rectangle())
      }
      .accessibilityLabel(mode.action)
      .accessibilityValue(mode.state)
      .help(L("password.toggleHelp", mode.action, mode.state))
    }
    .buttonStyle(.plain)
    .onChange(of: focus) { old, new in
      if old == .shown && new == nil && NSApp.isActive { hide() }
    }
    .onReceive(NotificationCenter.default.publisher(for: NSApplication.didResignActiveNotification))
    { _ in hide() }
    .onReceive(NotificationCenter.default.publisher(for: NSWindow.didResignKeyNotification)) { _ in
      hide()
    }
    .onReceive(NotificationCenter.default.publisher(for: NSWindow.willCloseNotification)) { _ in
      hide()
    }
    .onDisappear { hide() }
  }

  private func hide() {
    visible = false
  }
}
