import AppKit
import SwiftUI

/// Copy only the explicit display string supplied by the caller.
struct CopyMessageButton: View {
  @ObservedObject private var languages = LanguageStore.shared
  private let text: String
  private let title: String?
  @State private var copied: Bool?

  init(_ text: String, title: String? = nil) {
    self.text = text
    self.title = title
  }

  @MainActor
  static func copy(_ text: String, to pasteboard: NSPasteboard) -> Bool {
    guard !text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return false }
    let item = NSPasteboardItem()
    guard item.setString(text, forType: .string) else { return false }
    pasteboard.clearContents()
    return pasteboard.writeObjects([item])
  }

  var body: some View {
    Button {
      copied = Self.copy(text, to: .general)
    } label: {
      if let copied {
        Label(
          copied ? L("copy.success") : L("copy.failure"),
          systemImage: copied ? "checkmark" : "exclamationmark.circle")
      } else {
        Label(title ?? L("copy.error"), systemImage: "doc.on.doc")
      }
    }
    .buttonStyle(.link).font(.caption).fixedSize()
    .disabled(text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
    .onChange(of: text) { _, _ in copied = nil }
    .task(id: copied) {
      guard copied != nil else { return }
      do { try await Task.sleep(for: .seconds(1.5)) } catch { return }
      copied = nil
    }
  }
}

struct CopyableErrorMessage: View {
  let text: String

  var body: some View {
    HStack(alignment: .firstTextBaseline, spacing: 10) {
      Text(verbatim: text).textSelection(.enabled)
        .fixedSize(horizontal: false, vertical: true)
        .frame(maxWidth: .infinity, alignment: .leading)
      CopyMessageButton(text)
    }
  }
}
