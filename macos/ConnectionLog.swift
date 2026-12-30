import AppKit
import Network
import SwiftUI

/// Transient, bounded history. Never append unparsed lines from the engine.
struct ConnectionLog {
  enum Kind: String, Codable { case progress, success, failure }
  struct Entry: Identifiable {
    let id: Int
    let date: Date
    fileprivate let message: AppMessage
    let kind: Kind
    var text: String { message.text }
    var messageKey: String { message.key }
  }
  private struct StoredDocument: Codable {
    let version: Int
    let entries: [StoredEntry]
  }
  private struct StoredEntry: Codable {
    let date: TimeInterval
    let key: String
    let arguments: [String]
    let kind: Kind
  }
  private(set) var entries: [Entry] = []
  private(set) var address: String?
  private var candidateAddress: String?
  private var restoring = false
  private var account = ""
  private let openVPN: Bool
  private var checkOnly = false
  private var nextID = 0

  init(
    username: String = "", checkOnly: Bool = false, openVPN: Bool = false,
    previous: [Entry] = []
  ) {
    self.openVPN = openVPN
    self.checkOnly = checkOnly
    if !username.isEmpty {
      let initial = username.first.flatMap { $0.isASCII && $0.isLetter ? String($0) : nil }
      account = " [\(initial ?? "")***]"
    }
    if !previous.isEmpty {
      for item in previous {
        append(date: item.date, message: item.message, kind: item.kind)
      }
      add(AppMessage("log.newSession"))
    }
  }

  init(restored entries: [Entry]) {
    self.openVPN = false
    self.checkOnly = false
    for item in entries {
      append(date: item.date, message: item.message, kind: item.kind)
    }
  }

  private static let fullTimestamp: DateFormatter = {
    let f = DateFormatter()
    f.locale = Locale(identifier: "en_US_POSIX")
    f.dateFormat = "yyyy-MM-dd HH:mm:ss.SSS"
    return f
  }()

  private static let eventTimeFormatter: DateFormatter = {
    let f = DateFormatter()
    f.locale = Locale(identifier: "en_US_POSIX")
    f.dateFormat = "yyyy-MM-dd HH:mm:ss"
    return f
  }()

  static func formatEventTime(_ date: Date = Date()) -> String {
    eventTimeFormatter.string(from: date)
  }

  var plainText: String {
    entries.map { "\(Self.fullTimestamp.string(from: $0.date))  \($0.text)" }
      .joined(separator: "\n")
  }

  /// Entries belonging to the latest connection session (excluding any prior session).
  var currentSessionEntries: [Entry] {
    if let index = entries.lastIndex(where: { $0.message.key == "log.newSession" }) {
      let next = entries.index(after: index)
      return next < entries.endIndex ? Array(entries[next...]) : []
    }
    return entries
  }

  static func encodeEntries(_ items: [Entry]) -> Data? {
    guard !items.isEmpty else { return nil }
    let trimmed = Array(items.suffix(120))
    let stored = trimmed.map {
      StoredEntry(
        date: $0.date.timeIntervalSince1970, key: $0.message.key,
        arguments: $0.message.arguments, kind: $0.kind)
    }
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.sortedKeys]
    return try? encoder.encode(StoredDocument(version: 1, entries: stored))
  }

  static func decodeEntries(_ data: Data) -> [Entry] {
    guard let doc = try? JSONDecoder().decode(StoredDocument.self, from: data),
      doc.version == 1
    else { return [] }
    let valid = doc.entries.suffix(120).filter {
      !$0.key.isEmpty && $0.key.utf8.count <= 64 && $0.arguments.count <= 4
        && $0.arguments.allSatisfy { $0.utf8.count <= 128 }
        && $0.date.isFinite
    }
    return valid.enumerated().map { idx, item in
      Entry(
        id: idx + 1, date: Date(timeIntervalSince1970: item.date),
        message: AppMessage(item.key, arguments: item.arguments), kind: item.kind)
    }
  }

  private mutating func append(date: Date, message: AppMessage, kind: Kind) {
    nextID += 1
    entries.append(Entry(id: nextID, date: date, message: message, kind: kind))
    if entries.count > 200 { entries.removeFirst(entries.count - 200) }
  }

  mutating func add(_ message: AppMessage, _ kind: Kind = .progress) {
    append(date: Date(), message: message, kind: kind)
  }

  mutating func recordDisconnected(at date: Date = Date()) {
    clearAddress()
    append(
      date: date,
      message: AppMessage("log.disconnectedAt", Self.formatEventTime(date)),
      kind: .progress)
  }

  mutating func clearAddress() {
    address = nil
    candidateAddress = nil
  }

  mutating func markRestoring() {
    clearAddress()
    restoring = true
  }

  mutating func receive(_ event: String) {
    switch event {
    case "CONNECTING":
      add(AppMessage("ovpn.connecting"))
    case "OVPN_VALID":
      add(AppMessage("ovpn.valid"), .success)
    case "DISCOVERING":
      add(checkOnly ? AppMessage("log.checkingCertificate") : AppMessage("log.discovering"))
    case "AUTHENTICATING":
      if !openVPN { add(AppMessage("log.discovered"), .success) }
      add(AppMessage("log.authenticating", account))
    case "HANDSHAKE":
      add(AppMessage("log.authenticated"), .success)
      add(AppMessage("log.handshake"))
    case "CONFIGURING":
      clearAddress()
      add(AppMessage("log.configuring"))
    case "ONLINE":
      let now = Date()
      let time = Self.formatEventTime(now)
      address = candidateAddress
      candidateAddress = nil
      let suffix = address.map { " \($0)" } ?? ""
      append(
        date: now,
        message: restoring
          ? AppMessage("log.restored", suffix, time) : AppMessage("log.online", suffix, time),
        kind: .success)
      restoring = false
    case "RECONNECTING":
      let now = Date()
      clearAddress()
      restoring = true
      append(
        date: now,
        message: AppMessage("log.reconnecting", Self.formatEventTime(now)),
        kind: .progress)
    case "CLOSING":
      clearAddress()
      add(AppMessage("log.closing"))
    case "STOPPING":
      clearAddress()
      add(AppMessage("log.stopping"))
    case "VERIFIED":
      add(AppMessage("log.verified"), .success)
    case "CERT_VALID":
      add(AppMessage("log.certificateValid"), .success)
    case "CERT_UNVERIFIED":
      add(AppMessage("log.certificateUnverified"))
    default:
      let tag = "VPN_IPV4 "
      guard event.hasPrefix(tag) else { return }
      let value = String(event.dropFirst(tag.count))
      guard value.utf8.count <= 15, value.allSatisfy({ $0.isASCII && ($0.isNumber || $0 == ".") }),
        let ip = IPv4Address(value), ip.debugDescription == value
      else {
        candidateAddress = nil
        return
      }
      candidateAddress = value
    }
  }
}

struct ConnectionPanel: View {
  @ObservedObject private var languages = LanguageStore.shared
  let log: ConnectionLog
  let name: String
  let online: Bool
  var onBack: (() -> Void)? = nil
  private let muted = Color(red: 0.32, green: 0.39, blue: 0.51)
  private let green = Color(red: 0.0, green: 0.46, blue: 0.32)
  private static let day: DateFormatter = {
    let f = DateFormatter()
    f.locale = Locale(identifier: "en_US_POSIX")
    f.dateFormat = "yyyy-MM-dd"
    return f
  }()

  var body: some View {
    VStack(spacing: 12) {
      HStack(spacing: 8) {
        if let onBack {
          Button(action: onBack) {
            Label(L("client.back"), systemImage: "chevron.left")
              .font(.system(size: 13, weight: .medium))
          }
          .buttonStyle(.plain)
          .foregroundStyle(Color.accentColor)
          Spacer()
          Text(verbatim: name).font(.system(size: 14, weight: .semibold)).foregroundStyle(muted)
            .lineLimit(1)
        } else {
          Image(systemName: online ? "checkmark.circle.fill" : "network")
            .foregroundStyle(online ? green : Color.accentColor)
          Text(verbatim: name).font(.system(size: 15, weight: .semibold)).lineLimit(1)
          Spacer()
          if online, let address = log.address {
            Text(L("log.address")).font(.caption).foregroundStyle(muted)
            Text(verbatim: address).font(.system(size: 13, weight: .medium, design: .monospaced))
              .textSelection(.enabled).fixedSize()
          }
        }
      }.frame(height: 28)
      VStack(spacing: 0) {
        HStack(spacing: 10) {
          Label(L("log.title"), systemImage: "list.bullet.rectangle").font(
            .system(size: 13, weight: .medium))
          Spacer()
          if let date = log.entries.last?.date {
            Text(Self.day.string(from: date))
              .font(.caption.monospacedDigit()).foregroundStyle(muted)
          }
          CopyMessageButton(log.plainText, title: L("log.copy"))
        }.padding(.horizontal, 14).frame(height: 36)
        Divider()
        SelectableLogView(entries: log.entries, language: languages.language)
      }
      .background(.white, in: RoundedRectangle(cornerRadius: 13))
      .overlay(RoundedRectangle(cornerRadius: 13).stroke(Color(red: 0.85, green: 0.88, blue: 0.93)))
    }.frame(minHeight: 200, maxHeight: .infinity)
  }
}

/// Read-only log text view that copies plain text, exposes Copy + Select All in its context
/// menu, and covers the full scroll viewport so clicks anywhere in the log area focus it.
private final class LogTextView: NSTextView {
  override var writablePasteboardTypes: [NSPasteboard.PasteboardType] { [.string] }

  override func menu(for event: NSEvent) -> NSMenu? {
    let menu = NSMenu()
    if selectedRange().length > 0 {
      menu.addItem(withTitle: L("menu.copy"), action: #selector(copy(_:)), keyEquivalent: "")
    }
    if !string.isEmpty {
      menu.addItem(withTitle: L("menu.all"), action: #selector(selectAll(_:)), keyEquivalent: "")
    }
    return menu.items.isEmpty ? nil : menu
  }
}

private final class LogScrollView: NSScrollView {
  override func layout() {
    super.layout()
    guard let textView = documentView as? NSTextView else { return }
    let height = contentSize.height
    if textView.minSize.height != height {
      textView.minSize = NSSize(width: 0, height: height)
      textView.sizeToFit()
    }
  }
}

/// Native read-only NSTextView so users can drag-select across lines, press Cmd+A and Cmd+C.
private struct SelectableLogView: NSViewRepresentable {
  let entries: [ConnectionLog.Entry]
  let language: String

  private static let clock: DateFormatter = {
    let f = DateFormatter()
    f.locale = Locale(identifier: "en_US_POSIX")
    f.dateFormat = "HH:mm:ss.SSS"
    return f
  }()
  private static let muted = NSColor(red: 0.32, green: 0.39, blue: 0.51, alpha: 1)
  private static let green = NSColor(red: 0.0, green: 0.46, blue: 0.32, alpha: 1)
  private static let timeFont = NSFont.monospacedSystemFont(ofSize: 11, weight: .regular)
  private static let bodyFont = NSFont.systemFont(ofSize: 12)

  final class Coordinator {
    var lastIDs: [Int] = []
    var lastLanguage = ""
    var focusedOnce = false
  }

  func makeCoordinator() -> Coordinator { Coordinator() }

  func makeNSView(context: Context) -> NSScrollView {
    let scrollView = LogScrollView()
    scrollView.hasVerticalScroller = true
    scrollView.hasHorizontalScroller = false
    scrollView.autohidesScrollers = true
    scrollView.drawsBackground = false
    scrollView.borderType = .noBorder

    let textView = LogTextView()
    textView.isEditable = false
    textView.isSelectable = true
    textView.isRichText = true
    textView.allowsUndo = false
    textView.drawsBackground = false
    textView.textContainerInset = NSSize(width: 10, height: 10)
    textView.minSize = .zero
    textView.maxSize = NSSize(
      width: CGFloat.greatestFiniteMagnitude, height: CGFloat.greatestFiniteMagnitude)
    textView.isVerticallyResizable = true
    textView.isHorizontallyResizable = false
    textView.autoresizingMask = [.width]
    textView.textContainer?.widthTracksTextView = true
    textView.textContainer?.containerSize = NSSize(
      width: scrollView.contentSize.width, height: CGFloat.greatestFiniteMagnitude)

    scrollView.documentView = textView
    return scrollView
  }

  func updateNSView(_ scrollView: NSScrollView, context: Context) {
    guard let textView = scrollView.documentView as? NSTextView else { return }
    if !context.coordinator.focusedOnce, let window = textView.window {
      context.coordinator.focusedOnce = true
      DispatchQueue.main.async {
        if window.firstResponder !== textView {
          window.makeFirstResponder(textView)
        }
      }
    }
    let ids = entries.map(\.id)
    guard context.coordinator.lastIDs != ids || context.coordinator.lastLanguage != language else {
      return
    }
    let newEntry = ids.last != context.coordinator.lastIDs.last && !ids.isEmpty
    let languageChanged = context.coordinator.lastLanguage != language
    context.coordinator.lastIDs = ids
    context.coordinator.lastLanguage = language

    let content = NSMutableAttributedString()
    let paragraph = NSMutableParagraphStyle()
    paragraph.paragraphSpacing = 6
    paragraph.headIndent = 90
    paragraph.firstLineHeadIndent = 0
    paragraph.tabStops = [NSTextTab(textAlignment: .left, location: 90)]

    for (index, row) in entries.enumerated() {
      let time = Self.clock.string(from: row.date) + "\t"
      content.append(
        NSAttributedString(
          string: time,
          attributes: [
            .font: Self.timeFont,
            .foregroundColor: Self.muted,
            .paragraphStyle: paragraph,
          ]))
      let color: NSColor
      switch row.kind {
      case .failure: color = .systemRed
      case .success: color = Self.green
      case .progress: color = .labelColor
      }
      let suffix = index + 1 < entries.count ? "\n" : ""
      content.append(
        NSAttributedString(
          string: row.text + suffix,
          attributes: [
            .font: Self.bodyFont,
            .foregroundColor: color,
            .paragraphStyle: paragraph,
          ]))
    }

    let previousSelection = textView.selectedRange()
    let hadSelection = previousSelection.length > 0 && !languageChanged
    textView.textStorage?.setAttributedString(content)
    let length = content.length
    if hadSelection {
      let location = min(previousSelection.location, length)
      let clamped = NSRange(
        location: location, length: min(previousSelection.length, length - location))
      textView.setSelectedRange(clamped)
    } else if newEntry {
      DispatchQueue.main.async { textView.scrollToEndOfDocument(nil) }
    }
  }
}
