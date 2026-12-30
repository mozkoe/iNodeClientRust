import SwiftUI

/// The language is global to the application, independent of the current VPN.
final class LanguageStore: ObservableObject {
  struct Catalog: Decodable, Identifiable {
    let id: String
    let name: String
    let strings: [String: String]
  }

  static let defaultID = "en"
  private static let key = "InterfaceLanguage"
  private static let placeholders = try! NSRegularExpression(pattern: #"\{([0-9]+)\}"#)
  static let shared: LanguageStore = {
    #if PROFILE_TEST || PASSWORD_INPUT_TEST || PREVIEW
      return LanguageStore(directory: URL(fileURLWithPath: "macos/Locales"), defaults: nil)
    #else
      let resources = Bundle.main.resourceURL!.appendingPathComponent("Locales")
      let test = ["--test-loopback", "--check-ovpn"].contains(
        CommandLine.arguments.dropFirst().first ?? "")
      return LanguageStore(directory: resources, defaults: test ? nil : .standard)
    #endif
  }()

  let catalogs: [Catalog]
  private let defaults: UserDefaults?
  @Published private(set) var language: String
  var didChange: (() -> Void)?

  init(directory: URL, defaults: UserDefaults?) {
    self.defaults = defaults
    let files =
      (try? FileManager.default.contentsOfDirectory(
        at: directory, includingPropertiesForKeys: nil, options: .skipsHiddenFiles)) ?? []
    let loaded = files.compactMap { file -> Catalog? in
      guard file.pathExtension == "json", let data = try? Data(contentsOf: file),
        let pack = try? JSONDecoder().decode(Catalog.self, from: data),
        pack.id == file.deletingPathExtension().lastPathComponent, !pack.name.isEmpty
      else { return nil }
      return pack
    }
    guard let base = loaded.first(where: { $0.id == Self.defaultID }) else {
      preconditionFailure("Missing built-in English language catalog")
    }
    catalogs = [base] + loaded.filter { $0.id != base.id }.sorted { $0.id < $1.id }
    let saved = defaults?.string(forKey: Self.key) ?? Self.defaultID
    language = loaded.contains { $0.id == saved } ? saved : Self.defaultID
  }

  func select(_ id: String) {
    guard id != language, catalogs.contains(where: { $0.id == id }) else { return }
    language = id
    defaults?.set(id, forKey: Self.key)
    didChange?()
  }

  func string(_ key: String, _ args: [String] = []) -> String {
    let text =
      catalogs.first(where: { $0.id == language })?.strings[key]
      ?? catalogs[0].strings[key] ?? key
    guard !args.isEmpty else { return text }
    // Substitute tokens only from the template, never from an inserted value.
    let value = NSMutableString(string: text)
    for m in Self.placeholders.matches(in: text, range: NSRange(text.startIndex..., in: text))
      .reversed()
    {
      if let i = Int(value.substring(with: m.range(at: 1))), args.indices.contains(i) {
        value.replaceCharacters(in: m.range, with: args[i])
      }
    }
    return value as String
  }
}

func L(_ key: String, _ args: String...) -> String {
  LanguageStore.shared.string(key, args)
}

/// Keep the translation key and its arguments until display time. Two keys
/// may have identical wording in one language but different translations.
struct AppMessage: LocalizedError, Equatable {
  let key: String
  let arguments: [String]

  init(_ key: String, _ arguments: String...) {
    self.key = key
    self.arguments = arguments
  }

  init(_ key: String, arguments: [String]) {
    self.key = key
    self.arguments = arguments
  }

  init(error: Error) {
    self = (error as? AppMessage) ?? AppMessage("config.unavailable")
  }

  var text: String { LanguageStore.shared.string(key, arguments) }
  var errorDescription: String? { text }
}

struct LanguagePicker: View {
  @ObservedObject private var languages = LanguageStore.shared

  var body: some View {
    GridRow {
      Text(L("language.label"))
      Picker(
        L("language.label"),
        selection: Binding(
          get: { languages.language }, set: { languages.select($0) })
      ) {
        ForEach(languages.catalogs) { catalog in Text(verbatim: catalog.name).tag(catalog.id) }
      }.labelsHidden()
    }
  }
}
