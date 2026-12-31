import AppKit
import SwiftUI

/// Read the notices shipped in this exact app bundle, including vendored components.
private struct LicenseNotice: Identifiable {
  enum ID: CaseIterable { case app, core, openssl, asio, lz4, rust }
  let id: ID
  let component: String
  let license: String
  let text: String

  var title: String { id == .rust ? L("about.rust") : component }
  var subtitle: String { id == .rust ? L("about.multiple") : license }

  static let all: [LicenseNotice] = {
    func resource(_ name: String) -> String {
      guard let file = Bundle.main.url(forResource: name, withExtension: nil) else { return "" }
      return (try? String(contentsOf: file, encoding: .utf8)) ?? ""
    }

    let credits = resource("OpenVPN-CREDITS.txt").components(separatedBy: .newlines)
    let sections = resource("OpenVPN-LICENSE.txt").components(separatedBy: "\n--- ")
    let componentPrefixes = ["OpenVPN 3 Core ", "Asio ", "OpenSSL ", "LZ4 "]
    func component(_ id: ID, _ name: String, _ directory: String, _ license: String)
      -> LicenseNotice
    {
      let index = credits.firstIndex { $0.hasPrefix(name + " ") }
      let header = index.map { credits[$0] } ?? name
      let title = String(header.prefix { $0 != "," })
      let files = sections.filter { $0.hasPrefix(directory + "/") }
      // Lead with the license selected by the build. Include every other notice too.
      let parts =
        files.filter { $0.hasPrefix("openvpn3/LICENSES/MPL-2.0.txt") }
        + files.filter { !$0.hasPrefix("openvpn3/LICENSES/MPL-2.0.txt") }
      let authors: String = {
        guard let start = index else { return "" }
        let rest = credits[(start + 1)...]
        let nextHeader = rest.firstIndex { line in
          line.isEmpty || componentPrefixes.contains { line.hasPrefix($0) }
        } ?? credits.endIndex
        return credits[start..<nextHeader].joined(separator: "\n")
      }()
      let content = parts.map { "--- " + $0 }.joined(separator: "\n")
      return LicenseNotice(
        id: id, component: title, license: license,
        text: content.isEmpty ? "" : authors + "\n\n" + content)
    }

    return [
      LicenseNotice(
        id: .app, component: AboutView.appName, license: "BSD 2-Clause", text: resource("LICENSE")),
      component(.core, "OpenVPN 3 Core", "openvpn3", "MPL 2.0"),
      component(.openssl, "OpenSSL", "openssl", "Apache 2.0"),
      component(.asio, "Asio", "asio", "Boost 1.0"),
      component(.lz4, "LZ4", "lz4", "BSD 2-Clause"),
      LicenseNotice(
        id: .rust, component: "", license: "", text: resource("THIRD-PARTY-NOTICES.txt")),
    ]
  }()
}

struct AboutView: View {
  @ObservedObject private var languages = LanguageStore.shared
  @ObservedObject var updater: AppUpdater
  var vpnActive = false
  var daemonBusy = false
  @State private var selected: LicenseNotice?
  nonisolated static var appName: String {
    Bundle.main.object(forInfoDictionaryKey: "CFBundleName") as? String ?? "iNodeClientRust"
  }

  private var version: String {
    let release = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String
    let build = Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String
    return L("about.version", release ?? "—", build ?? "—")
  }

  private var serviceVersionText: String? {
    Bundle.main.object(forInfoDictionaryKey: "VPNServiceVersion") as? String
  }

  private var buildTimeText: String {
    AppUpdater.buildDate.map(AppUpdater.formatDate) ?? "—"
  }

  private var repositoryURL: URL { AppUpdater.repositoryURL }

  var body: some View {
    if let selected {
      VStack(alignment: .leading, spacing: 12) {
        HStack {
          Button {
            self.selected = nil
          } label: {
            Label(L("about.back"), systemImage: "chevron.left")
          }.buttonStyle(.link)
          Spacer()
          if !selected.text.isEmpty { CopyMessageButton(selected.text, title: L("about.copy")) }
        }
        Text(verbatim: selected.title).font(.headline)
        if selected.text.isEmpty {
          Text(L("about.unavailable")).foregroundStyle(.secondary)
        } else {
          LicenseText(text: selected.text)
            .clipShape(RoundedRectangle(cornerRadius: 8))
            .overlay(RoundedRectangle(cornerRadius: 8).stroke(.quaternary))
        }
      }.frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
    } else {
      ScrollView {
        VStack(alignment: .leading, spacing: 16) {
          HStack(alignment: .top, spacing: 14) {
            Image(nsImage: NSApp.applicationIconImage).resizable().scaledToFit()
              .frame(width: 66, height: 66).accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 5) {
              Text(verbatim: Self.appName).font(.title2.bold())
              Text(verbatim: version).foregroundStyle(.secondary).monospacedDigit()
              if let serviceVersionText {
                HStack(spacing: 6) {
                  Text(L("about.serviceVersion")).foregroundStyle(.secondary)
                  Text(verbatim: serviceVersionText).monospacedDigit().textSelection(.enabled)
                }
                .font(.callout)
              }
              HStack(spacing: 6) {
                Text(L("about.updatedAt")).foregroundStyle(.secondary)
                Text(verbatim: buildTimeText).monospacedDigit().textSelection(.enabled)
              }
              .font(.callout)
              HStack(spacing: 6) {
                Text(L("about.github")).foregroundStyle(.secondary)
                Button {
                  NSWorkspace.shared.open(repositoryURL)
                } label: {
                  Text(verbatim: repositoryURL.absoluteString)
                    .lineLimit(1).truncationMode(.middle)
                }
                .buttonStyle(.link)
              }
              .font(.callout)
            }
          }
          updateSection
          Text(L("about.licenses")).font(.headline)
          GroupBox {
            VStack(spacing: 0) {
              ForEach(LicenseNotice.all) { item in
                if item.id != .app { Divider() }
                Button {
                  selected = item
                } label: {
                  HStack(spacing: 10) {
                    Text(verbatim: item.title)
                    Spacer()
                    Text(verbatim: item.subtitle).foregroundStyle(.secondary)
                    Image(systemName: "chevron.right").font(.caption.bold()).foregroundStyle(
                      .tertiary)
                  }.padding(.horizontal, 9).frame(height: 41).contentShape(Rectangle())
                }.buttonStyle(.plain)
              }
            }
          }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
      }
      .scrollBounceBehavior(.basedOnSize)
    }
  }

  @ViewBuilder private var updateSection: some View {
    VStack(alignment: .leading, spacing: 8) {
      Label(L("update.title"), systemImage: "arrow.down.circle").font(.headline)
      GroupBox {
        VStack(alignment: .leading, spacing: 10) {
          switch updater.state {
          case .idle:
            HStack(spacing: 10) {
              Text(L("update.idleHint"))
                .font(.callout).foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
              Spacer()
              Button(L("update.check")) { updater.checkForUpdates() }
                .buttonStyle(.bordered)
            }
          case .checking:
            HStack(spacing: 8) {
              ProgressView().controlSize(.small)
              Text(L("update.checking")).font(.callout).foregroundStyle(.secondary)
              Spacer()
            }
          case .upToDate(let latest, let publishedAt):
            HStack(spacing: 10) {
              Image(systemName: "checkmark.circle.fill").foregroundStyle(.green)
              VStack(alignment: .leading, spacing: 2) {
                Text(L("update.upToDate", latest)).font(.callout)
                if let publishedAt {
                  Text(L("update.publishedAt", AppUpdater.formatDate(publishedAt)))
                    .font(.caption).foregroundStyle(.secondary).monospacedDigit()
                }
              }
              Spacer()
              Button(L("update.check")) { updater.checkForUpdates() }
                .buttonStyle(.bordered)
            }
          case .available(let candidate):
            HStack(spacing: 8) {
              Image(systemName: "sparkles").foregroundStyle(Color.accentColor)
              Text(L("update.available", candidate.version.raw))
                .font(.callout.weight(.semibold))
              Spacer()
              Button(L("update.check")) { updater.checkForUpdates() }
                .buttonStyle(.bordered)
            }
            Grid(alignment: .leading, horizontalSpacing: 16, verticalSpacing: 4) {
              if let publishedAt = candidate.publishedAt {
                GridRow {
                  Text(L("update.releaseDateLabel")).foregroundStyle(.secondary)
                  Text(verbatim: AppUpdater.formatDate(publishedAt)).monospacedDigit()
                }
              }
              if let kind = candidate.packageKind, let asset = candidate.asset {
                GridRow {
                  Text(L("update.packageLabel")).foregroundStyle(.secondary)
                  Text(packageDescription(kind: kind, size: asset.size))
                }
              }
            }
            .font(.callout)
            if !candidate.notes.isEmpty {
              ScrollView {
                Text(verbatim: candidate.notes)
                  .font(.caption)
                  .foregroundStyle(.secondary)
                  .frame(maxWidth: .infinity, alignment: .leading)
                  .textSelection(.enabled)
              }
              .frame(maxHeight: 72)
              .padding(8)
              .background(Color.primary.opacity(0.04), in: RoundedRectangle(cornerRadius: 6))
            }
            HStack(spacing: 10) {
              if candidate.asset != nil {
                Button(L("update.installNow")) { updater.installUpdate(candidate) }
                  .buttonStyle(.borderedProminent)
                  .disabled(vpnActive || daemonBusy)
              }
              Button(L("update.openRelease")) {
                NSWorkspace.shared.open(candidate.releaseURL)
              }
              .buttonStyle(.bordered)
              Spacer()
            }
            if vpnActive {
              Text(L("update.disconnectFirst"))
                .font(.caption).foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            }
          case .downloading(let kind, let progress, let received, let total):
            VStack(alignment: .leading, spacing: 6) {
              HStack {
                Text(
                  kind == .delta ? L("update.downloadingDelta") : L("update.downloadingFull")
                )
                .font(.callout)
                Spacer()
                Text(
                  verbatim:
                    "\(AppUpdater.formatByteCount(received)) / \(AppUpdater.formatByteCount(total))"
                )
                .font(.caption.monospacedDigit()).foregroundStyle(.secondary)
                Button(L("settings.cancel")) { updater.cancel() }
                  .buttonStyle(.bordered).controlSize(.small)
              }
              ProgressView(value: progress)
            }
          case .applying(let stageKey):
            HStack(spacing: 8) {
              ProgressView().controlSize(.small)
              Text(L(stageKey)).font(.callout).foregroundStyle(.secondary)
              Spacer()
            }
          case .failed(let message):
            VStack(alignment: .leading, spacing: 8) {
              CopyableErrorMessage(text: message.text).font(.callout).foregroundStyle(.red)
              HStack(spacing: 10) {
                Button(L("update.retry")) { updater.checkForUpdates() }
                  .buttonStyle(.bordered)
                Button(L("update.openRelease")) {
                  NSWorkspace.shared.open(repositoryURL.appending(path: "releases"))
                }
                .buttonStyle(.bordered)
                Spacer()
              }
            }
          }
        }
        .frame(maxWidth: .infinity, alignment: .leading).padding(10)
      }
    }
  }

  private func packageDescription(kind: UpdatePackageKind, size: Int64) -> String {
    let formatted = AppUpdater.formatByteCount(size)
    switch kind {
    case .delta: return L("update.packageDelta", formatted)
    case .zip: return L("update.packageZip", formatted)
    case .dmg: return L("update.packageDmg", formatted)
    }
  }
}

/// AppKit keeps the large Rust notice scrollable and supports Select All and Copy.
private struct LicenseText: NSViewRepresentable {
  let text: String

  func makeNSView(context: Context) -> NSScrollView {
    let scroll = NSTextView.scrollableTextView()
    if let view = scroll.documentView as? NSTextView {
      view.isEditable = false
      view.isSelectable = true
      view.isRichText = false
      view.font = NSFont.monospacedSystemFont(ofSize: 12, weight: .regular)
      view.textContainerInset = NSSize(width: 10, height: 12)
    }
    return scroll
  }

  func updateNSView(_ view: NSScrollView, context: Context) {
    guard let content = view.documentView as? NSTextView, content.string != text else { return }
    content.string = text
    content.scrollToBeginningOfDocument(nil)
  }
}
