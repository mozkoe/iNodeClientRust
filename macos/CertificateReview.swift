import SwiftUI

/// Retain only the user's original action, never a password or a keychain item.
struct FirstLogin {
  private let target: CertificateReview.Target
  private let account: String
  private let domain: String
  private let verify: Bool

  init?(profile: VPNProfile, verify: Bool, freshInput: Bool) {
    guard freshInput, profile.serverVerification == .system,
      !profile.username.trimmingCharacters(in: .whitespaces).isEmpty
    else { return nil }
    self.init(profile: profile, verify: verify)
  }

  init(profile: VPNProfile, verify: Bool) {
    target = CertificateReview.Target(profile)
    account = profile.username
    domain = profile.domain
    self.verify = verify
  }

  func action(for profile: VPNProfile, review: CertificateReview) -> Bool? {
    guard target == review.target else { return nil }
    return action(for: profile)
  }

  func action(for profile: VPNProfile) -> Bool? {
    guard target == CertificateReview.Target(profile),
      account.utf8.elementsEqual(profile.username.utf8),
      domain.utf8.elementsEqual(profile.domain.utf8)
    else { return nil }
    return verify
  }

  // Closing a review cancels its continuation. Only the current form may
  // retain a draft, and only for the same identity that opened the review.
  static func cancel(
    _ pending: inout FirstLogin?, profile: VPNProfile, password: inout String, edited: inout Bool
  ) {
    guard let original = pending else { return }
    pending = nil
    guard profile.saveUsername, profile.savePassword, original.action(for: profile) != nil else {
      password = ""
      edited = false
      return
    }
  }
}

/// An observation from a single failed handshake, kept out of the saved profile.
struct CertificateReview: Identifiable {
  struct Target: Equatable {
    let profileID: UUID
    let gateway: String
    let tls12Only: Bool
    let serverVerification: VPNProfile.ServerVerification
    let priorPin: String

    init(_ profile: VPNProfile) {
      profileID = profile.id
      gateway = profile.gateway
      tls12Only = profile.tls12Only
      serverVerification = profile.serverVerification
      priorPin = profile.pin
    }
  }

  let id = UUID()
  let target: Target
  let observed: String
  let dates: AppMessage?
  let failure: AppMessage

  var verification: VPNProfile.ServerVerification {
    target.serverVerification
  }

  // Only the public gateway endpoint and certificate details shown in the sheet.
  var diagnostics: String {
    [target.gateway, failure.text, dates?.text, "SHA-256  " + observed]
      .compactMap { $0 }.joined(separator: "\n")
  }

  var lifetimeRejected: Bool {
    ["engine.error.certificateLifetime", "engine.error.certificateLifetimeLater"].contains(
      failure.key)
  }

  var unchanged: Bool {
    VPNProfile.normalizedPin(target.priorPin) == observed
  }

  // A fingerprint received from the wire is for comparison only. The
  // candidate for a new check must come from an independent source.
  func candidate(_ input: String) -> VPNProfile? {
    guard verification == .pinned, !lifetimeRejected, !unchanged,
      let supplied = VPNProfile.normalizedPin(
        input.trimmingCharacters(in: .whitespacesAndNewlines)),
      supplied == observed
    else { return nil }
    var check = VPNProfile()
    check.id = target.profileID
    check.gateway = target.gateway
    check.tls12Only = target.tls12Only
    check.pin = supplied
    return check
  }

  func verifiedPin(
    input: String, checked: Bool, returned: String?, current: VPNProfile
  ) -> String? {
    guard checked, Target(current) == target, let candidate = candidate(input),
      candidate.pin == returned
    else { return nil }
    return candidate.pin
  }
}

struct CertificateDigest: View {
  @ObservedObject private var languages = LanguageStore.shared
  let hex: String
  var title: String? = nil

  var body: some View {
    let bytes = stride(from: 0, to: hex.count, by: 2).map {
      String(hex.dropFirst($0).prefix(2)).uppercased()
    }
    VStack(alignment: .leading, spacing: 5) {
      Text(title ?? L("cert.digestTitle")).font(.callout).foregroundStyle(.secondary)
      Text(
        [bytes.prefix(16), bytes.dropFirst(16)].map { $0.joined(separator: ":") }
          .joined(separator: "\n")
      )
      .font(.system(size: 12, design: .monospaced))
      .lineSpacing(3).fixedSize(horizontal: false, vertical: true)
      .accessibilityLabel(L("cert.digestLabel", hex))
    }
  }
}

/// A successful credential-free check. The stored record can only add a
/// comparison. Trust still comes from the system on every TLS connection.
struct GatewayApproval: Identifiable {
  let id = UUID()
  let attempt: FirstLogin
  let target: CertificateReview.Target
  let current: GatewayFingerprint
  let previous: GatewayFingerprint?
  let dates: AppMessage?
  let needsConfirmation: Bool
  let resume: Bool

  init?(
    attempt: FirstLogin, profile: VPNProfile, checkedTarget: CertificateReview.Target?,
    digest: String?, dates: AppMessage?, previous: GatewayFingerprint?, freshInput: Bool
  ) {
    guard profile.serverVerification == .system, let target = checkedTarget,
      target == CertificateReview.Target(profile), attempt.action(for: profile) != nil,
      let digest, VPNProfile.normalizedPin(digest) == digest
    else { return nil }
    self.attempt = attempt
    self.target = target
    self.dates = dates
    self.previous = previous
    current = GatewayFingerprint(sha256: digest, systemVerified: true)
    needsConfirmation = profile.needsGatewayReview || previous != current
    // A credential from Keychain is only reusable without re-entry when the
    // previously verified gateway is unchanged.
    resume =
      !needsConfirmation
      || (freshInput && !(previous?.systemVerified == true && previous != current))
  }

  var changed: Bool { previous.map { $0.sha256 != current.sha256 } ?? false }

  func matches(profile: VPNProfile, checkedTarget: CertificateReview.Target?, digest: String?)
    -> Bool
  {
    attempt.action(for: profile) != nil && target == checkedTarget && current.sha256 == digest
  }
}

struct GatewayApprovalSheet: View {
  @ObservedObject private var languages = LanguageStore.shared
  @Environment(\.dismiss) private var dismiss
  @State private var error: AppMessage?
  let review: GatewayApproval
  let verify: Bool
  let confirm: () throws -> Void

  var body: some View {
    VStack(alignment: .leading, spacing: 16) {
      HStack(spacing: 12) {
        Image(systemName: review.changed ? "exclamationmark.shield.fill" : "checkmark.shield.fill")
          .font(.system(size: 32)).foregroundStyle(review.changed ? Color.orange : Color.green)
        VStack(alignment: .leading, spacing: 4) {
          Text(review.changed ? L("cert.changedTitle") : L("client.confirmTitle")).font(
            .title2.bold())
          Text(verbatim: review.target.gateway).textSelection(.enabled).foregroundStyle(.secondary)
        }
      }
      Text(L("client.confirmBody")).fixedSize(horizontal: false, vertical: true)
      VStack(alignment: .leading, spacing: 10) {
        if let dates = review.dates { Text(dates.text).font(.callout.monospacedDigit()) }
        CertificateDigest(hex: review.current.sha256)
        if review.changed, let prior = review.previous {
          Divider()
          CertificateDigest(hex: prior.sha256, title: prior.title)
        }
      }.textSelection(.enabled)
        .padding(14).frame(maxWidth: .infinity, alignment: .leading)
        .background(.quaternary.opacity(0.6), in: RoundedRectangle(cornerRadius: 10))
      if review.changed {
        Text(L("cert.changeHint")).font(.callout).fixedSize(horizontal: false, vertical: true)
      }
      if !review.resume {
        Text(L("cert.requireInput")).font(.callout).foregroundStyle(.secondary)
      }
      if let error { CopyableErrorMessage(text: error.text).foregroundStyle(.red) }
      HStack {
        Spacer()
        Button(L("client.cancel")) { dismiss() }.keyboardShortcut(.cancelAction)
        Button(
          review.resume
            ? (verify ? L("cert.saveTest") : L("cert.saveConnect")) : L("client.confirm")
        ) {
          do {
            try confirm()
            dismiss()
          } catch { self.error = AppMessage(error: error) }
        }.buttonStyle(.borderedProminent)
      }
    }.padding(24).frame(width: 492)
  }
}

extension GatewayFingerprint {
  var title: String { systemVerified ? L("cert.savedVerified") : L("cert.savedObservation") }
}

/// A rejected handshake can be remembered for comparison only. This view
/// has no login callback, trusted-pin binding or access to the user's password.
private struct RejectedCertificateRecord: View {
  let review: CertificateReview
  let records: LocalConfig
  @State private var previous: GatewayFingerprint?
  @State private var loaded = false
  @State private var error: AppMessage?

  var body: some View {
    VStack(alignment: .leading, spacing: 7) {
      if let error {
        CopyableErrorMessage(text: error.text).foregroundStyle(.red)
      } else if loaded {
        if let previous, previous.sha256 == review.observed {
          Label(L("cert.observationMatches"), systemImage: "doc.text.magnifyingglass")
        } else if previous?.systemVerified == true {
          Label(L("cert.keepVerified"), systemImage: "exclamationmark.triangle")
        } else {
          HStack(alignment: .firstTextBaseline, spacing: 12) {
            Text(previous == nil ? L("cert.observeHint") : L("cert.replaceObservation"))
              .fixedSize(horizontal: false, vertical: true)
              .frame(maxWidth: .infinity, alignment: .leading)
            Button(previous == nil ? L("cert.observe") : L("cert.updateObservation")) {
              do {
                let record = GatewayFingerprint(sha256: review.observed, systemVerified: false)
                try records.saveFingerprint(record, for: review.target.gateway, replacing: previous)
                previous = record
              } catch { self.error = AppMessage(error: error) }
            }.fixedSize()
          }
        }
      }
    }.font(.callout).foregroundStyle(.secondary)
      .fixedSize(horizontal: false, vertical: true)
      .onAppear {
        do {
          previous = try records.fingerprint(for: review.target.gateway)
          loaded = true
        } catch { self.error = AppMessage(error: error) }
      }
  }
}

struct CertificateReviewSheet: View {
  @ObservedObject private var languages = LanguageStore.shared
  let review: CertificateReview
  let records: LocalConfig
  let profile: VPNProfile
  let retainsDraft: Bool
  let apply: (String) -> Void
  @Environment(\.dismiss) private var dismiss
  @StateObject private var probe = Engine()
  @State private var expected = ""
  @State private var changed = false
  @FocusState private var editing: Bool

  private var lifetimeRejected: Bool {
    review.lifetimeRejected || probe.status?.key == "engine.error.certificateLifetime"
  }
  private var canReview: Bool {
    review.verification == .pinned && !lifetimeRejected && !review.unchanged
  }

  private var candidate: VPNProfile? { review.candidate(expected) }
  private var hasError: Bool {
    changed || probe.problem || (!expected.isEmpty && candidate == nil)
  }
  private var message: String {
    if changed {
      let warning = L("cert.changedDuringCheck")
      return probe.problem ? warning + "\n" + probe.message : warning
    }
    if probe.running { return L("cert.checking") }
    if probe.problem { return probe.message }
    if expected.isEmpty { return L("cert.reenter") }
    if candidate != nil { return L("cert.match") }
    if VPNProfile.normalizedPin(expected.trimmingCharacters(in: .whitespacesAndNewlines)) == nil {
      return L("cert.incomplete")
    }
    return L("cert.mismatch")
  }

  var body: some View {
    VStack(alignment: .leading, spacing: 16) {
      HStack(spacing: 12) {
        Image(systemName: "exclamationmark.shield.fill")
          .font(.system(size: 32)).foregroundStyle(.orange).accessibilityHidden(true)
        VStack(alignment: .leading, spacing: 3) {
          Text(
            review.target.priorPin.isEmpty || review.unchanged
              ? L("cert.title") : L("cert.changedTitle")
          )
          .font(.title2.bold())
          Text(verbatim: review.target.gateway).font(.callout).foregroundStyle(.secondary)
            .lineLimit(3).fixedSize(horizontal: false, vertical: true)
          Text(L("cert.verificationUsed", review.verification.title))
          .font(.callout)
        }
      }
      CopyableErrorMessage(
        text: probe.status?.key == "engine.error.certificateLifetime"
          ? probe.message : review.failure.text)
      VStack(alignment: .leading, spacing: 10) {
        if let dates = review.dates { Text(dates.text).font(.callout.monospacedDigit()) }
        CertificateDigest(hex: review.observed)
      }
      .textSelection(.enabled)
      .padding(14).frame(maxWidth: .infinity, alignment: .leading)
      .background(.quaternary.opacity(0.6), in: RoundedRectangle(cornerRadius: 10))
      if review.verification == .system && !changed {
        RejectedCertificateRecord(review: review, records: records)
          .disabled(probe.running)
      }
      if lifetimeRejected {
        Label(L("cert.replaceTitle"), systemImage: "person.crop.circle.badge.exclamationmark")
          .font(.headline)
        Text(L("cert.replaceHelp")).foregroundStyle(.secondary)
          .fixedSize(horizontal: false, vertical: true)
          .textSelection(.enabled)
      } else if review.unchanged {
        CopyableErrorMessage(text: L("cert.unchanged"))
      } else if canReview {
        VStack(alignment: .leading, spacing: 7) {
          Text(L("cert.adminTitle")).font(.headline)
          Text(L("cert.adminHint"))
            .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
          TextField(L("cert.adminPlaceholder"), text: $expected, axis: .vertical)
            .font(.system(.body, design: .monospaced)).lineLimit(2...3)
            .focused($editing).autocorrectionDisabled().disabled(probe.running || changed)
            .onChange(of: expected) { _, _ in probe.clearCheck() }
          if hasError && !probe.running {
            CopyableErrorMessage(text: message).font(.callout).foregroundStyle(.red)
          } else if !message.isEmpty {
            Text(message).font(.callout).foregroundStyle(.secondary)
              .fixedSize(horizontal: false, vertical: true)
          }
        }
      }
      if retainsDraft {
        Text(L("cert.passwordRetained", L("client.save")))
          .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
      }
      HStack {
        CopyMessageButton(review.diagnostics, title: L("cert.copyDiagnostics"))
        if probe.running { ProgressView().controlSize(.small) }
        Spacer()
        Button(canReview ? L("cert.cancel") : L("cert.close")) {
          cancel()
          dismiss()
        }.keyboardShortcut(.cancelAction)
        if canReview {
          Button(L("cert.apply")) {
            guard let candidate, !probe.running, !changed else { return }
            probe.checkCertificate(profile: candidate)
            if probe.running { probe.onFinish = finishCheck }
          }
          .disabled(candidate == nil || probe.running || changed)
          .keyboardShortcut(.defaultAction)
        }
      }
    }.padding(24).frame(width: 508)
      .onAppear { editing = canReview }
      .onDisappear { cancel() }
  }

  private func finishCheck() {
    if let returned = probe.certificateFingerprint, returned != review.observed {
      changed = true
      return
    }
    guard
      let pin = review.verifiedPin(
        input: expected, checked: probe.certificateVerified && !probe.problem,
        returned: probe.certificateFingerprint, current: profile)
    else {
      if !probe.problem { probe.notice(AppMessage("cert.unconfirmed"), error: true) }
      return
    }
    apply(pin)
    dismiss()
  }

  private func cancel() {
    probe.onFinish = nil
    probe.stop()
  }
}
