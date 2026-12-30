// Render 1x and 2x Finder background artwork for the drag-to-Applications DMG.
import AppKit

guard CommandLine.arguments.count == 2 else {
  fputs("Usage: swift scripts/dmg-background.swift <output-dir>\n", stderr)
  exit(2)
}

let output = URL(fileURLWithPath: CommandLine.arguments[1], isDirectory: true)
try FileManager.default.createDirectory(at: output, withIntermediateDirectories: true)

func color(_ r: CGFloat, _ g: CGFloat, _ b: CGFloat, _ a: CGFloat = 1) -> NSColor {
  NSColor(srgbRed: r / 255, green: g / 255, blue: b / 255, alpha: a)
}

let width: CGFloat = 560
let height: CGFloat = 360

for density in [1, 2] {
  let pxW = Int(width) * density
  let pxH = Int(height) * density
  let rep = NSBitmapImageRep(
    bitmapDataPlanes: nil, pixelsWide: pxW, pixelsHigh: pxH,
    bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true, isPlanar: false,
    colorSpaceName: .calibratedRGB, bytesPerRow: 0, bitsPerPixel: 0)!
  rep.size = NSSize(width: width, height: height)

  let ctx = NSGraphicsContext(bitmapImageRep: rep)!
  NSGraphicsContext.saveGraphicsState()
  NSGraphicsContext.current = ctx
  ctx.imageInterpolation = .high

  // Base light canvas matching the app's window palette.
  color(245, 247, 252).setFill()
  NSRect(x: 0, y: 0, width: width, height: height).fill()

  // Top header banner (height 82 pt, top of 360 pt canvas).
  let bannerHeight: CGFloat = 82
  let bannerRect = NSRect(x: 0, y: height - bannerHeight, width: width, height: bannerHeight)
  NSGradient(
    starting: color(15, 48, 125),
    ending: color(25, 102, 214)
  )!.draw(in: bannerRect, angle: -18)

  // Subtle decorative wave curves matching ClientView.
  NSGraphicsContext.saveGraphicsState()
  NSBezierPath(rect: bannerRect).addClip()
  for i in 0..<8 {
    let n = CGFloat(i) * 6.5
    let wave = NSBezierPath()
    wave.move(to: NSPoint(x: width - 250, y: height - bannerHeight - 10 + n))
    wave.curve(
      to: NSPoint(x: width + 16, y: height + 14 - n),
      controlPoint1: NSPoint(x: width - 130, y: height - bannerHeight + 18 + n),
      controlPoint2: NSPoint(x: width - 90, y: height - 18 - n))
    wave.lineWidth = 1
    color(255, 255, 255, 0.11).setStroke()
    wave.stroke()
  }
  NSGraphicsContext.restoreGraphicsState()

  // Banner title & subtitle.
  let titleStyle = NSMutableParagraphStyle()
  titleStyle.alignment = .left
  let title = NSAttributedString(
    string: "iNodeClientRust",
    attributes: [
      .font: NSFont.systemFont(ofSize: 21, weight: .semibold),
      .foregroundColor: NSColor.white,
      .paragraphStyle: titleStyle,
    ])
  title.draw(at: NSPoint(x: 28, y: height - 46))

  let subtitle = NSAttributedString(
    string: "H3C SSL VPN  ·  OpenVPN  ·  Apple Silicon",
    attributes: [
      .font: NSFont.systemFont(ofSize: 11.5, weight: .medium),
      .foregroundColor: color(255, 255, 255, 0.82),
      .paragraphStyle: titleStyle,
    ])
  subtitle.draw(at: NSPoint(x: 28, y: height - 67))

  // Drop-zone cards centered around Finder icon coordinates:
  // Finder {155, 200} -> Cocoa y_center = 360 - 200 = 160 (shifted slightly down to enclose label)
  let cardW: CGFloat = 158
  let cardH: CGFloat = 156
  let cardY: CGFloat = 80
  let leftCard = NSBezierPath(
    roundedRect: NSRect(x: 155 - cardW / 2, y: cardY, width: cardW, height: cardH),
    xRadius: 16, yRadius: 16)
  NSColor.white.setFill()
  leftCard.fill()
  color(217, 224, 237).setStroke()
  leftCard.lineWidth = 1.25
  leftCard.stroke()

  let rightCard = NSBezierPath(
    roundedRect: NSRect(x: 405 - cardW / 2, y: cardY, width: cardW, height: cardH),
    xRadius: 16, yRadius: 16)
  color(235, 242, 254).setFill()
  rightCard.fill()
  color(20, 82, 199, 0.45).setStroke()
  rightCard.lineWidth = 1.5
  let dashes: [CGFloat] = [5, 4]
  rightCard.setLineDash(dashes, count: dashes.count, phase: 0)
  rightCard.stroke()

  // Center directional arrow badge guiding drag from left to right.
  let cx: CGFloat = width / 2
  let cy: CGFloat = cardY + cardH / 2 + 4
  let badgeR: CGFloat = 21
  let badge = NSBezierPath(
    ovalIn: NSRect(x: cx - badgeR, y: cy - badgeR, width: badgeR * 2, height: badgeR * 2))
  NSGradient(starting: color(18, 72, 184), ending: color(32, 114, 228))!.draw(in: badge, angle: 90)

  let arrow = NSBezierPath()
  arrow.move(to: NSPoint(x: cx - 8.5, y: cy))
  arrow.line(to: NSPoint(x: cx + 7.5, y: cy))
  arrow.move(to: NSPoint(x: cx + 1.5, y: cy + 6.5))
  arrow.line(to: NSPoint(x: cx + 8.5, y: cy))
  arrow.line(to: NSPoint(x: cx + 1.5, y: cy - 6.5))
  arrow.lineWidth = 2.6
  arrow.lineCapStyle = .round
  arrow.lineJoinStyle = .round
  NSColor.white.setStroke()
  arrow.stroke()

  // Bottom bilingual installation instruction.
  let hintStyle = NSMutableParagraphStyle()
  hintStyle.alignment = .center
  let hint = NSAttributedString(
    string: "Drag iNodeClientRust to Applications  ·  拖动应用图标到「应用程序」完成安装",
    attributes: [
      .font: NSFont.systemFont(ofSize: 12, weight: .medium),
      .foregroundColor: color(78, 96, 126),
      .paragraphStyle: hintStyle,
    ])
  hint.draw(in: NSRect(x: 20, y: 26, width: width - 40, height: 22))

  NSGraphicsContext.restoreGraphicsState()

  let name = density == 1 ? "background.png" : "background@2x.png"
  try rep.representation(using: .png, properties: [:])!.write(
    to: output.appendingPathComponent(name))
}
