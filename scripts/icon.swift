// Render original vector artwork at each native macOS icon density.
import AppKit

let output = URL(fileURLWithPath: CommandLine.arguments[1], isDirectory: true)
try FileManager.default.createDirectory(at: output, withIntermediateDirectories: true)
func blue(_ r: CGFloat, _ g: CGFloat, _ b: CGFloat) -> NSColor {
  NSColor(srgbRed: r / 255, green: g / 255, blue: b / 255, alpha: 1)
}
for side in [16, 32, 128, 256, 512] {
  for density in [1, 2] {
    let pixels = side * density
    let rep = NSBitmapImageRep(
      bitmapDataPlanes: nil, pixelsWide: pixels, pixelsHigh: pixels,
      bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true, isPlanar: false,
      colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
    let ctx = NSGraphicsContext(bitmapImageRep: rep)!
    NSGraphicsContext.saveGraphicsState()
    NSGraphicsContext.current = ctx
    let scale = CGFloat(pixels) / 1024
    ctx.cgContext.scaleBy(x: scale, y: scale)
    let outer = NSBezierPath(
      roundedRect: NSRect(x: 94, y: 94, width: 836, height: 836), xRadius: 190, yRadius: 190)
    NSGraphicsContext.saveGraphicsState()
    let shadow = NSShadow()
    shadow.shadowBlurRadius = 20 * scale
    shadow.shadowOffset = NSSize(width: 0, height: -12 * scale)
    shadow.shadowColor = NSColor.black.withAlphaComponent(0.26)
    shadow.set()
    blue(12, 53, 119).setFill()
    outer.fill()
    NSGraphicsContext.restoreGraphicsState()
    NSGradient(colors: [blue(10, 49, 135), blue(24, 102, 234), blue(99, 208, 255)])!.draw(
      in: outer, angle: 60)
    NSGraphicsContext.saveGraphicsState()
    outer.addClip()
    for i in 0..<8 {
      let curve = NSBezierPath()
      let n = CGFloat(i) * 32
      curve.move(to: NSPoint(x: 0, y: 160 + n))
      curve.curve(
        to: NSPoint(x: 1024, y: 500 + n), controlPoint1: NSPoint(x: 300, y: 560 + n),
        controlPoint2: NSPoint(x: 700, y: 140 + n))
      curve.lineWidth = 5
      NSColor.white.withAlphaComponent(0.12).setStroke()
      curve.stroke()
    }
    NSGraphicsContext.restoreGraphicsState()
    let shield = NSBezierPath()
    shield.move(to: NSPoint(x: 512, y: 806))
    shield.line(to: NSPoint(x: 757, y: 713))
    shield.line(to: NSPoint(x: 757, y: 525))
    shield.curve(
      to: NSPoint(x: 512, y: 218), controlPoint1: NSPoint(x: 757, y: 376),
      controlPoint2: NSPoint(x: 663, y: 284))
    shield.curve(
      to: NSPoint(x: 267, y: 525), controlPoint1: NSPoint(x: 361, y: 284),
      controlPoint2: NSPoint(x: 267, y: 376))
    shield.line(to: NSPoint(x: 267, y: 713))
    shield.close()
    shield.lineJoinStyle = .round
    shield.lineWidth = 40
    NSColor.white.set()
    shield.fill()
    shield.stroke()
    let arch = NSBezierPath()
    arch.move(to: NSPoint(x: 421, y: 510))
    arch.line(to: NSPoint(x: 421, y: 560))
    arch.appendArc(
      withCenter: NSPoint(x: 512, y: 560), radius: 91, startAngle: 180, endAngle: 0, clockwise: true
    )
    arch.line(to: NSPoint(x: 603, y: 510))
    arch.lineWidth = 48
    blue(23, 86, 194).setStroke()
    arch.stroke()
    let lock = NSBezierPath(
      roundedRect: NSRect(x: 368, y: 376, width: 288, height: 170), xRadius: 44, yRadius: 44)
    NSGradient(starting: blue(13, 52, 142), ending: blue(29, 113, 236))!.draw(in: lock, angle: 90)
    NSColor.white.setFill()
    NSBezierPath(ovalIn: NSRect(x: 482, y: 446, width: 60, height: 60)).fill()
    NSBezierPath(
      roundedRect: NSRect(x: 498, y: 411, width: 28, height: 68), xRadius: 14, yRadius: 14
    ).fill()
    NSGraphicsContext.restoreGraphicsState()
    let name = "icon_\(side)x\(side)" + (density == 2 ? "@2x" : "") + ".png"
    try rep.representation(using: .png, properties: [:])!.write(
      to: output.appendingPathComponent(name))
  }
}
