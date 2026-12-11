import AppKit

let folder = URL(fileURLWithPath: CommandLine.arguments[1])
let colorSpace = CGColorSpace(name: CGColorSpace.sRGB)!
func color(_ r: CGFloat, _ g: CGFloat, _ b: CGFloat, _ a: CGFloat = 1) -> CGColor {
    CGColor(srgbRed: r, green: g, blue: b, alpha: a)
}

func ring(_ ctx: CGContext, _ center: CGPoint, _ radius: CGFloat, _ fill: CGColor, _ line: CGColor, _ width: CGFloat) {
    let shape = CGRect(x: center.x - radius, y: center.y - radius, width: 2 * radius, height: 2 * radius)
    ctx.setFillColor(fill)
    ctx.fillEllipse(in: shape)
    ctx.setLineWidth(width)
    ctx.setStrokeColor(line)
    ctx.strokeEllipse(in: shape)
}

func draw(_ pixels: Int, _ name: String) throws {
    let ctx = CGContext(data: nil, width: pixels, height: pixels, bitsPerComponent: 8, bytesPerRow: pixels * 4,
                        space: colorSpace, bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue)!
    let scale = CGFloat(pixels) / 1024
    ctx.scaleBy(x: scale, y: scale)
    let base = CGRect(x: 62, y: 62, width: 900, height: 900)
    let frame = CGPath(roundedRect: base, cornerWidth: 206, cornerHeight: 206, transform: nil)
    ctx.addPath(frame)
    ctx.clip()
    let gradient = CGGradient(colorsSpace: colorSpace, colors: [color(0.09, 0.11, 0.19), color(0.20, 0.19, 0.35)] as CFArray, locations: [0, 1])!
    ctx.drawLinearGradient(gradient, start: CGPoint(x: 910, y: 100), end: CGPoint(x: 260, y: 930), options: [.drawsBeforeStartLocation, .drawsAfterEndLocation])
    ctx.addPath(frame)
    ctx.setStrokeColor(color(0.54, 0.52, 0.74, 0.52))
    ctx.setLineWidth(12)
    ctx.strokePath()
    let core = CGPoint(x: 512, y: 512)
    let points = [CGPoint(x: 308, y: 680), CGPoint(x: 716, y: 680), CGPoint(x: 308, y: 344), CGPoint(x: 716, y: 344)]
    ctx.setStrokeColor(color(0.62, 0.61, 0.96, 0.85))
    ctx.setLineWidth(13)
    for point in points { ctx.move(to: core); ctx.addLine(to: point); ctx.strokePath() }
    for (i, point) in points.enumerated() {
        ring(ctx, point, 67, color(0.12, 0.13, 0.23), color(0.68, 0.66, 0.99), 10)
        if i == 0 || i == 3 {
            ring(ctx, CGPoint(x: point.x + 48, y: point.y + 48), 18, color(0.54, 0.91, 0.77), color(0.12, 0.13, 0.23), 7)
        }
    }
    ring(ctx, core, 121, color(0.14, 0.16, 0.29), color(0.78, 0.77, 1), 13)
    let gateway = CGPath(roundedRect: CGRect(x: 445, y: 475, width: 134, height: 74), cornerWidth: 17, cornerHeight: 17, transform: nil)
    ctx.addPath(gateway)
    ctx.setStrokeColor(color(0.86, 0.86, 0.99))
    ctx.setLineWidth(11)
    ctx.strokePath()
    for x in [475, 502] {
        ctx.setFillColor(color(0.78, 0.77, 0.99))
        ctx.fillEllipse(in: CGRect(x: x, y: 506, width: 12, height: 12))
    }
    let image = NSBitmapImageRep(cgImage: ctx.makeImage()!)
    try image.representation(using: .png, properties: [:])!.write(to: folder.appendingPathComponent("\(name).png"))
}

for size in [16, 32, 128, 256, 512] {
    try draw(size, "icon_\(size)x\(size)")
    try draw(size * 2, "icon_\(size)x\(size)@2x")
}
