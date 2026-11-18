import Foundation
import CoreGraphics
import ImageIO
import UniformTypeIdentifiers

let S: CGFloat = 1024
let cs = CGColorSpaceCreateDeviceRGB()
guard let ctx = CGContext(data: nil, width: Int(S), height: Int(S), bitsPerComponent: 8,
                          bytesPerRow: 0, space: cs,
                          bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue) else {
    exit(1)
}

func rgb(_ r: CGFloat, _ g: CGFloat, _ b: CGFloat, _ a: CGFloat = 1) -> CGColor {
    CGColor(red: r/255, green: g/255, blue: b/255, alpha: a)
}

// 画布内边距（macOS 图标规范：内容占约 82%）
let inset: CGFloat = S * 0.09
let rect = CGRect(x: inset, y: inset, width: S - inset*2, height: S - inset*2)
let radius: CGFloat = rect.width * 0.2237

// 背景：深海军蓝渐变
ctx.saveGState()
let bgPath = CGPath(roundedRect: rect, cornerWidth: radius, cornerHeight: radius, transform: nil)
ctx.addPath(bgPath)
ctx.clip()
let grad = CGGradient(colorsSpace: cs,
                      colors: [rgb(28, 42, 74), rgb(12, 18, 34)] as CFArray,
                      locations: [0, 1])!
ctx.drawLinearGradient(grad,
                       start: CGPoint(x: rect.minX, y: rect.maxY),
                       end: CGPoint(x: rect.maxX, y: rect.minY),
                       options: [])
// 顶部微光
let glow = CGGradient(colorsSpace: cs,
                      colors: [rgb(90, 130, 200, 0.35), rgb(90, 130, 200, 0)] as CFArray,
                      locations: [0, 1])!
ctx.drawRadialGradient(glow,
                       startCenter: CGPoint(x: S/2, y: S*0.92), startRadius: 0,
                       endCenter: CGPoint(x: S/2, y: S*0.92), endRadius: S*0.5,
                       options: [])
ctx.restoreGState()

// 盾牌轮廓
let w = rect.width
let cx = rect.midX
let shieldTopY = rect.minY + w * 0.80
let shieldShoulderY = rect.minY + w * 0.46
let shieldTipY = rect.minY + w * 0.17
let shieldHalf = w * 0.235

let shield = CGMutablePath()
shield.move(to: CGPoint(x: cx - shieldHalf, y: shieldTopY))
shield.addLine(to: CGPoint(x: cx + shieldHalf, y: shieldTopY))
shield.addCurve(to: CGPoint(x: cx + shieldHalf * 0.92, y: shieldShoulderY),
                control1: CGPoint(x: cx + shieldHalf, y: shieldTopY - w*0.16),
                control2: CGPoint(x: cx + shieldHalf, y: shieldShoulderY + w*0.10))
shield.addCurve(to: CGPoint(x: cx, y: shieldTipY),
                control1: CGPoint(x: cx + shieldHalf * 0.86, y: shieldShoulderY - w*0.14),
                control2: CGPoint(x: cx + shieldHalf * 0.34, y: shieldTipY + w*0.06))
shield.addCurve(to: CGPoint(x: cx - shieldHalf * 0.92, y: shieldShoulderY),
                control1: CGPoint(x: cx - shieldHalf * 0.34, y: shieldTipY + w*0.06),
                control2: CGPoint(x: cx - shieldHalf * 0.86, y: shieldShoulderY - w*0.14))
shield.addCurve(to: CGPoint(x: cx - shieldHalf, y: shieldTopY),
                control1: CGPoint(x: cx - shieldHalf, y: shieldShoulderY + w*0.10),
                control2: CGPoint(x: cx - shieldHalf, y: shieldTopY - w*0.16))
shield.closeSubpath()

// 盾牌内发光（青色）
ctx.saveGState()
ctx.addPath(shield)
ctx.clip()
let inner = CGGradient(colorsSpace: cs,
                       colors: [rgb(0, 200, 230, 0.30), rgb(0, 120, 180, 0.0)] as CFArray,
                       locations: [0, 1])!
ctx.drawRadialGradient(inner,
                       startCenter: CGPoint(x: cx, y: rect.minY + w*0.50), startRadius: 0,
                       endCenter: CGPoint(x: cx, y: rect.minY + w*0.50), endRadius: w*0.34,
                       options: [])
ctx.restoreGState()

// 盾牌描边
ctx.saveGState()
ctx.addPath(shield)
ctx.setStrokeColor(rgb(238, 244, 255))
ctx.setLineWidth(w * 0.030)
ctx.setLineJoin(.round)
ctx.strokePath()
ctx.restoreGState()

// 传送门：三层同心弧
let portalCenter = CGPoint(x: cx, y: rect.minY + w * 0.505)
func arcRing(_ r: CGFloat, _ alpha: CGFloat, _ width: CGFloat) {
    ctx.saveGState()
    ctx.setStrokeColor(rgb(80, 225, 255, alpha))
    ctx.setLineWidth(width)
    ctx.setLineCap(.round)
    ctx.addArc(center: portalCenter, radius: r, startAngle: .pi * 0.18,
               endAngle: .pi * 0.82, clockwise: false)
    ctx.strokePath()
    ctx.restoreGState()
}
arcRing(w * 0.128, 1.00, w * 0.026)
arcRing(w * 0.086, 0.62, w * 0.020)
arcRing(w * 0.046, 0.34, w * 0.016)

// 门内亮心
let core = CGGradient(colorsSpace: cs,
                      colors: [rgb(150, 245, 255, 0.95), rgb(60, 190, 255, 0.05)] as CFArray,
                      locations: [0, 1])!
ctx.drawRadialGradient(core,
                       startCenter: CGPoint(x: portalCenter.x, y: portalCenter.y - w*0.01), startRadius: 0,
                       endCenter: CGPoint(x: portalCenter.x, y: portalCenter.y - w*0.01), endRadius: w*0.075,
                       options: [])

// 橙色光点
let dotR = w * 0.032
let dotRect = CGRect(x: cx - dotR, y: shieldTopY - dotR*1.62, width: dotR*2, height: dotR*2)
ctx.saveGState()
let dotGlow = CGGradient(colorsSpace: cs,
                         colors: [rgb(255, 160, 90, 0.85), rgb(255, 140, 70, 0)] as CFArray,
                         locations: [0, 1])!
ctx.drawRadialGradient(dotGlow,
                       startCenter: CGPoint(x: cx, y: shieldTopY - dotR*0.62), startRadius: 0,
                       endCenter: CGPoint(x: cx, y: shieldTopY - dotR*0.62), endRadius: dotR*3.4,
                       options: [])
ctx.setFillColor(rgb(255, 176, 102))
ctx.fillEllipse(in: dotRect)
ctx.restoreGState()

// 输出 PNG
guard let img = ctx.makeImage() else { exit(1) }
let outURL = URL(fileURLWithPath: CommandLine.arguments.count > 1 ? CommandLine.arguments[1] : "icon.png")
guard let dest = CGImageDestinationCreateWithURL(outURL as CFURL, UTType.png.identifier as CFString, 1, nil) else {
    exit(1)
}
CGImageDestinationAddImage(dest, img, nil)
CGImageDestinationFinalize(dest)
print("wrote \(outURL.path)")
