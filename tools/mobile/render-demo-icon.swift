// Run on macOS: xcrun swift tools/mobile/render-demo-icon.swift PATH_TO_DemoIcon.png
// Geometry matches Android ic_launcher_foreground.xml; lock inspired by design/tools/icons.svg.
import CoreGraphics
import Foundation
import ImageIO
import UniformTypeIdentifiers

guard CommandLine.arguments.count == 2 else {
    fatalError("usage: render-demo-icon.swift PATH_TO_DemoIcon.png")
}
let size = 1024
let colorSpace = CGColorSpace(name: CGColorSpace.sRGB)!
let context = CGContext(
    data: nil, width: size, height: size, bitsPerComponent: 8, bytesPerRow: size * 4,
    space: colorSpace, bitmapInfo: CGImageAlphaInfo.noneSkipLast.rawValue
)!
let dark = CGColor(srgbRed: 11 / 255.0, green: 12 / 255.0, blue: 14 / 255.0, alpha: 1)
let jade = CGColor(srgbRed: 106 / 255.0, green: 219 / 255.0, blue: 190 / 255.0, alpha: 1)
context.translateBy(x: 0, y: CGFloat(size))
context.scaleBy(x: CGFloat(size) / 108, y: -CGFloat(size) / 108)
context.setFillColor(dark)
context.fill(CGRect(x: 0, y: 0, width: 108, height: 108))
context.setStrokeColor(jade)
context.setLineCap(.round)
context.setLineWidth(5)
context.move(to: CGPoint(x: 41, y: 48))
context.addLine(to: CGPoint(x: 41, y: 41))
context.addCurve(to: CGPoint(x: 54, y: 28), control1: CGPoint(x: 41, y: 33.82), control2: CGPoint(x: 46.82, y: 28))
context.addCurve(to: CGPoint(x: 67, y: 41), control1: CGPoint(x: 61.18, y: 28), control2: CGPoint(x: 67, y: 33.82))
context.addLine(to: CGPoint(x: 67, y: 48))
context.strokePath()
context.setFillColor(jade)
context.addPath(CGPath(roundedRect: CGRect(x: 33, y: 46, width: 42, height: 31), cornerWidth: 7, cornerHeight: 7, transform: nil))
context.fillPath()
context.setFillColor(dark)
context.fillEllipse(in: CGRect(x: 50.5, y: 55, width: 7, height: 7))
context.addPath(CGPath(roundedRect: CGRect(x: 52.5, y: 59, width: 3, height: 9.5), cornerWidth: 1.5, cornerHeight: 1.5, transform: nil))
context.fillPath()
let destination = CGImageDestinationCreateWithURL(
    URL(fileURLWithPath: CommandLine.arguments[1]) as CFURL, UTType.png.identifier as CFString, 1, nil
)!
CGImageDestinationAddImage(destination, context.makeImage()!, nil)
precondition(CGImageDestinationFinalize(destination), "Could not write the iOS icon")
