#if DEBUG && targetEnvironment(simulator)
import CoreTransferable
import ImageIO
import UIKit
import UniformTypeIdentifiers

/// Đổi ảnh thành thứ két nhận được, hoàn toàn trong bộ nhớ.
enum DevVaultPhoto {
    static let thumbnailPixels = 400
    static let viewerPixels = 3_000

    /// `nil` khi không phải ảnh đọc được.
    static func prepare(_ content: Data, name: String) -> NewPhoto? {
        guard !content.isEmpty, content.count <= DevVaultInput.maxPhotoBytes,
              let small = downsample(content, maxPixels: thumbnailPixels),
              let thumbnail = small.jpegData(compressionQuality: 0.8) else { return nil }
        return NewPhoto(name: name, content: content, thumbnail: thumbnail)
    }

    /// Giải nén thẳng ra cỡ cần hiện: ảnh 48 MP bung đủ cỡ sẽ tốn gần 200 MB.
    static func downsample(_ content: Data, maxPixels: Int) -> UIImage? {
        let noCache = [kCGImageSourceShouldCache: false] as CFDictionary
        guard let source = CGImageSourceCreateWithData(content as CFData, noCache) else { return nil }
        let options = [
            kCGImageSourceCreateThumbnailFromImageAlways: true,
            kCGImageSourceCreateThumbnailWithTransform: true,
            kCGImageSourceShouldCacheImmediately: true,
            kCGImageSourceThumbnailMaxPixelSize: maxPixels,
        ] as CFDictionary
        return CGImageSourceCreateThumbnailAtIndex(source, 0, options).map(UIImage.init(cgImage:))
    }

    /// Ảnh giả vẽ ngay trên máy, để thử mà không cần thư viện ảnh.
    static func sample(number: Int) -> Data {
        let size = CGSize(width: 1_200, height: 1_600)
        let format = UIGraphicsImageRendererFormat()
        format.scale = 1
        return UIGraphicsImageRenderer(size: size, format: format).jpegData(withCompressionQuality: 0.9) { context in
            let hue = CGFloat((number * 37) % 100) / 100
            let colors = [
                UIColor(hue: hue, saturation: 0.55, brightness: 0.85, alpha: 1).cgColor,
                UIColor(hue: (hue + 0.12).truncatingRemainder(dividingBy: 1), saturation: 0.7, brightness: 0.35, alpha: 1).cgColor,
            ]
            if let gradient = CGGradient(colorsSpace: CGColorSpaceCreateDeviceRGB(), colors: colors as CFArray, locations: nil) {
                context.cgContext.drawLinearGradient(gradient, start: .zero, end: CGPoint(x: size.width, y: size.height), options: [])
            }
            UIColor.white.withAlphaComponent(0.85).setFill()
            context.cgContext.fillEllipse(in: CGRect(x: 760, y: 240, width: 220, height: 220))
        }
    }
}
/// FileRepresentation prevents loading the full image as unbounded Data.
struct DevVaultPickedPhoto: Transferable {
    let content: Data
    static var transferRepresentation: some TransferRepresentation {
        FileRepresentation(importedContentType: .image, shouldAttemptToOpenInPlace: true) { received in
            DevVaultPickedPhoto(content: try DevVaultInput.readBounded(received.file))
        }
    }
}
#endif
