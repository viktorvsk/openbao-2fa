import Foundation
#if canImport(UIKit)
import UIKit
#endif

@MainActor
enum ClipboardManager {
    static func copySensitive(_ value: String, clearAfterSeconds: TimeInterval = 60) {
        #if canImport(UIKit)
        let expiration = Date().addingTimeInterval(max(10, clearAfterSeconds))
        let item: [String: Any] = [UIPasteboard.typeAutomatic: value]
        UIPasteboard.general.setItems(
            [item],
            options: [
                .localOnly: true,
                .expirationDate: expiration
            ]
        )
        let feedback = UINotificationFeedbackGenerator()
        feedback.notificationOccurred(.success)
        #endif
    }

    static func copyPlain(_ value: String) {
        #if canImport(UIKit)
        UIPasteboard.general.string = value
        let feedback = UIImpactFeedbackGenerator(style: .light)
        feedback.impactOccurred()
        #endif
    }

    static func pasteString() -> String? {
        #if canImport(UIKit)
        return UIPasteboard.general.string
        #else
        return nil
        #endif
    }
}
