import SwiftUI

enum VeilTheme {
    static let accent = Color(red: 233.0 / 255.0, green: 30.0 / 255.0, blue: 90.0 / 255.0) // #E91E5A
    static let activeGreen = Color(red: 52.0 / 255.0, green: 199.0 / 255.0, blue: 89.0 / 255.0)
    static let aiBlue = Color(red: 10.0 / 255.0, green: 132.0 / 255.0, blue: 255.0 / 255.0)
    static let warningAmber = Color(red: 1.0, green: 159.0 / 255.0, blue: 10.0 / 255.0)
    static let background = Color(red: 13.0 / 255.0, green: 13.0 / 255.0, blue: 15.0 / 255.0) // #0D0D0F
    static let cardSurface = Color(red: 28.0 / 255.0, green: 28.0 / 255.0, blue: 32.0 / 255.0) // #1C1C20
    static let elevatedSurface = Color(red: 36.0 / 255.0, green: 36.0 / 255.0, blue: 41.0 / 255.0) // #242429
    static let secondaryText = Color.white.opacity(0.65)
    static let oledBorder = Color.white.opacity(0.08)

    static func bg(oled: Bool) -> Color { oled ? .black : background }
    static func card(oled: Bool) -> Color { oled ? .black : cardSurface }
}

extension View {
    func veilCard(oled: Bool, cornerRadius: CGFloat = 16) -> some View {
        self
            .background(VeilTheme.card(oled: oled))
            .clipShape(RoundedRectangle(cornerRadius: cornerRadius, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
                    .stroke(oled ? VeilTheme.oledBorder : .clear, lineWidth: 0.5)
            )
    }
}
