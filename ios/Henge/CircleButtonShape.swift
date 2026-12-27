// ButtonBorderShape.circle is iOS 17; on iOS 16 draw the same thing with a capsule.
// Kept as one property so nothing in the views has to repeat the availability check.
import SwiftUI

extension ButtonBorderShape {
    static var hengeCircle: ButtonBorderShape {
        if #available(iOS 17.0, *) {
            return .circle
        }
        return .roundedRectangle  // iOS 15+
    }
}
