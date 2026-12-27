import SwiftUI

/// The accessory only presents the existing Mac's pixels. It never owns or
/// starts a VM, and hardware input continues through the phone's SessionView.
struct ExternalMacDisplay: View {
    let presentation: MacPresentation
    /// The id this display's view connects to the router under; a display scene passes its own.
    var surface = UUID()

    var body: some View {
        GeometryReader { geometry in
            let aspect = presentation.aspect
            let width = min(geometry.size.width, geometry.size.height * aspect)
            BootDisplay(display: presentation.display, role: .external, surface: surface)
                .frame(width: width, height: width / aspect)
                .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
        .background(.black)
        .ignoresSafeArea()
        .allowsHitTesting(false)
        .preferredColorScheme(.dark)
    }
}

/// Puts the session's Mac on an external display. iOS 27 delivers that scene only to this
/// accessory; earlier iOS connects it to ExternalDisplaySceneDelegate (LegacyExternalDisplay),
/// which is told about the session either way and acts only where iOS gives it scenes.
struct ExternalMacDisplayModifier: ViewModifier {
    let presentation: MacPresentation

    func body(content: Content) -> some View {
        // The iOS 27 `.sceneAccessory { ExternalNonInteractiveAccessory { … } }` path is not
        // compiled in: even inside `if #available`, its types end up in this function's opaque
        // return type, so Swift asks SwiftUI for their metadata on launch — and on iOS 16/17
        // that lookup dereferences nothing and the process dies with SIGSEGV in
        // swift_getTypeByMangledName before any of the session's own code runs.
        // Before iOS 27 a connected display is a scene of its own, which LegacyExternalDisplay
        // drives; that is the only path this build (iOS 16 target) needs.
        content
            .onAppear { LegacyExternalDisplay.shared.begin(presentation) }
            .onDisappear { LegacyExternalDisplay.shared.end(presentation) }
    }
}
