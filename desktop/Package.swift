// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "DCNMCDesktop",
    platforms: [.macOS(.v14)],
    products: [.executable(name: "DCNMC", targets: ["DCNMC"])],
    targets: [
        .target(name: "DesktopCore"),
        .executableTarget(name: "DCNMC", dependencies: ["DesktopCore"], resources: [.copy("Resources/gateway-probe.py")]),
        .executableTarget(name: "DesktopCoreTests", dependencies: ["DesktopCore"], path: "Tests/DesktopCoreTests")
    ]
)
