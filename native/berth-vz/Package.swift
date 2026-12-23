// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "berth-vz",
    platforms: [
        .macOS(.v13),
    ],
    products: [
        .executable(name: "berth-vz", targets: ["berth-vz"]),
    ],
    targets: [
        .executableTarget(
            name: "berth-vz",
            path: "Sources/berth-vz",
            linkerSettings: [
                .linkedFramework("Virtualization"),
            ]
        ),
    ]
)
