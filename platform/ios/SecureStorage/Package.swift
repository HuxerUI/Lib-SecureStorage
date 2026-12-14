// swift-tools-version: 5.9

import PackageDescription

let package = Package(
    name: "SecureStorage",
    platforms: [
        .iOS(.v15),
    ],
    products: [
        .library(
            name: "SecureStorage",
            targets: ["SecureStorage"]
        ),
    ],
    targets: [
        .target(name: "SecureStorage"),
    ]
)
