// swift-tools-version:5.10
// What an app needs to approve sign-ins with Keycloak Phone Approval (docs/protocol.md): the device key in the
// Secure Enclave, its public half to register, the bytes to sign, and the signature. The Keycloak authenticator in
// src/ is the other half; this package has no network code, the app sends what it makes here to its backend.
import PackageDescription

let package = Package(
    name: "PhoneApproval",
    platforms: [.iOS(.v17), .macOS(.v14)],
    products: [.library(name: "PhoneApproval", targets: ["PhoneApproval"])],
    dependencies: [.package(url: "https://github.com/auth0/SimpleKeychain", from: "1.3.0")],
    targets: [
        .target(name: "PhoneApproval", dependencies: ["SimpleKeychain"]),
        .testTarget(name: "PhoneApprovalTests", dependencies: ["PhoneApproval"]),
    ]
)
