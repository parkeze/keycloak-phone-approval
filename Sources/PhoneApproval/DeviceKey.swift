import CryptoKit
import Foundation
import LocalAuthentication
import SimpleKeychain

/// The phone's P-256 key in the Secure Enclave. Signing needs Face ID or Touch ID with the faces and fingers
/// enrolled when the key was made (`biometryCurrentSet`): enrolling another invalidates it, signing then fails, and
/// the app makes and registers a new key. Only the Secure Enclave's opaque handle is kept, in the Keychain, this
/// device only; the private key never leaves the chip. The Simulator has no Secure Enclave, so there (and only
/// there) a software key stands in.
public struct DeviceKey: Sendable {
    private let service: String
    private let account: String

    /// `service` names the Keychain item, e.g. the app's bundle id with `.key`.
    public init(service: String, account: String = "deviceKey") {
        self.service = service
        self.account = account
    }

    private var keychain: SimpleKeychain {
        SimpleKeychain(service: service, accessibility: .whenUnlockedThisDeviceOnly)
    }

    /// The public half of the existing key as base64 SPKI DER (what the backend keeps as the phone's key), or nil
    /// when there is none or it can no longer be read.
    public func existingPublicKey() -> String? {
        guard let data = try? keychain.data(forKey: account), let key = try? Self.publicKey(handle: data) else { return nil }
        return key.derRepresentation.base64EncodedString()
    }

    /// Makes a new key, replacing any old one, and returns its public half. The app must register it only after a
    /// full sign-in: whoever registers a key can approve, so a stored session alone must not be enough (someone who
    /// knows the passcode can enroll their own face, which invalidates the old key).
    public func createKey() throws -> String {
        try create().derRepresentation.base64EncodedString() // replaces the old handle only once the new key exists
    }

    /// Whether a key exists. A key invalidated by a biometric change still exists until signing fails.
    public var exists: Bool { (try? keychain.hasItem(forKey: account)) == true }

    /// A base64 DER ECDSA P-256 SHA-256 signature over the message's bytes, after Face ID or Touch ID.
    public func sign(_ message: ApprovalMessage, reason: String) throws -> String {
        guard let handle = try? keychain.data(forKey: account) else { throw ApprovalError.noKey }
        let context = LAContext()
        context.localizedReason = reason
        return try Self.sign(message.bytes, handle: handle, context: context).derRepresentation.base64EncodedString()
    }

    /// Forgets the key (sign-in approval turned off, or the key invalidated). The backend's copy of the public half
    /// should be revoked too.
    public func reset() throws {
        if exists { try keychain.deleteItem(forKey: account) }
    }

    private func create() throws -> P256.Signing.PublicKey {
        #if targetEnvironment(simulator)
        let key = P256.Signing.PrivateKey()
        try keychain.set(key.rawRepresentation, forKey: account)
        return key.publicKey
        #else
        var error: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(
            nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, [.privateKeyUsage, .biometryCurrentSet], &error)
        else { throw error!.takeRetainedValue() as Error }
        let key = try SecureEnclave.P256.Signing.PrivateKey(accessControl: access)
        try keychain.set(key.dataRepresentation, forKey: account)
        return key.publicKey
        #endif
    }

    private static func publicKey(handle: Data) throws -> P256.Signing.PublicKey {
        #if targetEnvironment(simulator)
        try P256.Signing.PrivateKey(rawRepresentation: handle).publicKey
        #else
        try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: handle).publicKey
        #endif
    }

    private static func sign(_ data: Data, handle: Data, context: LAContext) throws -> P256.Signing.ECDSASignature {
        #if targetEnvironment(simulator)
        try P256.Signing.PrivateKey(rawRepresentation: handle).signature(for: data)
        #else
        try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: handle, authenticationContext: context).signature(for: data)
        #endif
    }
}

/// How a backend checks an answer: the signature against the phone's registered SPKI key. For tests, and for a
/// backend written in Swift.
public enum ApprovalVerifier {
    public static func isValid(signature base64: String, message: ApprovalMessage, publicKeySPKI: String) -> Bool {
        guard let der = Data(base64Encoded: base64), let spki = Data(base64Encoded: publicKeySPKI),
              let key = try? P256.Signing.PublicKey(derRepresentation: spki),
              let signature = try? P256.Signing.ECDSASignature(derRepresentation: der)
        else { return false }
        return key.isValidSignature(signature, for: message.bytes)
    }
}
