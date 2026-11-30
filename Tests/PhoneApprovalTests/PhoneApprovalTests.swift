import CryptoKit
import Foundation
import Testing
@testable import PhoneApproval

/// The signed bytes and signatures, against docs/test-vectors.json (signed by Python's cryptography), so the app and every backend agree on the same bytes.
struct PhoneApprovalTests {
    static let spki = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE4MaF2woVIceD1dToqFdkTW9NVX7q2Tp2vpILXZAe6WSg7Hyv/Q76Ng+beo4Raf0pcOxYMqb6mU1hoNdPt32lug=="
    static let requestId = "6f1d2c3a-0b4e-4f6a-9c1d-2e3f4a5b6c7d"

    @Test func bytesAreFourLinesWithNoTrailingNewline() throws {
        let approve = try ApprovalMessage.approve(42, requestId: Self.requestId, context: "example-approve")
        #expect(String(decoding: approve.bytes, as: UTF8.self) == "example-approve\n\(Self.requestId)\napprove\n42")
        let deny = try ApprovalMessage.deny(requestId: Self.requestId, context: "example-approve")
        #expect(String(decoding: deny.bytes, as: UTF8.self) == "example-approve\n\(Self.requestId)\ndeny\n0")
    }

    @Test func aDenyAlwaysCarriesZero() throws {
        let deny = try ApprovalMessage(context: "c", requestId: "r", decision: .deny, number: 57)
        #expect(deny.number == 0)
        #expect(deny.result["number"] as? Int == 0)
    }

    @Test func refusesWhatCouldForgeAnotherLine() {
        #expect(throws: ApprovalError.invalid("requestId")) {
            try ApprovalMessage.approve(42, requestId: "r\napprove", context: "c")
        }
        #expect(throws: ApprovalError.invalid("requestId")) { try ApprovalMessage.approve(42, requestId: "r\r\napprove", context: "c") }
        #expect(throws: ApprovalError.invalid("requestId")) { try ApprovalMessage.approve(42, requestId: "r\rx", context: "c") }
        #expect(throws: ApprovalError.invalid("context")) { try ApprovalMessage.approve(42, requestId: "r", context: "") }
        #expect(throws: ApprovalError.invalid("number")) { try ApprovalMessage.approve(7, requestId: "r", context: "c") }
        #expect(throws: ApprovalError.invalid("number")) { try ApprovalMessage.approve(100, requestId: "r", context: "c") }
    }

    @Test func verifiesTheVectorsSignedInPython() throws {
        let approve = try ApprovalMessage.approve(42, requestId: Self.requestId, context: "example-approve")
        let deny = try ApprovalMessage.deny(requestId: Self.requestId, context: "example-approve")
        #expect(ApprovalVerifier.isValid(signature: "MEQCIFCl0KQ+d8BtAkLpd4cLtC9L8VnH3fjf9VT2+wSDks+CAiAMlNGGF4m7+fpjUPENQ/8Ugyy1V0/400knrv+LDxrj+Q==", message: approve, publicKeySPKI: Self.spki))
        #expect(ApprovalVerifier.isValid(signature: "MEUCIDynHb/ksUs+tnoeZA7CUk9r0zBDbrFFeKJW7jYZyabnAiEAgUmwptzEJZ/K/++fyu/xXkD7oR/B2+uCsZ/DKnCa4o0=", message: deny, publicKeySPKI: Self.spki))
        // The approve signature is not good for the deny, another number, request, or context.
        #expect(!ApprovalVerifier.isValid(signature: "MEQCIFCl0KQ+d8BtAkLpd4cLtC9L8VnH3fjf9VT2+wSDks+CAiAMlNGGF4m7+fpjUPENQ/8Ugyy1V0/400knrv+LDxrj+Q==", message: deny, publicKeySPKI: Self.spki))
        let other = try ApprovalMessage.approve(43, requestId: Self.requestId, context: "example-approve")
        #expect(!ApprovalVerifier.isValid(signature: "MEQCIFCl0KQ+d8BtAkLpd4cLtC9L8VnH3fjf9VT2+wSDks+CAiAMlNGGF4m7+fpjUPENQ/8Ugyy1V0/400knrv+LDxrj+Q==", message: other, publicKeySPKI: Self.spki))
        let elsewhere = try ApprovalMessage.approve(42, requestId: Self.requestId, context: "other-approve")
        #expect(!ApprovalVerifier.isValid(signature: "MEQCIFCl0KQ+d8BtAkLpd4cLtC9L8VnH3fjf9VT2+wSDks+CAiAMlNGGF4m7+fpjUPENQ/8Ugyy1V0/400knrv+LDxrj+Q==", message: elsewhere, publicKeySPKI: Self.spki))
    }

    @Test func aSoftwareKeyRoundTripsThroughSPKI() throws {
        // The Secure Enclave needs Face ID to sign, so the test signs with a software key of the same kind.
        let key = P256.Signing.PrivateKey()
        let message = try ApprovalMessage.approve(42, requestId: "r1", context: "c")
        let signature = try key.signature(for: message.bytes).derRepresentation.base64EncodedString()
        let spki = key.publicKey.derRepresentation.base64EncodedString()
        #expect(ApprovalVerifier.isValid(signature: signature, message: message, publicKeySPKI: spki))
        #expect(!ApprovalVerifier.isValid(signature: "AAAA", message: message, publicKeySPKI: spki))
    }
}
