import Foundation

/// The answer a phone signs (docs/protocol.md, "Signed bytes"): four lines joined by `\n`, no trailing newline,
/// UTF-8. The first line is the backend's signing context (for example `example-approve`), so a signature made for one
/// backend means nothing to another; the request id makes it good for that request only.
public struct ApprovalMessage: Equatable, Sendable {
    public enum Decision: String, Sendable { case approve, deny }

    public let context: String
    public let requestId: String
    public let decision: Decision
    /// The number the person picked. A deny carries 0: they picked none.
    public let number: Int

    public init(context: String, requestId: String, decision: Decision, number: Int) throws {
        guard Self.isLine(context) else { throw ApprovalError.invalid("context") }
        guard Self.isLine(requestId) else { throw ApprovalError.invalid("requestId") }
        if decision == .approve, !(10...99).contains(number) { throw ApprovalError.invalid("number") }
        self.context = context
        self.requestId = requestId
        self.decision = decision
        self.number = decision == .deny ? 0 : number
    }

    public static func approve(_ number: Int, requestId: String, context: String) throws -> ApprovalMessage {
        try ApprovalMessage(context: context, requestId: requestId, decision: .approve, number: number)
    }

    public static func deny(requestId: String, context: String) throws -> ApprovalMessage {
        try ApprovalMessage(context: context, requestId: requestId, decision: .deny, number: 0)
    }

    /// One line: not empty, no line feed or carriage return. Checked on the UTF-8 bytes, since Swift treats
    /// "\r\n" as one Character that `contains("\n")` does not find.
    static func isLine(_ s: String) -> Bool {
        !s.isEmpty && !s.utf8.contains(0x0A) && !s.utf8.contains(0x0D)
    }

    /// The bytes to sign.
    public var bytes: Data { Data("\(context)\n\(requestId)\n\(decision.rawValue)\n\(number)".utf8) }

    /// The `result` the app sends with the signature.
    public var result: [String: Any] { ["decision": decision.rawValue, "number": number] }
}

public enum ApprovalError: LocalizedError, Equatable {
    case invalid(String)
    case noKey

    public var errorDescription: String? {
        switch self {
        case .invalid(let field): "Not a valid approval: \(field)."
        case .noKey: "This phone has no sign-in key yet. Turn on sign-in approval again to make one."
        }
    }
}
