# Keycloak Phone Approval

[![CI](https://github.com/parkeze/keycloak-phone-approval/actions/workflows/ci.yml/badge.svg)](https://github.com/parkeze/keycloak-phone-approval/actions/workflows/ci.yml)

Sign-in approval on a phone, with number matching, for Keycloak 26. After the password (or ahead of a code step),
someone with a phone that has sign-in on gets a push; the browser shows a two-digit number; they pick it on the
phone, Face ID unlocks a Secure Enclave key, and the key signs the answer. Anyone without such a phone, and any
failure, gets the step it stands in for, as before.

| Piece | Where | |
|---|---|---|
| Keycloak authenticator | `src/` (Maven, Java 17) | `phone-approval` and `conditional-phone-not-approved` |
| Swift package for apps | `Package.swift`, `Sources/` | device key, signed bytes, signature |
| Protocol | [docs/protocol.md](docs/protocol.md) | what a backend implements |
| Threat model | [docs/threat-model.md](docs/threat-model.md) | |

The backend (phones, push, signature checks) is yours: anything that speaks [the protocol](docs/protocol.md).

## Keycloak

Keycloak 26.8 (Java 17). Take `keycloak-phone-approval.jar` from a [release](https://github.com/parkeze/keycloak-phone-approval/releases)
(each has its SHA-256) or build it with `mvn package`, and put it in `/opt/keycloak/providers/`:

```dockerfile
ADD --checksum=sha256:<from the release> \
    https://github.com/parkeze/keycloak-phone-approval/releases/download/v0.1.3/keycloak-phone-approval.jar \
    /opt/keycloak/providers/
```

It implements Keycloak's authenticator SPI, which Keycloak marks internal: check a new Keycloak version before
upgrading.

In the realm's browser flow (a copy of `browser`):

```
forms
├─ Username Password Form                       REQUIRED
├─ Phone approval                               REQUIRED   ⚙ backend URL, service client, …
└─ Conditional 2FA                              CONDITIONAL
   ├─ Condition - user configured               REQUIRED
   ├─ Condition - not approved on a phone       REQUIRED   ← skips the OTP once approved
   └─ OTP Form                                  ALTERNATIVE
```

For a code by text or email instead of an OTP, put the condition in that step's conditional subflow and set
**Fallback credential** to `none` (the code is always there to fall back to). Leaving it empty does not work:
Keycloak drops an empty value when it saves, and the default, `otp`, applies.

| Setting | Default | |
|---|---|---|
| Backend URL | empty | https base of the protocol's `/internal/*` (http only to localhost); unset, the step passes everyone through |
| Service client | `phone-approval` | a confidential client with a service account holding only the backend's role (plus the realm's default roles), full scope off; Keycloak signs its token itself, no secret is used |
| Audience client | required | the client your backend requires as `aud`; the token carries only the service account's roles on it |
| Token issuer | required | the `iss` your backend checks; never taken from the request |
| Require the backend | on | an unreachable backend leads to the fallback, or a refusal without one. Off: such a person passes as if the step were not there (availability over security; see the threat model) |
| Fallback credential | `otp` | credential type the next step needs; a person without it is refused on a deny or no answer. `none`: the next step needs nothing and is always available |
| When the phone does not answer | `offer` | `offer`: after a request runs out, the page says so and offers **Send again** (a new request, under the same limits) or the next step, as Microsoft Authenticator, Duo and Okta Verify do. `fallback`: go to the next step at once |
| Requests per 15 minutes | 5 | per person |
| Cooldown after a deny (minutes) | 10 | |

The jar carries a plain `login-phone-approval.ftl`; a theme overrides it with its own page of that name. The page
gets `approvalNumber`, `approvalCanSkip`, `approvalTtl` and `approvalTimedOut` (the timed-out state, whose Send
again posts `resend=true` and whose other way posts `skip=true`), and checks every two seconds by posting `poll=true` to
`url.loginAction`, which answers `{"done": bool, "action": "<next action URL>"}`.

## Apps

```swift
.package(url: "https://github.com/parkeze/keycloak-phone-approval", from: "0.1.3")

let key = DeviceKey(service: "com.example.app.key")
let spki = try key.createKey()          // after a full sign-in only: register it with your backend
// later: key.existingPublicKey(); a biometric change shows as sign() failing, then createKey() after a full sign-in
let answer = try ApprovalMessage.approve(85, requestId: request.id, context: "your-backend-context")
let signature = try key.sign(answer, reason: "Approve this sign-in")
// send answer.result and signature to your backend
```

`swift test` runs on macOS without a simulator.

## Security

Read [docs/threat-model.md](docs/threat-model.md) before relying on it, and [SECURITY.md](SECURITY.md) to report a
problem.

## License

Apache-2.0.
