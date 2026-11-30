# Phone approval protocol

Version 1. The source of truth for what the Keycloak authenticator (`src/`), an approval backend and an app say to
each other. A backend that speaks this works with the authenticator; an app that uses the Swift package (`Sources/`)
signs what a backend expects.

```
browser ──password──▶ Keycloak ──service token──▶ backend ──push──▶ app
   ▲  shows 47        │  polls the request          │ checks the signature
   └──────────────────┘                             ◀── {decision, number, signature}
```

| Party | Holds | Does |
|---|---|---|
| Keycloak (this authenticator) | the number shown, in the auth session | asks for phones, creates the request, shows one of the three numbers, reads the answer, compares the number |
| Backend | phones (APNs or FCM token, the device's public key, `signin` on or off), requests | pushes, lists a person's pending requests to their app, checks the signature, hands Keycloak the checked answer |
| App | the device key in the Secure Enclave | shows the request and the three numbers, signs the person's pick after Face ID or Touch ID, sends it to the backend |

The backend never learns which of the three numbers the browser shows. Keycloak never sees a phone, a key, or a
signature.

## Service calls (Keycloak → backend)

Every call carries `Authorization: Bearer <token>`: an access token of the realm, signed with the realm's active
key for the realm's default signature algorithm (RS256 unless the realm changed it), for the service account of the execution's **service client**:

| Claim | Value |
|---|---|
| `iss` | the execution's **token issuer** (required; never taken from the request) |
| `aud` | the execution's **audience client** (required) |
| `azp` | the service client's client id |
| `sub` | the service account's user id |
| `typ` | `Bearer` |
| `exp` | 60 s after `iat` |
| `resource_access` | `{<audience client>: {roles: [...]}}`: only the roles the service account has on the audience client (directly, through a group, or a composite). Nothing else |

The backend must be configured with the realm's issuer and its JWKS URL (`<issuer>/protocol/openid-connect/certs`)
and must never derive either from a token. It checks the signature against those keys, `iss` equal to its
configured issuer, `aud` containing its client, `exp`, `typ` `Bearer`, and the role it requires on its client; it
refuses anything else, including a person's token. These routes take no other credential.

Base URL: the execution's **backend URL**, `https` (`http` only to localhost); the paths below are appended to it.
Keycloak tells two failures apart (see [Outcomes](#outcomes)): **unreachable** (no connection, no answer within
2 s to connect and 3 s between bytes, or a 5xx other than 503) and **refused** (anything else that is not a 2xx
JSON object of the expected shape, 429 and 503 included: an overloaded or rate-limiting backend must not let people
through).

### `GET /internal/phones?sub=<sub>&signin=true`

```json
{"count": 1}
```

How many of the person's phones have sign-in on and are not revoked, a non-negative integer (anything else is
refused). `0`: the step passes the person through without a request.

### `POST /internal/phone-requests`

```json
{
  "userSub": "3a765591-…",
  "kind": "approve",
  "source": "signin",
  "sourceRef": "<32 hex characters naming this sign-in>",
  "title": "Sign in to Example App",
  "payload": {
    "title": "Sign in to Example App",
    "context": {"app": "Example App", "browser": "Safari/18.1", "os": "Mac OS X 15.1"},
    "choices": [62, 17, 85]
  },
  "ttlS": 60
}
```

`context.app` is the client's name (else its client id); `browser` and `os` come from the User-Agent and are left
out when unknown. `choices` are three different integers from 10 to 99; Keycloak shows one of them, chosen at
random, and keeps which.

The answer, `200` or `201`:

```json
{"id": "6f1d2c3a-0b4e-4f6a-9c1d-2e3f4a5b6c7d", "phones": 1}
```

`{"id": null, "phones": 0}` when no phone takes it. The count just said there is one, so Keycloak reads this as the
backend limiting the person (fallback), not as "no phone". The backend pushes to every eligible phone; the push is
only a doorbell, and the app lists its pending requests when it opens. `sourceRef` is a hash naming the sign-in;
Keycloak does not send its session ids.

### `GET /internal/phone-requests/<id>`

```json
{"status": "pending"}
{"status": "answered", "result": {"decision": "approve", "number": 85}}
{"status": "answered", "result": {"decision": "deny", "number": 0}}
{"status": "expired"}
```

`status` is `pending`, `answered`, `expired` or `cancelled`. `result` is present only for an `answered` request
whose signature the backend checked. A backend may hand a result out once and drop it; Keycloak keeps the first
final answer it reads for the rest of that sign-in.

## The app's answer (app → backend)

The app lists the person's pending requests (with the person's own token), shows the context and the three
`choices`, and the person picks one or denies. The app signs the [signed bytes](#signed-bytes) with the device key and
sends:

```json
{"phoneId": "…", "result": {"decision": "approve", "number": 85}, "signature": "<base64 DER>"}
```

The backend accepts it only if all hold, else refuses and leaves the request as it was:

- the request is `pending`, of kind `approve`, not past `expires_at`;
- the phone belongs to the request's person, has `signin` on, and is not revoked;
- `decision` is `approve` with `number` one of the request's `choices`, or `deny` (any number; the app sends 0);
- `signature` is a valid ECDSA P-256 SHA-256 signature, DER, over the signed bytes, by that phone's registered key.

The first accepted answer wins; any later one is refused (`409`). Then the request is `answered`.

## Signed bytes

Four lines joined by `\n` (0x0A), no trailing newline, UTF-8:

```
<signing context>
<request id>
<decision>
<number>
```

- **signing context**: a constant the backend chooses and the app knows, naming that backend (for example `example-approve`).
  A signature for one backend is worthless to another.
- **request id**: exactly as the backend gave it. A signature is good for that request only, and a request takes one answer.
- **decision**: `approve` or `deny`.
- **number**: the picked number in decimal, without leading zeros; `0` for a deny.

Neither the context nor the id may contain `\n`. The device key's public half is registered as base64 SPKI DER
(`MFkw…` for P-256). [`test-vectors.json`](test-vectors.json) has a public key and signatures made with Python's
`cryptography` over both an approve and a deny; the Swift package's tests verify them, and a backend's tests should too.

## Number matching

The browser shows one number; the phone shows three. The person must read the browser to answer correctly, so a
request they did not start (someone else holding the password) cannot be approved by habit, only by reading a
number they do not have. Keycloak treats an `approve` with any other number as a deny.

## Outcomes

| What happened | Keycloak does |
|---|---|
| Step not configured (backend URL, audience client and token issuer) | passes everyone through, no call |
| Count `0` | passes the person through, no request |
| Backend **unreachable** for the count | fallback (**require the backend**, the default); with it off, passes the person through and logs a warning |
| Backend **refused** the count | fallback |
| The person's previous request still `pending` | fallback ("already waiting on your phone") |
| Over the request limit, or in the cooldown after a deny | fallback |
| Create failed in any way, or `{id: null, phones: 0}` | fallback (the backend may have pushed) |
| Approved with the number shown | signs in and skips the step it stands in for |
| Denied, or approved with another number | `LOGIN_ERROR` event `phone_approval_denied`, cooldown, fallback |
| Expired, or 65 s without an answer (a real timeout) | the timed-out page: **Send again** (a new request, under every limit below) or the fallback; with **when the phone does not answer** = `fallback`, the fallback at once |
| Cancelled, answered without a result, unread while waiting, "another way" | fallback |

**Fallback** is the step the authenticator stands in for (the OTP, or a code by text or email). When the
execution's **fallback credential** names a type (default `otp`) and the person has no credential of that type,
there is nothing to fall back to and the sign-in is refused instead. `none` means the next step needs no
credential (a code by text or email), so there is always a fallback.

A deny is recorded when Keycloak first reads it, by the page's poll or the form's submit. A browser that never asks
again still leaves its request behind: Keycloak keeps each person's last request id and the number its page showed
for 15 minutes, and the next sign-in reads it first, so a deny there counts too.

## Timing

A request lives 60 s (`ttlS`); Keycloak also stops waiting 65 s after creating it, whatever the backend says. The
page checks every 2 s and gives up after 65 s. Keycloak allows at most **requests per 15 minutes** requests per
person (default 5, in fixed windows, taken atomically) and none for **cooldown after a deny** (default 10 minutes).
A backend should enforce its own per-person limit and deny cooldown too, since it sees every answer first; it
signals them by answering a create with `{"id": null, "phones": 0}`. Up to three calls happen before a request (the count, the
previous request's status, the create), each bounded per read, not overall: a backend that drips bytes can hold a
sign-in thread, which is one reason the backend must be trusted (threat model).
