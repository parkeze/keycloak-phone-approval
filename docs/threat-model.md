# Threat model

What phone approval defends against, how, and what it leaves open. Read with [protocol.md](protocol.md).
Status: **mitigated** (the design stops it), **partial** (reduced, not stopped), **accepted** (known and left).

## Assets and boundaries

| Asset | Where |
|---|---|
| The device private key | Secure Enclave of one phone; never exported |
| The number shown | Keycloak auth session (server side), the browser page |
| The approval decision | backend (checks the signature), then Keycloak (checks the number) |
| The realm's signing key | Keycloak; also signs the service token |

Trust boundaries: browser ↔ Keycloak (the attacker may control the browser), Keycloak ↔ backend (service token,
TLS), backend ↔ app (the person's token, push), app ↔ Secure Enclave (biometrics).

Attacker profiles: **A1** knows the person's password (phished, reused); **A2** can reach the backend or Keycloak
over the network; **A3** holds the person's unlocked or locked phone; **A4** operates or has breached the backend.

## Push bombing (A1)

Sending approvals until the person taps one to make them stop.

- Number matching: tapping is not enough, the person must pick the number only the attacker's browser shows
  (below). A wrong pick counts as a deny.
- Per-person limit: at most 5 requests in a 15-minute window (`maxRequestsPer15Minutes`), then fallback. Each
  request takes a slot with an atomic put-if-absent, so parallel sign-ins cannot exceed it. The windows are fixed,
  so up to twice the limit fits across a window boundary.
- Cooldown: no request for 10 minutes after a deny (`denyCooldownMinutes`), then fallback. A deny is recorded when
  Keycloak first reads it (the page's poll or its submit), and a request the attacker's browser abandons is read at
  that person's next sign-in, since Keycloak keeps each person's last request id and number (and forgets it only
  when that same request is read). One request in flight per person, claimed atomically before it is created and
  kept until it is read or 65 s pass (choosing "another way" does not release it): while it waits, the next
  sign-in falls back, so two sign-ins started together cannot leave one unrecorded and pushes do not stack.
- **Send again** after a timeout makes a new request under the same limit, cooldown and one-in-flight rule; only a
  real timeout offers it, never a deny or a limit.
- In a flow after the password, only A1 can trigger a request at all.
- The backend should enforce its own limit and cooldown (protocol.md, Timing): it sees every answer first, even one
  no browser ever reads.

Status: **mitigated** behind a password; **partial** where the step comes before any secret (a passwordless code
step): anyone who knows the contact can then trigger requests up to the limit, so such a
flow needs bot protection ahead of the step and the backend's own limits.

## Approve by habit, guessing the number (A1)

- Three choices, one shown: a person who picks at random approves with probability 1/3. A wrong pick is a deny
  that starts the cooldown (recorded even if the attacker's browser walks away, above), so an attacker gets about
  one guess per cooldown, and at most the request limit per window.
- Status: **partial**. Typing the number in the app instead of picking from three would make a guess 1 in 90; the
  protocol already allows it (Keycloak only compares `number` with the one shown, the backend checks `choices`).
  Recommended before wide use.

## Replay (A2, A1)

- The request id is inside the signed bytes: a signature answers that request only.
- The backend accepts one answer per request, refuses after (`409`), and expires requests after 60 s.
- The signing context names the backend: a signature for one backend (`example-approve`) fails at another.
- The number is fixed per auth session; a reloaded page keeps the same request and number. A new sign-in is a new
  request with new numbers.
- The page's poll needs the auth session's cookies and a fresh action code from Keycloak each time.

Status: **mitigated**.

## Stolen, lost or reset phone (A3)

- Signing needs Face ID or Touch ID (`biometryCurrentSet`, no passcode fallback).
- A thief who knows the passcode can enroll their own face. That invalidates the key, so the old key cannot be
  used; the danger is the app registering a new one. Whoever registers a key can approve, so registering (or
  re-registering) a key must need a full sign-in, never a stored session alone. The Swift package never makes a
  key on its own (`existingPublicKey()` only reads; `createKey()` is explicit); the app and backend must enforce
  the full sign-in.
- The key handle is `WhenUnlockedThisDeviceOnly`: not in backups, not on a restored or reset phone.
- Revoking the phone at the backend (`revoked_at`) stops new requests to it and answers from it.

Status: **mitigated**, given the backend revokes. Account recovery (reset the password, remove phones) is the
backend's and the realm's.

## Trust in the backend (A2, A4)

- Keycloak calls only the configured URL, `https` (plain `http` only to localhost), with a 60-second token for the
  service client; disabling that client or removing its role stops the calls. No secret is stored for it.
- The token is for the backend alone: `aud` is the configured audience client and it carries only the service
  account's roles on that client. It can be replayed against the backend for its 60 s. Keycloak's own admin API
  authorizes by the account's actual roles, not the token's, so the step refuses to use a service account holding
  any role beyond the audience client's and the realm's default roles (no `realm-management`, no master realm
  `admin` or `<realm>-realm` roles); give it only the backend's role and set the client's full scope off. The token
  is signed with the realm's default algorithm, whatever the signing-in client uses.
- Its issuer is configured, never taken from the request, so the browser's Host header cannot change it.
- The backend's routes take only a service token with the role it requires, must check `aud`, and must take its
  issuer and keys from its configuration, never from the token; it must refuse a person's token.
- The backend is trusted to answer promptly: timeouts bound each read, not a whole call, so a backend that drips
  bytes can hold sign-in threads.
- Keycloak trusts the backend's checked answer. A4 (a breached backend) can approve any request. Keycloak still
  compares the number, but A4 can read the choices and has a 1-in-3 guess.

Status: **accepted** for A4. To close it, the backend would return the signature and the phone's public key, and
Keycloak would check the signature against a key the person registered in Keycloak. That needs key registration
in Keycloak, which v1 leaves to the backend.

## User enumeration (A1, A2)

- Nothing about phones is asked or shown before the person is known: the count call happens only when the step
  runs, after the password in a flow that puts it there.
- The calls before a request (up to three) take longer when the person has a phone. That timing difference shows
  only to someone who already knows the password.

Status: **mitigated** behind a password. Before any secret (a passwordless flow), the approval page itself would
show that the contact has an app linked; such a flow should show the same page first for everyone, or accept
that.

## Fallback cannot be forced to approve (A1)

- Only an `answered` request with a result whose `decision` is `approve` and whose `number` is exactly the one
  shown (an integer that fits, no wrap-around) leads to "approved". Every error, timeout, unknown status, missing
  or malformed result, `skip`, or limit leads to fallback or a refusal, never to the approved note.
- The approved note is server side (auth session) and names the person it was given for; the condition skips the
  next step only for that person. A stored answer names its request.
- With no fallback (the person has none of the fallback credential), a deny, no answer, `skip`, a limit, a refused
  call, or a failed create refuses the sign-in rather than passing on the password alone.
- A create that fails after the backend may already have pushed is a fallback, never a pass.
- Keycloak stops waiting 65 s after creating a request, whatever the backend says.
- An action posted with no request in the session restarts the flow.
- A poll and a submit racing can both read a one-time result; the second then sees no result and falls back.
  That loses an approval, never makes one.

With **require the backend** on (the default), no way through remains: an unreachable backend is a fallback, or
a refusal without one.

With it off (a realm choosing availability), one remains: if the backend cannot be **reached** for the first call
(no connection, no answer in time, or a 5xx other than 503), the person passes as if the step were not there. A 4xx,
a 429 or 503, a malformed body, or a count that is not an integer is a fallback, never that. A step with a backend
URL but no audience, no issuer, or a plain-http URL fails closed and logs an error; it is never silently off. With
it off, an A1 who can slow the backend past its timeouts (flooding sign-ins for many people, say) can force the
pass-through for a person who has no fallback.

Status: **mitigated** with **require the backend** on, and for people with a fallback; **accepted** (availability
over lockout) for people without one when a realm turns it off.

## Denial of service (A1)

Someone who has the password can make the person's own sign-ins fall back: keep a request in flight (one a
minute), use up the request limit, or deny-and-cooldown by guessing wrong. With a fallback the person uses it;
without one they are refused until it lapses. Status: **accepted**; it needs the password, and the limits bound it.

## Logging and audit

- A deny or wrong number: a Keycloak `LOGIN_ERROR` event with error `phone_approval_denied` and the request id, and
  a log line, when Keycloak first reads it (poll, submit, or the person's next sign-in).
- An approval: a log line, and detail `phone_approval=approved` on the `LOGIN` event (lost if a required action
  runs before that event is sent).
- Fallbacks (with the reason), "another way", refusals, limits and an unreachable backend: log lines (no event).
- The backend is told a hash naming the sign-in, not Keycloak's session ids.
- The backend logs each request with the caller (`azp`) and each answer with the phone.
- No secret, key, signature or number appears in Keycloak's logs. The request id and user id do.

Status: **partial**. A realm must save login events (Realm settings › Events) for the Keycloak side to be kept.

## Out of scope

Compromise of Keycloak itself, of the realm signing key, or of the phone's OS. Phishing proxies (an attacker
relaying a real sign-in in real time) defeat number matching as they defeat codes; passkeys are the answer there.
