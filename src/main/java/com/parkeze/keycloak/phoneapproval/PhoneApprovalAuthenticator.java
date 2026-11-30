package com.parkeze.keycloak.phoneapproval;

import com.fasterxml.jackson.databind.JsonNode;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.MultivaluedMap;
import jakarta.ws.rs.core.Response;
import org.jboss.logging.Logger;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.AuthenticationFlowError;
import org.keycloak.authentication.Authenticator;
import org.keycloak.device.DeviceRepresentationProvider;
import org.keycloak.events.EventType;
import org.keycloak.models.ClientModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.representations.account.DeviceRepresentation;
import org.keycloak.sessions.AuthenticationSessionModel;
import org.keycloak.util.JsonSerialization;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Random;

/**
 * Sign-in approval on a phone (docs/protocol.md). Placed in a browser flow after the person is known (after the
 * password, or ahead of a code step), it asks the configured backend whether the person has a phone with sign-in
 * on; if so, the backend pushes a request with three two-digit numbers, this page shows the right one, and the
 * person picks it on the phone, where the device key signs the answer. The backend checks the signature; this
 * reads the result and compares the number.
 *
 * <p>Approved, it leaves {@link #APPROVED_NOTE} and succeeds, and {@link NotApprovedCondition} skips the step it
 * stands in for. Anything else leads to that step (the fallback), or, when the person has no fallback credential,
 * refuses the sign-in. Only one case passes the person through as if the step were not there: the backend cannot
 * be reached at all for the first call (a connection error or timeout, not an answer), and the realm has not set
 * {@code requireBackend}.
 */
public class PhoneApprovalAuthenticator implements Authenticator {

    public static final String PROVIDER_ID = "phone-approval";
    public static final String APPROVED_NOTE = "phone-approval.approved";
    static final String REQUEST_NOTE = "phone-approval.request";
    static final String NUMBER_NOTE = "phone-approval.number";
    static final String CREATED_NOTE = "phone-approval.created";
    /** The final answer once read: the backend hands a result out once, and the page's poll may be the reader. */
    static final String OUTCOME_NOTE = "phone-approval.outcome";
    static final String TEMPLATE = "login-phone-approval.ftl";
    static final int TTL_S = 60;

    private static final Logger LOG = Logger.getLogger(PhoneApprovalAuthenticator.class);
    private static final Random RANDOM = new SecureRandom();

    /** EXPIRED: the request ran out its life unanswered (the backend's expired, or Keycloak's own clock). */
    enum Outcome { APPROVED, PENDING, DENIED, EXPIRED, NO_ANSWER }

    /** OFFER: the "we didn't hear from your phone" page, with Send again and the fallback. */
    enum Next { SIGNED_IN, FALLBACK, REFUSE, WAIT, OFFER }

    /** Set while the timed-out page is showing: no request is pending, Send again may start one. */
    static final String TIMED_OUT_NOTE = "phone-approval.timed-out";

    @Override
    public void authenticate(AuthenticationFlowContext context) {
        AuthenticationSessionModel auth = context.getAuthenticationSession();
        if (auth.getAuthNote(REQUEST_NOTE) != null) { // the page reloaded: same request, same number
            context.challenge(page(context));
            return;
        }
        if (auth.getAuthNote(TIMED_OUT_NOTE) != null) { // reloaded after a timeout: the same choice
            context.challenge(page(context));
            return;
        }
        start(context);
    }

    /** Asks for the person's phones and, if any, creates a request and shows its page. */
    private static void start(AuthenticationFlowContext context) {
        AuthenticationSessionModel auth = context.getAuthenticationSession();
        UserModel user = context.getUser();
        Settings settings = Settings.of(context.getAuthenticatorConfig());
        if (user == null || !settings.configured()) {
            context.success();
            return;
        }
        if (!settings.complete()) {
            LOG.errorf("phone approval is configured but incomplete (https backend URL, audience client and token issuer are required); failing closed");
            finish(context, Outcome.NO_ANSWER, null);
            return;
        }
        Backend backend = new Backend(context.getSession(), settings);
        Limits limits = new Limits(context.getSession(), settings, context.getRealm().getId(), user.getId());

        int phones;
        try {
            phones = backend.signinPhones(user.getId());
        } catch (Backend.Refused | RuntimeException e) {
            LOG.warnf("phone approval for user %s: backend refused the phone count: %s", user.getId(), e.getMessage());
            finish(context, Outcome.NO_ANSWER, null);
            return;
        } catch (IOException e) {
            if (settings.requireBackend()) {
                LOG.warnf("phone approval for user %s: backend unreachable, required: %s", user.getId(), e.getMessage());
                finish(context, Outcome.NO_ANSWER, null);
            } else {
                LOG.warnf("phone approval skipped for user %s, backend unreachable: %s", user.getId(), e.getMessage());
                context.success();
            }
            return;
        }
        if (phones <= 0) {
            context.success();
            return;
        }

        // One request in flight per person. Taken first, so nothing below reads a request another tab still waits on.
        if (!limits.claimInFlight(TTL_S + 5)) {
            LOG.infof("phone approval for user %s: a request is still waiting on the phone", user.getId());
            finish(context, Outcome.NO_ANSWER, "A sign-in request is already waiting on your phone. Try again in a minute.");
            return;
        }
        // A deny the last browser never read (it gave up, or never asked) still counts.
        if (readLastRequest(context, backend, limits) == Outcome.DENIED) {
            limits.releaseInFlight(); // the cooldown it starts is written when this request commits
            finish(context, Outcome.NO_ANSWER, "Too many sign-in requests. Try again in a few minutes.");
            return;
        }
        if (!limits.take(System.currentTimeMillis() / 1000)) {
            limits.releaseInFlight();
            LOG.infof("phone approval for user %s: limited", user.getId());
            finish(context, Outcome.NO_ANSWER, "Too many sign-in requests. Try again in a few minutes.");
            return;
        }

        int[] choices = choices(RANDOM);
        int number = choices[RANDOM.nextInt(choices.length)];
        JsonNode created;
        try {
            created = backend.create(request(context, user, choices));
        } catch (IOException | RuntimeException e) {
            // The backend may have pushed before failing: a fallback, never a pass. The in-flight claim stays until
            // it lapses, since a request may exist.
            LOG.warnf("phone approval for user %s: request not created: %s", user.getId(), e.getMessage());
            finish(context, Outcome.NO_ANSWER, null);
            return;
        }
        String id = created.path("id").asText("");
        if (id.isEmpty() || created.path("phones").asInt(0) <= 0) {
            // The count said there is a phone; a backend that now takes no request is limiting the person.
            limits.releaseInFlight();
            LOG.infof("phone approval for user %s: backend took no request", user.getId());
            finish(context, Outcome.NO_ANSWER, null);
            return;
        }
        limits.rememberRequest(id, number);
        auth.setAuthNote(REQUEST_NOTE, id);
        auth.setAuthNote(NUMBER_NOTE, String.valueOf(number));
        auth.setAuthNote(CREATED_NOTE, String.valueOf(System.currentTimeMillis() / 1000));
        context.challenge(page(context));
    }

    /** Reads the person's previous request, if one may be unread (no browser waits on it any more: the caller holds
     * the in-flight claim): DENIED if it was denied (now recorded), else NO_ANSWER (nothing to act on). */
    private static Outcome readLastRequest(AuthenticationFlowContext context, Backend backend, Limits limits) {
        Map<String, String> previous = limits.lastRequest();
        if (previous == null) return Outcome.NO_ANSWER;
        String last = previous.get("id");
        Outcome outcome;
        try {
            outcome = decide(backend.status(last), Integer.parseInt(previous.get("number")));
        } catch (IOException | RuntimeException e) {
            return Outcome.NO_ANSWER; // unreadable: nothing to learn from it
        }
        if (outcome == Outcome.PENDING) return Outcome.NO_ANSWER; // the backend will expire it
        limits.forgetRequest(last);
        if (outcome == Outcome.DENIED) {
            recordDeny(context, limits, last);
            return Outcome.DENIED;
        }
        return Outcome.NO_ANSWER;
    }

    @Override
    public void action(AuthenticationFlowContext context) {
        AuthenticationSessionModel auth = context.getAuthenticationSession();
        String id = auth.getAuthNote(REQUEST_NOTE);
        MultivaluedMap<String, String> form = context.getHttpRequest().getDecodedFormParameters();
        boolean poll = form.containsKey("poll");
        if (id == null && auth.getAuthNote(TIMED_OUT_NOTE) != null && !poll) { // the timed-out page's choice
            if (form.containsKey("resend")) {
                auth.removeAuthNote(TIMED_OUT_NOTE);
                LOG.infof("phone approval for user %s: send again", context.getUser().getId());
                start(context); // the limits, the cooldown and one request in flight apply as to any request
            } else if (form.containsKey("skip")) {
                auth.removeAuthNote(TIMED_OUT_NOTE);
                finish(context, Outcome.NO_ANSWER, null);
            } else {
                context.challenge(page(context));
            }
            return;
        }
        if (id == null) { // nothing pending in this session: start over rather than pass
            context.resetFlow();
            return;
        }
        Settings settings = Settings.of(context.getAuthenticatorConfig());
        Limits limits = new Limits(context.getSession(), settings, context.getRealm().getId(), context.getUser().getId());
        Outcome outcome;
        String stored = auth.getAuthNote(OUTCOME_NOTE);
        if (stored != null && stored.startsWith(id + ":")) {
            outcome = Outcome.valueOf(stored.substring(id.length() + 1));
        } else if (form.containsKey("skip") && !poll) {
            // The request may still be answered: the claim and the record stay until it is read or lapses, so the next
            // sign-in waits for it rather than stacking another push, and a deny of it is still recorded.
            outcome = Outcome.NO_ANSWER;
            LOG.infof("phone approval %s: the person chose another way", id);
        } else {
            try {
                outcome = decide(new Backend(context.getSession(), settings).status(id), Integer.parseInt(auth.getAuthNote(NUMBER_NOTE)));
            } catch (IOException | RuntimeException e) {
                LOG.warnf("phone approval %s unread: %s", id, e.getMessage());
                outcome = poll ? Outcome.PENDING : Outcome.NO_ANSWER;
            }
            if (outcome == Outcome.PENDING && expired(auth)) outcome = Outcome.EXPIRED; // Keycloak's own clock too
            if (outcome != Outcome.PENDING) {
                // Recorded when first read, by the poll or the submit, so a browser that stops here still leaves it.
                auth.setAuthNote(OUTCOME_NOTE, id + ":" + outcome.name());
                limits.forgetRequest(id);
                limits.releaseInFlight();
                if (outcome == Outcome.DENIED) recordDeny(context, limits, id);
            }
        }

        if (poll) { // the page's check: answer, change nothing, hand it a fresh action URL
            String body = "{\"done\":" + (outcome != Outcome.PENDING) + ",\"action\":"
                    + quote(context.getActionUrl(context.generateAccessCode()).toString()) + "}";
            context.challenge(Response.ok(body, MediaType.APPLICATION_JSON_TYPE)
                    .header("Cache-Control", "no-store").build());
            return;
        }
        finish(context, outcome, outcome == Outcome.DENIED ? "Sign-in was denied on your phone." : null);
    }

    private static void recordDeny(AuthenticationFlowContext context, Limits limits, String id) {
        limits.denied();
        context.getEvent().clone().event(EventType.LOGIN_ERROR).user(context.getUser())
                .detail("phone_request", id).error("phone_approval_denied");
        LOG.infof("sign-in denied on a phone: user %s, request %s", context.getUser().getId(), id);
    }

    private static boolean expired(AuthenticationSessionModel auth) {
        String created = auth.getAuthNote(CREATED_NOTE);
        return created != null && System.currentTimeMillis() / 1000 > Long.parseLong(created) + TTL_S + 5;
    }

    private static void finish(AuthenticationFlowContext context, Outcome outcome, String refusal) {
        AuthenticationSessionModel auth = context.getAuthenticationSession();
        String user = context.getUser() == null ? "?" : context.getUser().getId();
        switch (next(outcome, hasFallback(context), Settings.of(context.getAuthenticatorConfig()).offerOnNoAnswer())) {
            case WAIT -> context.challenge(page(context));
            case OFFER -> {
                clear(auth);
                auth.setAuthNote(TIMED_OUT_NOTE, "true");
                LOG.infof("phone approval for user %s: no answer in time, offering to send again", user);
                context.challenge(page(context));
            }
            case SIGNED_IN -> {
                clear(auth);
                auth.setAuthNote(APPROVED_NOTE, context.getUser().getId()); // good for this person only
                context.getEvent().detail("phone_approval", "approved");
                LOG.infof("sign-in approved on a phone: user %s", user);
                context.success();
            }
            case FALLBACK -> {
                clear(auth);
                LOG.infof("phone approval for user %s: %s, on to the next step", user, outcome);
                context.success();
            }
            case REFUSE -> {
                clear(auth);
                LOG.infof("phone approval for user %s: %s and no fallback, refused", user, outcome);
                context.failure(AuthenticationFlowError.ACCESS_DENIED, context.form()
                        .setError(refusal != null ? refusal : "No answer from your phone. Try signing in again.")
                        .createErrorPage(Response.Status.UNAUTHORIZED));
            }
        }
    }

    /** Where a final answer leads. Nothing but an approval ever signs in here. A real timeout offers to send again
     * (unless the realm set onNoAnswer to fallback); every other way of not being approved falls back at once. */
    static Next next(Outcome outcome, boolean hasFallback, boolean offerOnNoAnswer) {
        return switch (outcome) {
            case APPROVED -> Next.SIGNED_IN;
            case PENDING -> Next.WAIT;
            case EXPIRED -> offerOnNoAnswer ? Next.OFFER : hasFallback ? Next.FALLBACK : Next.REFUSE;
            case DENIED, NO_ANSWER -> hasFallback ? Next.FALLBACK : Next.REFUSE;
        };
    }

    /** What the backend's {@code {status, result?}} means for the number the browser showed. */
    static Outcome decide(JsonNode status, int shown) {
        switch (status.path("status").asText("")) {
            case "pending":
                return Outcome.PENDING;
            case "answered":
                JsonNode result = status.path("result");
                if (!result.isObject()) return Outcome.NO_ANSWER; // the backend has not accepted the signature
                String decision = result.path("decision").asText("");
                if ("deny".equals(decision)) return Outcome.DENIED; // whatever the number (a deny carries 0)
                if (!"approve".equals(decision)) return Outcome.NO_ANSWER;
                JsonNode number = result.path("number");
                // A number the browser did not show: someone else's sign-in, or a guess. Never an approval.
                return number.isIntegralNumber() && number.canConvertToInt() && number.intValue() == shown
                        ? Outcome.APPROVED : Outcome.DENIED;
            case "expired":
                return Outcome.EXPIRED;
            default: // cancelled, anything unknown
                return Outcome.NO_ANSWER;
        }
    }

    /** Three different two-digit numbers. */
    static int[] choices(Random random) {
        int a = 10 + random.nextInt(90);
        int b;
        do { b = 10 + random.nextInt(90); } while (b == a);
        int c;
        do { c = 10 + random.nextInt(90); } while (c == a || c == b);
        return new int[] {a, b, c};
    }

    private static Map<String, Object> request(AuthenticationFlowContext context, UserModel user, int[] choices) {
        ClientModel client = context.getAuthenticationSession().getClient();
        String app = client.getName() != null && !client.getName().isBlank() && !client.getName().startsWith("${")
                ? client.getName() : client.getClientId();
        if (app.length() > 80) app = app.substring(0, 80);
        DeviceRepresentationProvider devices = context.getSession().getProvider(DeviceRepresentationProvider.class);
        DeviceRepresentation device = devices == null ? null : devices.deviceRepresentation();
        Map<String, Object> ctx = new LinkedHashMap<>();
        ctx.put("app", app);
        ctx.put("browser", device == null ? null : device.getBrowser());
        ctx.put("os", device == null ? null : join(device.getOs(), device.getOsVersion()));
        String title = "Sign in to " + app;
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("title", title);
        payload.put("context", ctx);
        payload.put("choices", choices);
        Map<String, Object> request = new LinkedHashMap<>();
        request.put("userSub", user.getId());
        request.put("kind", "approve");
        request.put("source", "signin");
        request.put("sourceRef", sourceRef(context.getAuthenticationSession()));
        request.put("title", title);
        request.put("payload", payload);
        request.put("ttlS", TTL_S);
        return request;
    }

    /** Names this sign-in to the backend without handing it the auth session id (which becomes the session's sid). */
    static String sourceRef(AuthenticationSessionModel auth) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(
                    (auth.getParentSession().getId() + "." + auth.getTabId()).getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest, 0, 16);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    private static Response page(AuthenticationFlowContext context) {
        return context.form()
                .setAttribute("approvalNumber", context.getAuthenticationSession().getAuthNote(NUMBER_NOTE))
                .setAttribute("approvalCanSkip", hasFallback(context))
                .setAttribute("approvalTtl", TTL_S)
                .setAttribute("approvalTimedOut", context.getAuthenticationSession().getAuthNote(TIMED_OUT_NOTE) != null)
                .createForm(TEMPLATE);
    }

    /** Whether a step follows that the person can use instead: always, unless a credential type is configured
     * for it and the person has none. */
    private static boolean hasFallback(AuthenticationFlowContext context) {
        String type = Settings.of(context.getAuthenticatorConfig()).fallbackCredential();
        return type.isEmpty() || (context.getUser() != null && context.getUser().credentialManager().isConfiguredFor(type));
    }

    private static void clear(AuthenticationSessionModel auth) {
        auth.removeAuthNote(REQUEST_NOTE);
        auth.removeAuthNote(NUMBER_NOTE);
        auth.removeAuthNote(CREATED_NOTE);
        auth.removeAuthNote(OUTCOME_NOTE);
        auth.removeAuthNote(TIMED_OUT_NOTE);
    }

    private static String join(String a, String b) {
        if (a == null || a.isBlank() || "Other".equals(a)) return null;
        return b == null || b.isBlank() || "Unknown".equals(b) ? a : a + " " + b;
    }

    private static String quote(String s) {
        try {
            return JsonSerialization.writeValueAsString(s);
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    @Override public boolean requiresUser() { return true; }
    @Override public boolean configuredFor(KeycloakSession session, RealmModel realm, UserModel user) { return true; }
    @Override public void setRequiredActions(KeycloakSession session, RealmModel realm, UserModel user) { }
    @Override public void close() { }
}
