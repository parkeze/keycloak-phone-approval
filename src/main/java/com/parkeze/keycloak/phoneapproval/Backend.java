package com.parkeze.keycloak.phoneapproval;

import com.fasterxml.jackson.databind.JsonNode;
import org.apache.http.client.config.RequestConfig;
import org.keycloak.http.simple.SimpleHttp;
import org.keycloak.http.simple.SimpleHttpRequest;
import org.keycloak.models.ClientModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.RoleModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.utils.RoleUtils;
import org.keycloak.crypto.Algorithm;
import org.keycloak.crypto.SignatureProvider;
import org.keycloak.jose.jws.JWSBuilder;
import org.keycloak.representations.AccessToken;

import java.io.IOException;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

/**
 * The approval backend (docs/protocol.md): the person's phones, creating an {@code approve} request, reading its
 * answer. It is called with an access token of the realm for the configured service client's service account,
 * which Keycloak signs itself with the realm's key: no client secret is kept or sent. The token is for the backend
 * alone: {@code aud} is the configured audience client, and it carries only the roles the account has on that
 * client (directly, through groups or composites), so it opens nothing else in Keycloak. Disabling the service
 * client or taking the role away stops the calls.
 */
final class Backend {

    private static final RequestConfig TIMEOUTS = RequestConfig.custom()
            .setConnectTimeout(2000).setConnectionRequestTimeout(2000).setSocketTimeout(3000).build();
    private static final long TOKEN_LIFETIME_S = 60;
    private static final org.jboss.logging.Logger LOG = org.jboss.logging.Logger.getLogger(Backend.class);

    /** The backend answered, but not with a usable 2xx JSON body. Unlike an unreachable backend, never a pass. */
    static final class Refused extends IOException {
        Refused(String message) { super(message); }
    }

    private final KeycloakSession session;
    private final Settings settings;

    Backend(KeycloakSession session, Settings settings) {
        this.session = session;
        this.settings = settings;
    }

    /** How many of the person's phones have sign-in on. */
    int signinPhones(String sub) throws IOException {
        JsonNode count = call(http().doGet(settings.backendUrl() + "/internal/phones?signin=true&sub=" + enc(sub))).path("count");
        if (!count.isIntegralNumber() || !count.canConvertToInt() || count.intValue() < 0) {
            throw new Refused("backend answered without an integer count");
        }
        return count.intValue();
    }

    /** {@code {id, phones}} of the new request; {@code id} is null when no phone can take it. */
    JsonNode create(Map<String, Object> request) throws IOException {
        return call(http().doPost(settings.backendUrl() + "/internal/phone-requests").json(request));
    }

    /** {@code {status, result?}}. */
    JsonNode status(String id) throws IOException {
        return call(http().doGet(settings.backendUrl() + "/internal/phone-requests/" + enc(id)));
    }

    private SimpleHttp http() {
        return SimpleHttp.create(session).withRequestConfig(TIMEOUTS);
    }

    private JsonNode call(SimpleHttpRequest request) throws IOException {
        String token = serviceToken();
        if (token == null) {
            throw new Refused("service client " + settings.serviceClient() + " is missing, disabled, has no service account, or no role on " + settings.audience());
        }
        try (var response = request.auth(token).acceptJson().asResponse()) {
            int status = response.getStatus();
            // A 5xx is the backend (or a proxy in front of it) failing, the same as not reaching it. Not 503 or 429:
            // those are what an overloaded or rate-limiting backend answers, which a password holder can cause.
            if (status / 100 == 5 && status != 503) throw new IOException("backend answered " + status);
            if (status / 100 != 2) throw new Refused("backend answered " + status);
            JsonNode body;
            try {
                body = response.asJson();
            } catch (IOException e) {
                throw new Refused("backend answered " + status + " with a body that is not JSON");
            }
            if (body == null || !body.isObject()) throw new Refused("backend answered " + status + " without a JSON object");
            return body;
        }
    }

    private String serviceToken() {
        RealmModel realm = session.getContext().getRealm();
        ClientModel client = realm.getClientByClientId(settings.serviceClient());
        if (client == null || !client.isEnabled() || !client.isServiceAccountsEnabled()) return null;
        UserModel account = session.users().getServiceAccount(client);
        if (account == null || !account.isEnabled()) return null;

        ClientModel audience = realm.getClientByClientId(settings.audience());
        if (audience == null) return null;
        // Keycloak's own APIs (the admin API above all) authorize by the account's roles and the client's scope, not
        // by this token's claims, so the account may hold nothing but the audience client's roles and the realm's
        // default roles. Anything more (realm-management, a master realm's admin or <realm>-realm roles) and the
        // account is never used.
        Set<RoleModel> allowed = RoleUtils.expandCompositeRoles(Set.of(realm.getDefaultRole()));
        for (RoleModel role : RoleUtils.getDeepUserRoleMappings(account)) {
            boolean audienceRole = role.isClientRole() && audience.getId().equals(role.getContainerId());
            if (!audienceRole && !allowed.contains(role)) {
                LOG.errorf("service client %s holds role %s beyond %s's and the default roles; phone approval will not use it",
                        client.getClientId(), role.getName(), audience.getClientId());
                return null;
            }
        }
        AccessToken token = new AccessToken();
        audience.getRolesStream().filter(account::hasRole)
                .forEach(role -> token.addAccess(audience.getClientId()).addRole(role.getName()));
        if (token.getResourceAccess().isEmpty()) return null;

        long now = System.currentTimeMillis() / 1000;
        token.id(UUID.randomUUID().toString());
        token.issuer(settings.tokenIssuer());
        token.audience(audience.getClientId());
        token.subject(account.getId());
        token.type("Bearer");
        token.issuedFor(client.getClientId());
        token.iat(now);
        token.exp(now + TOKEN_LIFETIME_S);
        // Signed with the realm's default algorithm, not the one of the client the person is signing in to.
        String algorithm = realm.getDefaultSignatureAlgorithm() == null ? Algorithm.RS256 : realm.getDefaultSignatureAlgorithm();
        SignatureProvider signer = session.getProvider(SignatureProvider.class, algorithm);
        if (signer == null) return null;
        return new JWSBuilder().type("JWT").jsonContent(token).sign(signer.signer());
    }

    private static String enc(String s) {
        return URLEncoder.encode(s, StandardCharsets.UTF_8);
    }
}
