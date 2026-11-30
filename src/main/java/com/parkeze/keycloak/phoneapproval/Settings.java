package com.parkeze.keycloak.phoneapproval;

import org.keycloak.models.AuthenticatorConfigModel;

import java.net.URI;
import java.util.Map;

/** The execution's configuration (Authentication › the step's ⚙). Every realm configures its own. */
record Settings(String backendUrl, String serviceClient, String audience, String tokenIssuer, String fallbackCredential,
                boolean requireBackend, int maxRequests, int denyCooldownMinutes, boolean offerOnNoAnswer) {

    static final String BACKEND_URL = "backendUrl";
    static final String SERVICE_CLIENT = "serviceClient";
    static final String AUDIENCE = "audience";
    static final String TOKEN_ISSUER = "tokenIssuer";
    static final String FALLBACK_CREDENTIAL = "fallbackCredential";
    static final String REQUIRE_BACKEND = "requireBackend";
    static final String MAX_REQUESTS = "maxRequestsPer15Minutes";
    static final String DENY_COOLDOWN = "denyCooldownMinutes";
    static final String ON_NO_ANSWER = "onNoAnswer";

    static final String DEFAULT_SERVICE_CLIENT = "phone-approval";
    static final String DEFAULT_FALLBACK = "otp";
    /** The step after this one needs no credential (a code by text or email is always there). Keycloak drops an
     * empty config value on save, so "empty" cannot be configured; this word can. */
    static final String NO_CREDENTIAL = "none";
    static final int DEFAULT_MAX_REQUESTS = 5;
    static final int DEFAULT_DENY_COOLDOWN = 10;

    static Settings of(AuthenticatorConfigModel model) {
        Map<String, String> c = model == null || model.getConfig() == null ? Map.of() : model.getConfig();
        String url = trim(c.get(BACKEND_URL));
        return new Settings(url == null ? null : url.replaceAll("/+$", ""),
                orElse(trim(c.get(SERVICE_CLIENT)), DEFAULT_SERVICE_CLIENT),
                trim(c.get(AUDIENCE)),
                trim(c.get(TOKEN_ISSUER)),
                fallback(c),
                // On unless turned off: a backend that cannot be reached is then a fallback (or a refusal), not a pass.
                !"false".equalsIgnoreCase(trim(c.get(REQUIRE_BACKEND))),
                number(c.get(MAX_REQUESTS), DEFAULT_MAX_REQUESTS),
                number(c.get(DENY_COOLDOWN), DEFAULT_DENY_COOLDOWN),
                // offer (default): a timed-out request shows "we didn't hear from your phone" with Send again;
                // fallback: go straight to the next step, as before.
                !"fallback".equalsIgnoreCase(trim(c.get(ON_NO_ANSWER))));
    }

    /** A backend URL is set: the realm means the step to run. Without one it passes everyone through. */
    boolean configured() {
        return backendUrl != null;
    }

    /**
     * What a configured step needs: a backend over https (http only to localhost), the audience client the backend
     * expects, and the issuer it checks, never taken from the request, whose host the browser picks. Configured but
     * incomplete, the step fails closed (fallback, or a refusal), never silently off.
     */
    boolean complete() {
        return secure(backendUrl) && audience != null && tokenIssuer != null;
    }

    static boolean secure(String url) {
        if (url == null) return false;
        try {
            URI u = URI.create(url);
            if (u.getHost() == null || u.getUserInfo() != null) return false;
            if ("https".equals(u.getScheme())) return true;
            return "http".equals(u.getScheme())
                    && ("localhost".equals(u.getHost()) || "127.0.0.1".equals(u.getHost()) || "[::1]".equals(u.getHost()));
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    /** The credential type the next step needs, or "" when it needs none. Missing means the default, otp. */
    private static String fallback(Map<String, String> c) {
        if (!c.containsKey(FALLBACK_CREDENTIAL)) return DEFAULT_FALLBACK;
        String v = trim(c.get(FALLBACK_CREDENTIAL));
        return v == null || NO_CREDENTIAL.equalsIgnoreCase(v) ? "" : v;
    }

    private static String trim(String s) {
        return s == null || s.isBlank() ? null : s.trim();
    }

    private static String orElse(String s, String fallback) {
        return s == null ? fallback : s;
    }

    private static int number(String s, int fallback) {
        try {
            return s == null || s.isBlank() ? fallback : Math.max(0, Integer.parseInt(s.trim()));
        } catch (NumberFormatException e) {
            return fallback;
        }
    }
}
