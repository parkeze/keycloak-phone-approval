package com.parkeze.keycloak.phoneapproval;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.keycloak.models.AuthenticatorConfigModel;

import java.util.Map;
import java.util.Random;

import static com.parkeze.keycloak.phoneapproval.PhoneApprovalAuthenticator.Next;
import static com.parkeze.keycloak.phoneapproval.PhoneApprovalAuthenticator.Outcome.*;
import static com.parkeze.keycloak.phoneapproval.PhoneApprovalAuthenticator.decide;
import static com.parkeze.keycloak.phoneapproval.PhoneApprovalAuthenticator.next;
import static org.junit.jupiter.api.Assertions.*;

/** What the backend's answer means, where it leads, and the numbers offered. */
class PhoneApprovalAuthenticatorTest {

    private static PhoneApprovalAuthenticator.Outcome of(String json, int shown) throws Exception {
        return decide(new ObjectMapper().readTree(json), shown);
    }

    @Test
    void readsTheAnswer() throws Exception {
        assertEquals(PENDING, of("{\"status\":\"pending\"}", 42));
        assertEquals(APPROVED, of("{\"status\":\"answered\",\"result\":{\"decision\":\"approve\",\"number\":42}}", 42));
        // A number the browser did not show is a deny, never an approval.
        assertEquals(DENIED, of("{\"status\":\"answered\",\"result\":{\"decision\":\"approve\",\"number\":17}}", 42));
        assertEquals(DENIED, of("{\"status\":\"answered\",\"result\":{\"decision\":\"approve\",\"number\":\"42\"}}", 42));
        assertEquals(DENIED, of("{\"status\":\"answered\",\"result\":{\"decision\":\"approve\"}}", 42));
        // 2^32 + 42 must not wrap around to 42.
        assertEquals(DENIED, of("{\"status\":\"answered\",\"result\":{\"decision\":\"approve\",\"number\":4294967338}}", 42));
        assertEquals(DENIED, of("{\"status\":\"answered\",\"result\":{\"decision\":\"approve\",\"number\":42.0}}", 42));
        assertEquals(DENIED, of("{\"status\":\"answered\",\"result\":{\"decision\":\"deny\",\"number\":42}}", 42));
        // The app's deny carries number 0: a deny whatever the number.
        assertEquals(DENIED, of("{\"status\":\"answered\",\"result\":{\"decision\":\"deny\",\"number\":0}}", 42));
        // Answered but no result: the backend has not accepted the signature. Never an approval.
        assertEquals(NO_ANSWER, of("{\"status\":\"answered\"}", 42));
        assertEquals(NO_ANSWER, of("{\"status\":\"answered\",\"result\":null}", 42));
        assertEquals(NO_ANSWER, of("{\"status\":\"answered\",\"result\":\"approve\"}", 42));
        assertEquals(NO_ANSWER, of("{\"status\":\"answered\",\"result\":{\"decision\":\"APPROVE\",\"number\":42}}", 42));
        assertEquals(NO_ANSWER, of("{\"status\":\"expired\"}", 42));
        assertEquals(NO_ANSWER, of("{\"status\":\"cancelled\"}", 42));
        assertEquals(NO_ANSWER, of("{\"status\":\"approved\"}", 42));
        assertEquals(NO_ANSWER, of("{}", 42));
    }

    @Test
    void onlyAnApprovalSignsIn() {
        for (var o : PhoneApprovalAuthenticator.Outcome.values()) {
            for (boolean fallback : new boolean[] {true, false}) {
                Next n = next(o, fallback);
                assertEquals(o == APPROVED, n == Next.SIGNED_IN, o + " fallback=" + fallback);
            }
        }
        // Without a step to fall back to, a deny or no answer refuses rather than passing on the password alone.
        assertEquals(Next.REFUSE, next(DENIED, false));
        assertEquals(Next.REFUSE, next(NO_ANSWER, false));
        assertEquals(Next.FALLBACK, next(DENIED, true));
        assertEquals(Next.FALLBACK, next(NO_ANSWER, true));
        assertEquals(Next.WAIT, next(PENDING, false));
    }

    @Test
    void readsItsSettings() {
        assertFalse(Settings.of(null).configured());
        AuthenticatorConfigModel config = new AuthenticatorConfigModel();
        config.setConfig(Map.of(Settings.BACKEND_URL, "https://backend.example/api/v1/", Settings.AUDIENCE, "backend",
                Settings.TOKEN_ISSUER, "https://auth.example/realms/r"));
        Settings s = Settings.of(config);
        assertTrue(s.configured() && s.complete());
        assertEquals("https://backend.example/api/v1", s.backendUrl());
        assertEquals("phone-approval", s.serviceClient());
        assertEquals("otp", s.fallbackCredential());
        assertTrue(s.requireBackend()); // secure by default
        assertEquals(5, s.maxRequests());
        // A backend URL without an issuer or an audience, or over http, is configured but incomplete: it fails
        // closed, it is never silently off. Neither is ever taken from the request.
        config.setConfig(Map.of(Settings.BACKEND_URL, "https://backend.example", Settings.AUDIENCE, "backend"));
        assertTrue(Settings.of(config).configured());
        assertFalse(Settings.of(config).complete());
        config.setConfig(Map.of(Settings.BACKEND_URL, "https://backend.example", Settings.TOKEN_ISSUER, "https://a/realms/r"));
        assertFalse(Settings.of(config).complete());
        config.setConfig(Map.of(Settings.BACKEND_URL, "http://backend.example", Settings.AUDIENCE, "b", Settings.TOKEN_ISSUER, "https://a/realms/r"));
        assertTrue(Settings.of(config).configured());
        assertFalse(Settings.of(config).complete());
        config.setConfig(Map.of(Settings.FALLBACK_CREDENTIAL, "", Settings.MAX_REQUESTS, "x", Settings.REQUIRE_BACKEND, "false"));
        s = Settings.of(config);
        assertEquals("", s.fallbackCredential()); // present and blank (as an API can store it): no credential needed
        // Keycloak drops an empty value when the admin console saves, so "none" is how to say it there.
        config.setConfig(Map.of(Settings.FALLBACK_CREDENTIAL, "none"));
        assertEquals("", Settings.of(config).fallbackCredential());
        config.setConfig(Map.of(Settings.FALLBACK_CREDENTIAL, "otp"));
        assertEquals("otp", Settings.of(config).fallbackCredential());
        config.setConfig(Map.of(Settings.BACKEND_URL, "https://b.example"));
        assertEquals("otp", Settings.of(config).fallbackCredential()); // missing: the default
        assertEquals(5, s.maxRequests());
        assertFalse(s.requireBackend());
    }

    @Test
    void backendOnlyOverHttps() {
        assertTrue(Settings.secure("https://backend.example/api"));
        assertTrue(Settings.secure("http://localhost:8080"));
        assertTrue(Settings.secure("http://[::1]:8080"));
        assertFalse(Settings.secure("http://backend.example/api"));
        assertFalse(Settings.secure("ftp://backend.example"));
        assertFalse(Settings.secure("https://user:pw@backend.example"));
        assertFalse(Settings.secure("https:///nohost"));
        assertFalse(Settings.secure("not a url"));
        assertFalse(Settings.secure(null));
    }

    @Test
    void offersThreeDifferentTwoDigitNumbers() {
        Random random = new Random(7);
        for (int i = 0; i < 10_000; i++) {
            int[] c = PhoneApprovalAuthenticator.choices(random);
            assertEquals(3, c.length);
            for (int n : c) assertTrue(n >= 10 && n <= 99, "two digits: " + n);
            assertTrue(c[0] != c[1] && c[1] != c[2] && c[0] != c[2]);
        }
    }
}
