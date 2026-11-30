package com.parkeze.keycloak.phoneapproval;

import org.keycloak.models.KeycloakSession;
import org.keycloak.models.SingleUseObjectProvider;

import java.util.Map;

/**
 * Against push bombing: at most {@code maxRequests} approval requests per person in a 15-minute window, none for
 * {@code denyCooldownMinutes} after a deny, and the person's last request, so the next sign-in can see a deny the
 * last browser never read. Kept in Keycloak's single-use object store, shared by the cluster and gone on its own.
 *
 * <p>Keys put the person's user id last, after fixed-format fields, so no two people's keys can be equal.
 * {@code put} lands when the request commits; {@code putIfAbsent}, {@code get} and {@code remove} act at once.
 */
final class Limits {

    static final long WINDOW_S = 15 * 60;

    private final SingleUseObjectProvider store;
    private final Settings settings;
    private final String person;

    Limits(KeycloakSession session, Settings settings, String realmId, String userId) {
        this.store = session.singleUseObjects();
        this.settings = settings;
        this.person = realmId + ":" + userId;
    }

    /** Takes one request slot; false when the person may not get a request now. Atomic: each slot is a
     * putIfAbsent, so parallel sign-ins cannot take more than the limit. */
    boolean take(long nowSeconds) {
        if (store.contains(key("cooldown"))) return false;
        long window = nowSeconds / WINDOW_S;
        for (int slot = 0; slot < settings.maxRequests(); slot++) {
            // ponytail: fixed windows, so up to twice the limit fits across a boundary; a sliding window if that matters
            if (store.putIfAbsent(key("rate:" + window + ":" + slot), WINDOW_S)) return true;
        }
        return false;
    }

    void denied() {
        if (settings.denyCooldownMinutes() > 0) {
            store.put(key("cooldown"), settings.denyCooldownMinutes() * 60L, Map.of());
        }
    }

    /** The person's last request ({@code id}, and the {@code number} its browser showed), if it may be unread. */
    Map<String, String> lastRequest() {
        Map<String, String> last = store.get(key("last"));
        return last == null || !last.containsKey("id") || !last.containsKey("number") ? null : last;
    }

    void rememberRequest(String id, int number) {
        store.put(key("last"), WINDOW_S, Map.of("id", id, "number", String.valueOf(number)));
    }

    /** Forgets the last request only if it is still this one: a newer one's record must stay. */
    void forgetRequest(String id) {
        Map<String, String> last = store.get(key("last"));
        if (last != null && id.equals(last.get("id"))) store.remove(key("last"));
    }

    /** One request in flight per person: taken before creating it, atomically, so two sign-ins started together
     * cannot both create one (and leave one unrecorded). Lapses on its own after the request's life. */
    boolean claimInFlight(long seconds) {
        return store.putIfAbsent(key("inflight"), seconds);
    }

    void releaseInFlight() {
        store.remove(key("inflight"));
    }

    private String key(String what) {
        return "phone-approval:" + what + ":" + person;
    }
}
