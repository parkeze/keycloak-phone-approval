package com.parkeze.keycloak.phoneapproval;

import org.keycloak.Config;
import org.keycloak.authentication.Authenticator;
import org.keycloak.authentication.AuthenticatorFactory;
import org.keycloak.models.AuthenticationExecutionModel.Requirement;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.provider.ProviderConfigProperty;
import org.keycloak.provider.ProviderConfigurationBuilder;

import java.util.List;

/** Factory for {@link PhoneApprovalAuthenticator}. Provider ID: {@code phone-approval}. */
public class PhoneApprovalAuthenticatorFactory implements AuthenticatorFactory {

    private static final PhoneApprovalAuthenticator SINGLETON = new PhoneApprovalAuthenticator();
    private static final List<ProviderConfigProperty> PROPERTIES = ProviderConfigurationBuilder.create()
            .property().name(Settings.BACKEND_URL).label("Backend URL").type(ProviderConfigProperty.STRING_TYPE)
            .helpText("Base URL of the approval backend (docs/protocol.md), https; /internal/... is added to it. Empty: the step passes everyone through.")
            .add()
            .property().name(Settings.SERVICE_CLIENT).label("Service client").type(ProviderConfigProperty.STRING_TYPE)
            .defaultValue(Settings.DEFAULT_SERVICE_CLIENT)
            .helpText("Confidential client whose service account calls the backend. No secret is used: Keycloak signs its token.")
            .add()
            .property().name(Settings.AUDIENCE).label("Audience client").type(ProviderConfigProperty.STRING_TYPE)
            .helpText("Client id the backend requires as aud. The token carries only the service account's roles on this client. Required.")
            .add()
            .property().name(Settings.TOKEN_ISSUER).label("Token issuer").type(ProviderConfigProperty.STRING_TYPE)
            .helpText("The iss the backend checks, e.g. https://auth.example.com/realms/myrealm. Required; never taken from the request.")
            .add()
            .property().name(Settings.REQUIRE_BACKEND).label("Require the backend").type(ProviderConfigProperty.BOOLEAN_TYPE)
            .defaultValue("true")
            .helpText("On (default): a backend that cannot be reached leads to the fallback, or a refusal without one. Off: such a person passes as if the step were not there, for availability, which someone holding the password may be able to force.")
            .add()
            .property().name(Settings.FALLBACK_CREDENTIAL).label("Fallback credential").type(ProviderConfigProperty.STRING_TYPE)
            .defaultValue(Settings.DEFAULT_FALLBACK)
            .helpText("Credential type the step after this one needs (otp). none: that step needs no credential and is always available, such as a code by text or email. A person without it is refused on a deny or no answer.")
            .add()
            .property().name(Settings.ON_NO_ANSWER).label("When the phone does not answer").type(ProviderConfigProperty.LIST_TYPE)
            .options("offer", "fallback").defaultValue("offer")
            .helpText("offer: after the request runs out, say so and offer Send again or the next step. fallback: go to the next step at once.")
            .add()
            .property().name(Settings.MAX_REQUESTS).label("Requests per 15 minutes").type(ProviderConfigProperty.STRING_TYPE)
            .defaultValue(String.valueOf(Settings.DEFAULT_MAX_REQUESTS))
            .helpText("At most this many approval requests per person in a 15-minute window.")
            .add()
            .property().name(Settings.DENY_COOLDOWN).label("Cooldown after a deny (minutes)").type(ProviderConfigProperty.STRING_TYPE)
            .defaultValue(String.valueOf(Settings.DEFAULT_DENY_COOLDOWN))
            .helpText("No approval requests to a person for this long after they deny one.")
            .add()
            .build();

    @Override public String getId()                               { return PhoneApprovalAuthenticator.PROVIDER_ID; }
    @Override public String getDisplayType()                      { return "Phone approval"; }
    @Override public String getReferenceCategory()                { return "phone-approval"; }
    @Override public String getHelpText() {
        return "Someone with a phone that has sign-in on approves on the phone by picking the number shown. "
                + "Approved, the step after it is skipped (Condition - not approved on a phone); otherwise it runs.";
    }
    @Override public boolean isConfigurable()                     { return true; }
    @Override public boolean isUserSetupAllowed()                 { return false; }
    @Override public Requirement[] getRequirementChoices()        { return new Requirement[] {Requirement.REQUIRED, Requirement.DISABLED}; }
    @Override public List<ProviderConfigProperty> getConfigProperties() { return PROPERTIES; }
    @Override public Authenticator create(KeycloakSession session) { return SINGLETON; }
    @Override public void init(Config.Scope scope)                { }
    @Override public void postInit(KeycloakSessionFactory factory) { }
    @Override public void close()                                 { }
}
