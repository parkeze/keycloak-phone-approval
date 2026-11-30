package com.parkeze.keycloak.phoneapproval;

import org.keycloak.Config;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.authenticators.conditional.ConditionalAuthenticator;
import org.keycloak.authentication.authenticators.conditional.ConditionalAuthenticatorFactory;
import org.keycloak.models.AuthenticationExecutionModel.Requirement;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.provider.ProviderConfigProperty;

import java.util.List;

/** True unless a phone approved this sign-in. Goes in the conditional subflow of the step phone approval stands in
 * for (the OTP, or a code by text or email), so an approval skips it and everyone else gets it as before. */
public class NotApprovedCondition implements ConditionalAuthenticator, ConditionalAuthenticatorFactory {

    public static final String PROVIDER_ID = "conditional-phone-not-approved";

    @Override
    public boolean matchCondition(AuthenticationFlowContext context) {
        String approved = context.getAuthenticationSession().getAuthNote(PhoneApprovalAuthenticator.APPROVED_NOTE);
        return approved == null || context.getUser() == null || !approved.equals(context.getUser().getId());
    }

    @Override public ConditionalAuthenticator getSingleton()      { return this; }
    @Override public String getId()                               { return PROVIDER_ID; }
    @Override public String getDisplayType()                      { return "Condition - not approved on a phone"; }
    @Override public String getHelpText()                         { return "Matches unless phone approval approved this sign-in."; }
    @Override public boolean isConfigurable()                     { return false; }
    @Override public boolean isUserSetupAllowed()                 { return false; }
    @Override public Requirement[] getRequirementChoices()        { return new Requirement[] {Requirement.REQUIRED, Requirement.DISABLED}; }
    @Override public List<ProviderConfigProperty> getConfigProperties() { return List.of(); }
    @Override public void action(AuthenticationFlowContext context) { }
    @Override public boolean requiresUser()                       { return false; }
    @Override public void setRequiredActions(KeycloakSession s, RealmModel r, UserModel u) { }
    @Override public void init(Config.Scope scope)                { }
    @Override public void postInit(KeycloakSessionFactory factory) { }
    @Override public void close()                                 { }
}
