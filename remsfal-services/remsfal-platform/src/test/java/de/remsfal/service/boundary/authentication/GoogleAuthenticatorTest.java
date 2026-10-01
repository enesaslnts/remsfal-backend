package de.remsfal.service.boundary.authentication;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.List;
import java.util.Set;

import org.junit.jupiter.api.Test;

import com.google.api.client.googleapis.auth.oauth2.GoogleIdToken;
import com.google.api.client.json.webtoken.JsonWebSignature;

import de.remsfal.common.authentication.UnauthorizedException;

/**
 * Unit tests for the claim checks of {@link GoogleAuthenticator}, in particular the audience check
 * that ensures only ID tokens issued for REMSFAL's own OAuth client are accepted.
 */
class GoogleAuthenticatorTest {

    private static final String OWN_CLIENT_ID = "own-client.apps.googleusercontent.com";
    private static final String OTHER_CLIENT_ID = "other-app.apps.googleusercontent.com";
    private static final Set<String> ALLOWED = Set.of(OWN_CLIENT_ID);

    private static GoogleIdToken token(final Object audience, final String email, final Boolean emailVerified) {
        final GoogleIdToken.Payload payload = new GoogleIdToken.Payload()
            .setSubject("google-subject")
            .setAudience(audience)
            .setEmail(email)
            .setEmailVerified(emailVerified);
        return new GoogleIdToken(new JsonWebSignature.Header(), payload, new byte[1], new byte[1]);
    }

    @Test
    void validateClaims_SUCCESS_ownAudienceAndVerifiedEmail() {
        final GoogleIdToken idToken = token(OWN_CLIENT_ID, "user@example.org", true);
        assertDoesNotThrow(() -> GoogleAuthenticator.validateClaims(idToken, ALLOWED, true));
    }

    @Test
    void validateClaims_SUCCESS_audienceList() {
        final GoogleIdToken idToken = token(List.of(OTHER_CLIENT_ID, OWN_CLIENT_ID), "user@example.org", true);
        assertDoesNotThrow(() -> GoogleAuthenticator.validateClaims(idToken, ALLOWED, true));
    }

    @Test
    void validateClaims_FAILED_tokenOfAnotherApp() {
        final GoogleIdToken idToken = token(OTHER_CLIENT_ID, "user@example.org", true);
        assertThrows(UnauthorizedException.class,
            () -> GoogleAuthenticator.validateClaims(idToken, ALLOWED, true));
    }

    @Test
    void validateClaims_FAILED_noAudience() {
        final GoogleIdToken idToken = token(null, "user@example.org", true);
        assertThrows(UnauthorizedException.class,
            () -> GoogleAuthenticator.validateClaims(idToken, ALLOWED, true));
    }

    @Test
    void validateClaims_FAILED_noAllowedAudienceConfigured() {
        final GoogleIdToken idToken = token(OWN_CLIENT_ID, "user@example.org", true);
        assertThrows(UnauthorizedException.class,
            () -> GoogleAuthenticator.validateClaims(idToken, Set.of(), true));
    }

    @Test
    void validateClaims_FAILED_emailNotVerified() {
        final GoogleIdToken idToken = token(OWN_CLIENT_ID, "user@example.org", false);
        assertThrows(UnauthorizedException.class,
            () -> GoogleAuthenticator.validateClaims(idToken, ALLOWED, true));
    }

    @Test
    void validateClaims_SUCCESS_emailVerificationNotRequired() {
        final GoogleIdToken idToken = token(OWN_CLIENT_ID, "user@example.org", null);
        assertDoesNotThrow(() -> GoogleAuthenticator.validateClaims(idToken, ALLOWED, false));
    }

    @Test
    void validateClaims_FAILED_noEmail() {
        final GoogleIdToken idToken = token(OWN_CLIENT_ID, null, true);
        assertThrows(UnauthorizedException.class,
            () -> GoogleAuthenticator.validateClaims(idToken, ALLOWED, false));
    }

}
