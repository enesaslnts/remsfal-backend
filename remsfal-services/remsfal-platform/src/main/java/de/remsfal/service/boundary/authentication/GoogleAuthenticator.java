package de.remsfal.service.boundary.authentication;

import com.google.api.client.googleapis.auth.oauth2.GoogleAuthorizationCodeTokenRequest;
import com.google.api.client.googleapis.auth.oauth2.GoogleIdToken;
import com.google.api.client.googleapis.auth.oauth2.GoogleIdTokenVerifier;
import com.google.api.client.googleapis.auth.oauth2.GoogleOAuthConstants;
import com.google.api.client.googleapis.auth.oauth2.GoogleTokenResponse;
import com.google.api.client.http.HttpTransport;
import com.google.api.client.http.javanet.NetHttpTransport;
import com.google.api.client.json.JsonFactory;
import com.google.api.client.json.gson.GsonFactory;

import de.remsfal.common.authentication.UnauthorizedException;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.ws.rs.ForbiddenException;
import jakarta.ws.rs.core.UriBuilder;

import java.io.IOException;
import java.net.URI;
import java.security.GeneralSecurityException;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;

import org.eclipse.microprofile.config.inject.ConfigProperty;

@ApplicationScoped
public class GoogleAuthenticator {

    private static final String NOT_SET = "not-set";

    @ConfigProperty(name = "de.remsfal.auth.oidc.auth-server-url",
        defaultValue = GoogleOAuthConstants.AUTHORIZATION_SERVER_URL)
    private String authServerURL;

    @ConfigProperty(name = "de.remsfal.auth.oidc.response-type", defaultValue = "code")
    private String authResponseType;

    @ConfigProperty(name = "de.remsfal.auth.oidc.scopes", defaultValue = "openid email")
    private String authScopes;

    @ConfigProperty(name = "de.remsfal.auth.oidc.client-id")
    private String authClientId;

    @ConfigProperty(name = "de.remsfal.auth.oidc.client-secret")
    private String authClientSecret;

    /**
     * Additional OAuth client IDs whose ID tokens are accepted besides {@code client-id}
     * (e.g. a separate iOS client). Native Android logins request the token for the
     * web client ID ({@code serverClientId}), so usually no additional entry is required.
     */
    @ConfigProperty(name = "de.remsfal.auth.oidc.additional-audiences")
    Optional<List<String>> additionalAudiences;

    /**
     * For maximum efficiency, a single globally-shared instance of the HTTP transport.
     */
    private final HttpTransport transport = new NetHttpTransport.Builder().build();

    /**
     * For maximum efficiency, a single globally-shared instance of the JSON factory.
     */
    private final JsonFactory jsonFactory = GsonFactory.getDefaultInstance();

    /**
     * For maximum efficiency, a single globally-shared instance of the GoogleIdTokenVerifier.
     * It checks the signature (Google public keys), the issuer and the expiry of an ID token.
     * The audience is checked separately in {@link #validateClaims(GoogleIdToken, Collection, boolean)}.
     */
    private final GoogleIdTokenVerifier tokenVerifier = new GoogleIdTokenVerifier
        .Builder(transport, jsonFactory)
        .build();

    public URI getAuthorizationCodeURI(final String redirectUri, final String state) {
        return UriBuilder.fromUri(authServerURL)
            .queryParam("response_type", authResponseType)
            .queryParam("client_id", authClientId)
            .queryParam("redirect_uri", redirectUri)
            .queryParam("scope", authScopes)
            .queryParam("state", state)
            .build();
    }

    public GoogleIdToken getIdToken(final String code, final URI redirectUri) {
        try {
            final GoogleTokenResponse response = new GoogleAuthorizationCodeTokenRequest(transport, jsonFactory,
                authClientId, authClientSecret, code, redirectUri.toASCIIString())
                .execute();
            final GoogleIdToken idToken = verifyIdToken(response.getIdToken());
            if (idToken != null) {
                validateClaims(idToken, getAllowedAudiences(), false);
            }
            return idToken;
        } catch (IOException e) {
            throw new ForbiddenException("Unable to extract ID token", e);
        }
    }

    /**
     * Verifies a Google ID token that a native app (e.g. Android Credential Manager or
     * iOS Google Sign-In SDK) obtained directly from the operating system.
     *
     * @param idToken the raw ID token (JWT) as sent by the app
     * @return the verified ID token
     * @throws UnauthorizedException if the token is missing, malformed, invalid,
     *                               issued for another client or has no verified email
     */
    public GoogleIdToken verifyNativeIdToken(final String idToken) {
        if (idToken == null || idToken.isBlank()) {
            throw new UnauthorizedException("Missing ID token");
        }
        final GoogleIdToken verified;
        try {
            verified = tokenVerifier.verify(idToken);
        } catch (IllegalArgumentException | IOException e) {
            throw new UnauthorizedException("Malformed ID token", e);
        } catch (GeneralSecurityException e) {
            throw new UnauthorizedException("Unable to verify signature", e);
        }
        if (verified == null) {
            throw new UnauthorizedException("Invalid ID token");
        }
        validateClaims(verified, getAllowedAudiences(), true);
        return verified;
    }

    /**
     * Returns all OAuth client IDs (audiences) for which ID tokens are accepted.
     */
    Set<String> getAllowedAudiences() {
        final Set<String> audiences = new LinkedHashSet<>();
        addAudience(audiences, authClientId);
        additionalAudiences.ifPresent(list -> list.forEach(aud -> addAudience(audiences, aud)));
        return audiences;
    }

    private static void addAudience(final Set<String> audiences, final String audience) {
        if (audience != null && !audience.isBlank() && !NOT_SET.equals(audience)) {
            audiences.add(audience.trim());
        }
    }

    /**
     * Checks the claims of an already signature-verified ID token.
     * <ul>
     * <li>{@code aud}: the token must have been issued for one of the allowed client IDs.
     * Without this check, a valid Google token of any other app would be accepted.</li>
     * <li>{@code email} / {@code email_verified}: the email is used to identify the user.</li>
     * </ul>
     */
    static void validateClaims(final GoogleIdToken idToken, final Collection<String> allowedAudiences,
        final boolean requireVerifiedEmail) {
        final GoogleIdToken.Payload payload = idToken.getPayload();
        if (payload == null) {
            throw new UnauthorizedException("ID token has no payload");
        }
        final List<String> tokenAudiences = payload.getAudienceAsList();
        final boolean audienceAllowed = tokenAudiences != null
            && tokenAudiences.stream().anyMatch(allowedAudiences::contains);
        if (!audienceAllowed) {
            throw new UnauthorizedException("ID token was issued for a different client");
        }
        if (payload.getEmail() == null || payload.getEmail().isBlank()) {
            throw new UnauthorizedException("ID token contains no email");
        }
        if (requireVerifiedEmail && !Boolean.TRUE.equals(payload.getEmailVerified())) {
            throw new UnauthorizedException("Email address of ID token is not verified");
        }
    }

    private GoogleIdToken verifyIdToken(final String idToken) throws IOException {
        try {
            if (idToken == null) {
                throw new ForbiddenException("Unable to retrieve ID token");
            }
            return tokenVerifier.verify(idToken);
        } catch (GeneralSecurityException e) {
            throw new UnauthorizedException("Unable to verify signature", e);
        }
    }

}
