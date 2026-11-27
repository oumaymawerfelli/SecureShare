// It runs when Google authentication succeeds
package com.secureshare.security;

import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.security.web.authentication.AuthenticationSuccessHandler;
import org.springframework.stereotype.Component;

import com.secureshare.service.JwtService;

import com.secureshare.entity.Role;
import com.secureshare.entity.User;
import com.secureshare.entity.AuthProvider;
import com.secureshare.entity.UserStatus;

import org.springframework.security.core.Authentication;

import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import com.secureshare.repository.UserRepository;

import java.io.IOException;

@Component
// Spring Security provides this interface.
// It basically says:
// "Give me some code that should execute after authentication succeeds."
public class GoogleOAuth2SuccessHandler
        implements AuthenticationSuccessHandler {

    private final JwtService jwtService;
    private final UserRepository userRepository;

    public GoogleOAuth2SuccessHandler(
            JwtService jwtService,
            UserRepository userRepository) {

        this.jwtService = jwtService;
        this.userRepository = userRepository;
    }

    // This method is called by Spring Security after Google authentication succeeds.
    @Override
    // authentication = Information about the authenticated Google user
    // response = The HTTP response you're going to send back to the client.
    public void onAuthenticationSuccess(
            HttpServletRequest request,
            HttpServletResponse response,
            Authentication authentication)
            throws IOException, ServletException {

        // Get the authenticated Google user from the Authentication object.
        // The principal is the authenticated user.
        OAuth2User googleUser =
                (OAuth2User) authentication.getPrincipal();

        // Google gives the user an identifier called: sub, like an ID.
        // This allows us to recognize the same Google account
        // when it logs in again.
        String googleSubject =
                googleUser.getAttribute("sub");

        // This is the email address of the authenticated Google user.
        String email =
                googleUser.getAttribute("email");

        // Google's display name.
        // We retrieve it for now, but we don't store it because
        // our User entity doesn't currently have a name field.
        Boolean emailVerified = googleUser.getAttribute("email_verified");
        
  

        // Did Google actually give us the information we need?
        // If not, the request stops here and we send back an error response.
        if (googleSubject == null || email == null) {

            response.sendError(
                    HttpServletResponse.SC_BAD_REQUEST,
                    "Google authentication failed: missing subject or email"
            );

            return;
        }

        // First: search by Google subject.
        // This asks PostgreSQL:
        // "Do we already have a SecureShare user associated with this Google account?"
       // 1. First: search by Google subject.
// "Do we already know this Google account?"
User user = userRepository
        .findByGoogleSubject(googleSubject)
        .orElse(null);

if (user == null) {

    // 2. The Google account is not linked yet.
    // We only trust the email if Google verified it.
    if (!Boolean.TRUE.equals(emailVerified)) {
        response.sendError(
                HttpServletResponse.SC_FORBIDDEN,
                "Google authentication failed: email not verified"
        );
        return;
    }

    // 3. Search for an existing SecureShare account
    // using the verified Google email.
    user = userRepository.findByEmail(email).orElse(null);

    if (user == null) {

        // 4a. No SecureShare account exists.
        // Create a new Google user.
        user = User.builder()
                .username(generateUsername(email))
                .email(email)
                .passwordHash(null)
                .role(Role.EMPLOYEE)
                .status(UserStatus.ACTIVE)
                .authProvider(AuthProvider.GOOGLE)
                .googleSubject(googleSubject)
                .build();

        user = userRepository.save(user);

    } else {

        // 4b. A SecureShare account already exists.

        // Do not allow one email to be associated
        // with a different Google account.
        if (user.getGoogleSubject() != null
                && !user.getGoogleSubject().equals(googleSubject)) {

            response.sendError(
                    HttpServletResponse.SC_CONFLICT,
                    "This email is already linked to another Google account"
            );
            return;
        }

        // Existing LOCAL account with no Google link.
        if (user.getGoogleSubject() == null) {
            user.setGoogleSubject(googleSubject);
            user = userRepository.save(user);
        }
    }
}

// 5. Disabled users cannot receive a JWT.
if (user.getStatus() != UserStatus.ACTIVE) {
    response.sendError(
            HttpServletResponse.SC_FORBIDDEN,
            "Account is not active"
    );
    return;
}

// 6. Authentication succeeded → generate SecureShare JWT.
String token = jwtService.generateToken(user.getEmail());
        // From this point onward, your normal API authentication
        // works exactly like before.
        // Your existing JwtAuthenticationFilter will process it.

        response.setContentType("application/json");
        response.setCharacterEncoding("UTF-8");

        // Send the authentication result back to the client.
        response.getWriter().write("""
                {
                    "message": "Google authentication successful",
                    "id": %d,
                    "username": "%s",
                    "email": "%s",
                    "role": "%s",
                    "token": "%s"
                }
                """.formatted(
                user.getId(),
                user.getUsername(),
                user.getEmail(),
                user.getRole().name(),
                token
        ));
    }

    // Generate a unique username from the Google email.
    private String generateUsername(String email) {

        String baseUsername =
                email.substring(0, email.indexOf("@"));

        String username = baseUsername;
        int counter = 1;

        while (userRepository.existsByUsername(username)) {
            username = baseUsername + counter;
            counter++;
        }

        return username;
    }
}