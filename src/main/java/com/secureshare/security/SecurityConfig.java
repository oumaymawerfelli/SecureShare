//This class contains configuration that Spring should use to build the application
package com.secureshare.security;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;


@Configuration 
public class SecurityConfig {
    private final JwtAuthenticationFilter jwtAuthenticationFilter;
	private GoogleOAuth2SuccessHandler googleOAuth2SuccessHandler;

    public SecurityConfig(JwtAuthenticationFilter jwtAuthenticationFilter ,
        GoogleOAuth2SuccessHandler googleOAuth2SuccessHandler
    ) {
        this.jwtAuthenticationFilter = jwtAuthenticationFilter;
        this.googleOAuth2SuccessHandler = googleOAuth2SuccessHandler;
    }
    //tells Spring:"Create this object and manage it inside the Spring application."
    @Bean

//A filter chain is basically a sequence of security checks that an HTTP request goes through before reaching your controller.
    public SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
        http 
        //CSRF → tricks an authenticated browser into sending an unwanted request.
        //  XSS → injects malicious JavaScript/content into a web page.


        // REST API: disable CSRF
            .csrf(csrf -> csrf.disable())

              // Normally don't create a session, but allow Spring Security to create one when it is necessary
            .sessionManagement(session ->
        session.sessionCreationPolicy(
                SessionCreationPolicy.IF_REQUIRED
        ))
                    //"Let's define who is allowed to access each endpoint."
                    .authorizeHttpRequests(auth-> auth 
                        // Authentication endpoints are public
                   .requestMatchers(
        "/api/auth/register",
        "/api/auth/login",
        "/api/auth/test",

        "/oauth2/**",
        "/s/**",
        "/login/oauth2/**"
).permitAll()
                                        // Everything else requires authentication
                    .anyRequest().authenticated()
                    )
             .oauth2Login(oauth2 ->
        oauth2.successHandler(
                googleOAuth2SuccessHandler
        )
)
//Run my JwtAuthenticationFilter before Spring Security's UsernamePasswordAuthenticationFilter
                    
             // JWT filter
            .addFilterBefore(
                    jwtAuthenticationFilter,
                    UsernamePasswordAuthenticationFilter.class
            );

        return http.build();
    }
     @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }

}


