package com.secureshare.security;

import com.secureshare.service.JwtService;
import com.secureshare.service.CustomUserDetailsService;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.jspecify.annotations.Nullable;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;

import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;

//Take the JWT from the HTTP request and use it to tell Spring Security who the current user is.
@Component
public class JwtAuthenticationFilter extends OncePerRequestFilter {

     private final JwtService jwtService;
    private final CustomUserDetailsService userDetailsService;


    public JwtAuthenticationFilter (
        JwtService jwtService, CustomUserDetailsService userDetailsService) {
        this.jwtService = jwtService;
        this.userDetailsService = userDetailsService;
    }

    //This is the heart of the filter.
    //Spring calls this method when an HTTP request passes through the filter.
    protected void doFilterInternal(
            //The incoming HTTP request.
            HttpServletRequest request,
            //The response that will eventually be sent back.
            HttpServletResponse response,
            //The chain of filters that still need to execute.
            FilterChain filterChain)
            throws ServletException, IOException {
  String authHeader = request.getHeader("Authorization");

        if (authHeader == null || !authHeader.startsWith("Bearer ")) {
            filterChain.doFilter(request, response);
            return;
        }
// nahiw kelmet barear
        String token = authHeader.substring(7);
        try { 
            //Try to extract the email from the JWT.
            String email = jwtService.extractEmail(token);
            //We need to know which user the token belongs to.
                    if (email != null &&
                    SecurityContextHolder.getContext()
                    //"Is this request not already authenticated?", If Spring Security already knows the user, we don't need to authenticate them again.
                            .getAuthentication() == null) {
                                //Find the user in the database
                                //UserDetails is Spring Security's representation of an authenticated user.
                UserDetails userDetails = userDetailsService.loadUserByUsername(email);
                     //I have verified this user. Here is who they are and what permissions they have."
                UsernamePasswordAuthenticationToken authToken =
                        new UsernamePasswordAuthenticationToken(
                                userDetails,
                                //The password/credentials.We don't need to put the password here because authentication was established through the JWT.
                                null,
                                //What permissions/roles does the user have
                                userDetails.getAuthorities()
                        );
                   
					SecurityContextHolder.getContext()
        .setAuthentication(authToken);
            }

        } catch (Exception e) {
            // Invalid or expired JWT
            // Request will remain unauthenticated
        }

        filterChain.doFilter(request, response);
    }
}