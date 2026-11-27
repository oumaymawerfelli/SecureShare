//CustomUserDetailsService finds the user;
// JwtAuthenticationFilter takes the JWT, finds that user, 
// and tells Spring Security "this is the authenticated user."

package com.secureshare.service;

import com.secureshare.entity.User;
import com.secureshare.repository.UserRepository;

import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;

@Service
//Given an email, go to PostgreSQL, find that user, and convert the user into something Spring Security understands.
//So this class is basically a bridge between your database and Spring Security.
public class CustomUserDetailsService implements UserDetailsService {

    private final UserRepository userRepository;

    public CustomUserDetailsService(UserRepository userRepository) {
        this.userRepository = userRepository;
    }

    @Override
    public UserDetails loadUserByUsername(String email)
            throws UsernameNotFoundException {

        User user = userRepository.findByEmail(email)
                .orElseThrow(() ->
                        new UsernameNotFoundException(
                                "User not found"
                        ));
// this part creates Spring Security's UserDetails.
        return org.springframework.security.core.userdetails.User
                .withUsername(user.getEmail())
                .password(user.getPasswordHash() == null ? "" : user.getPasswordHash())
                .roles(user.getRole().name())
                .build();
    }
}