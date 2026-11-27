package com.secureshare.service;

import com.secureshare.dto.RegisterRequest;
import com.secureshare.entity.User;
import com.secureshare.entity.Role;
import com.secureshare.dto.LoginRequest;
import com.secureshare.dto.LoginResponse;
import com.secureshare.entity.UserStatus;
import com.secureshare.repository.UserRepository;

// add login to authservice 
import com.secureshare.dto.LoginRequest;


 import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;

 //This class is a service.
 import org.springframework.stereotype.Service;


//Spring creates and manages an instance of this class for you.
 @Service
public class AuthService {

    //AuthService needs a UserRepository to communicate with the database.
    private final UserRepository userRepository; 
    //This is the object that will hash passwords.   
    private final BCryptPasswordEncoder passwordEncoder;
    private final JwtService jwtService;

    public AuthService (UserRepository userRepository, JwtService jwtService)
    {
        this.userRepository = userRepository;
        this.passwordEncoder = new BCryptPasswordEncoder();
        this.jwtService = jwtService;
    }
    public User register(RegisterRequest request)
    {    // 1. Check if email already exists
        if (userRepository.existsByEmail(request.getEmail())){
            throw new RuntimeException("Email already exists");
        }
         // 2. Check if username already exists
        if (userRepository.existsByUsername(request.getUsername())){
            throw new RuntimeException("Username already exists");
        }
          // 3. Hash the password
      String hashedPassword = passwordEncoder.encode(request.getPassword());
      
        // 4. Create a new User object
    User user =User.builder()
    .username(request.getUsername())
    .email(request.getEmail())
    .passwordHash(hashedPassword)
    .role(Role.EMPLOYEE)
    .status(UserStatus.ACTIVE)
    .build();
        // 5. Save the user to the database
        return userRepository.save(user);   

    }

    public LoginResponse  login(LoginRequest request){
        User user = userRepository.findByEmail(request.getEmail())
        .orElseThrow(()-> new RuntimeException("user not found"));

        if (user.getStatus()!= UserStatus.ACTIVE){
            throw new RuntimeException("user is not active");
        }

        if (!passwordEncoder.matches(request.getPassword(), user.getPasswordHash())){
            throw new RuntimeException("Invalid password");
        }
        String token = jwtService.generateToken(user.getEmail());


    return new LoginResponse(
            user.getId(),
            user.getUsername(),
            user.getEmail(),
            user.getRole(),
            token
    );
    }
    
}
