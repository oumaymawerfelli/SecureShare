 package com.secureshare.dto;
 import com.secureshare.entity.Role;
import com.secureshare.entity.UserStatus;
import lombok.AllArgsConstructor;
import lombok.Getter;

@AllArgsConstructor
@Getter
public class UserResponse {
    private Long id;
    private String username;
    private String email;
    private Role role;
    private UserStatus status;
    
}
