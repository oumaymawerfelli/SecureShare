package com.secureshare.dto;

import jakarta.validation.constraints.*;
import java.time.LocalDateTime;

public record CreateLinkRequest(
        @NotBlank @Size(max = 2048) String originalUrl,
        @Future LocalDateTime expiresAt,
        @Size(min = 6, max = 72) String password,
        @Min(1) Integer maxAccesses
) {}