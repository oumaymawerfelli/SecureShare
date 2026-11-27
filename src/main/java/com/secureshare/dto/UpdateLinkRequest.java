package com.secureshare.dto;

import jakarta.validation.constraints.*;
import java.time.LocalDateTime;

public record UpdateLinkRequest(
        @NotBlank @Size(max = 2048) String originalUrl,
        @Future LocalDateTime expiresAt,
        @Min(1) Integer maxAccesses,
        @Size(min = 6, max = 72) String password,
        Boolean removePassword
) {}