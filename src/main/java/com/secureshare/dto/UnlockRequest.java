package com.secureshare.dto;

import jakarta.validation.constraints.NotBlank;

public record UnlockRequest(@NotBlank String password) {}