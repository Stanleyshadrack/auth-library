package com.auth.auth.dto;


import jakarta.validation.constraints.NotBlank;

public record VerifyMfaRequest(

        String email,

        @NotBlank
        String otp

) {}
