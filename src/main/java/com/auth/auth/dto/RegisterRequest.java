package com.auth.auth.dto;

public record RegisterRequest(
        String email,
        String password
) {}