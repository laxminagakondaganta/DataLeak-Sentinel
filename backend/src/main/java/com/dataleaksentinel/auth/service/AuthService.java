package com.dataleaksentinel.auth.service;

import com.dataleaksentinel.auth.dto.LoginRequest;
import com.dataleaksentinel.auth.dto.LoginResponse;
import com.dataleaksentinel.entity.AppUser;
import com.dataleaksentinel.repository.AppUserRepository;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Service;

@Service
public class AuthService {

    private final AuthenticationManager authenticationManager;
    private final AppUserRepository appUserRepository;
    private final JwtService jwtService;

    public AuthService(
            AuthenticationManager authenticationManager,
            AppUserRepository appUserRepository,
            JwtService jwtService
    ) {
        this.authenticationManager = authenticationManager;
        this.appUserRepository = appUserRepository;
        this.jwtService = jwtService;
    }

    public LoginResponse login(LoginRequest request) {

        Authentication authentication =
                authenticationManager.authenticate(
                        new UsernamePasswordAuthenticationToken(
                                request.getUsername(),
                                request.getPassword()
                        )
                );

        AppUser appUser = appUserRepository
                .findByUsername(authentication.getName())
                .orElseThrow(() ->
                        new IllegalStateException("Authenticated account not found")
                );

        String token = jwtService.generateToken(
                appUser.getUsername(),
                appUser.getRole()
        );

        return new LoginResponse(
                token,
                jwtService.getExpirationSeconds(),
                appUser.getUsername(),
                appUser.getRole()
        );
    }
}