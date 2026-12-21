package com.dataleaksentinel.auth.service;

import com.dataleaksentinel.entity.AppUser;
import com.dataleaksentinel.repository.AppUserRepository;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class PasswordResetService {

    private final AppUserRepository appUserRepository;
    private final PasswordEncoder passwordEncoder;

    public PasswordResetService(
            AppUserRepository appUserRepository,
            PasswordEncoder passwordEncoder
    ) {
        this.appUserRepository = appUserRepository;
        this.passwordEncoder = passwordEncoder;
    }

    @Transactional
    public void resetAnalystPassword(String username, String newPassword) {

        if (newPassword == null
                || newPassword.length() < 12
                || newPassword.length() > 72) {
            throw new IllegalArgumentException(
                    "Password must contain between 12 and 72 characters."
            );
        }

        AppUser user = appUserRepository.findByUsername(username)
                .orElseThrow(() ->
                        new IllegalArgumentException("Analyst account not found.")
                );

        user.setPasswordHash(passwordEncoder.encode(newPassword));

        appUserRepository.save(user);
    }
}