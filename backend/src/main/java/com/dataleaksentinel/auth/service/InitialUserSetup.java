package com.dataleaksentinel.auth.service;

import com.dataleaksentinel.entity.AppUser;
import com.dataleaksentinel.repository.AppUserRepository;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.context.annotation.Profile;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

@Component
@Profile("!demo")
public class InitialUserSetup implements ApplicationRunner {

    private final AppUserRepository appUserRepository;
    private final PasswordEncoder passwordEncoder;

    @Value("${INITIAL_ANALYST_USERNAME:}")
    private String analystUsername;

    @Value("${INITIAL_ANALYST_PASSWORD:}")
    private String analystPassword;

    @Value("${INITIAL_SUPERVISOR_USERNAME:}")
    private String supervisorUsername;

    @Value("${INITIAL_SUPERVISOR_PASSWORD:}")
    private String supervisorPassword;

    public InitialUserSetup(
            AppUserRepository appUserRepository,
            PasswordEncoder passwordEncoder
    ) {
        this.appUserRepository = appUserRepository;
        this.passwordEncoder = passwordEncoder;
    }

    @Override
    @Transactional
    public void run(ApplicationArguments args) {

        validateCredentials(analystUsername, analystPassword, "Analyst");
        validateCredentials(supervisorUsername, supervisorPassword, "Supervisor");

        if (isConfigured(analystUsername)
                && isConfigured(supervisorUsername)
                && analystUsername.equals(supervisorUsername)) {
            throw new IllegalStateException(
                    "Analyst and supervisor usernames must be different."
            );
        }

        provisionAccount(
                analystUsername,
                analystPassword,
                "ANALYST",
                "Analyst"
        );

        provisionAccount(
                supervisorUsername,
                supervisorPassword,
                "SUPERVISOR",
                "Supervisor"
        );
    }

    private void validateCredentials(
            String username,
            String password,
            String accountType
    ) {
        boolean usernamePresent = isConfigured(username);
        boolean passwordPresent = isConfigured(password);

        if (usernamePresent != passwordPresent) {
            throw new IllegalStateException(
                    accountType + " username and password must both be configured."
            );
        }

        if (passwordPresent && password.length() < 12) {
            throw new IllegalStateException(
                    accountType + " password must contain at least 12 characters."
            );
        }

        if (passwordPresent && password.length() > 72) {
            throw new IllegalStateException(
                    accountType + " password must not exceed 72 characters."
            );
        }
    }

    private void provisionAccount(
            String username,
            String password,
            String role,
            String accountType
    ) {
        if (!isConfigured(username) || !isConfigured(password)) {
            System.out.println(
                    accountType + " account setup skipped: credentials not configured."
            );
            return;
        }

        if (appUserRepository.existsByUsername(username)) {
            System.out.println(
                    accountType + " account already exists. No changes made."
            );
            return;
        }

        AppUser user = new AppUser();
        user.setUsername(username);
        user.setPasswordHash(passwordEncoder.encode(password));
        user.setRole(role);
        user.setEnabled(true);

        appUserRepository.save(user);

        System.out.println(
                accountType + " account created successfully."
        );
    }

    private boolean isConfigured(String value) {
        return value != null && !value.isBlank();
    }
}
