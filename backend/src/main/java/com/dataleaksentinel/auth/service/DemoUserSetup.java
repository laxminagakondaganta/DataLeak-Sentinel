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
@Profile("demo")
public class DemoUserSetup implements ApplicationRunner {

    private final AppUserRepository appUserRepository;
    private final PasswordEncoder passwordEncoder;

    @Value("${DEMO_ANALYST_USERNAME:demo.analyst}")
    private String username;

    @Value("${DEMO_ANALYST_PASSWORD:}")
    private String password;

    public DemoUserSetup(
            AppUserRepository appUserRepository,
            PasswordEncoder passwordEncoder
    ) {
        this.appUserRepository = appUserRepository;
        this.passwordEncoder = passwordEncoder;
    }

    @Override
    @Transactional
    public void run(ApplicationArguments args) {

        if (username == null || username.isBlank()) {
            throw new IllegalStateException(
                    "Demo analyst username is required."
            );
        }

        if (password == null || password.length() < 12
                || password.length() > 72) {
            throw new IllegalStateException(
                    "Demo analyst password must contain 12 to 72 characters."
            );
        }

        if (appUserRepository.existsByUsername(username)) {
            System.out.println("Demo analyst account already exists.");
            return;
        }

        AppUser user = new AppUser();
        user.setUsername(username);
        user.setPasswordHash(passwordEncoder.encode(password));
        user.setRole("ANALYST");
        user.setEnabled(true);

        appUserRepository.save(user);

        System.out.println("Demo analyst account created successfully.");
    }
}
