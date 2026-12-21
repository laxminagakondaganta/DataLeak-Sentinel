package com.dataleaksentinel.auth.service;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.stereotype.Component;

@Component
public class PasswordResetRunner implements ApplicationRunner {

    private final PasswordResetService passwordResetService;

    @Value("${RESET_ANALYST_PASSWORD:}")
    private String resetPassword;

    public PasswordResetRunner(
            PasswordResetService passwordResetService
    ) {
        this.passwordResetService = passwordResetService;
    }

    @Override
    public void run(ApplicationArguments args) {

        if (resetPassword == null || resetPassword.isBlank()) {
            return;
        }

        passwordResetService.resetAnalystPassword(
                "analyst01",
                resetPassword
        );

        System.out.println(
                "Analyst password reset completed successfully."
        );
    }
}