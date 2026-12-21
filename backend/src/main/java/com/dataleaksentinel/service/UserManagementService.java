
package com.dataleaksentinel.service;

import com.dataleaksentinel.dto.CreateUserRequest;
import com.dataleaksentinel.dto.UpdateRoleRequest;
import com.dataleaksentinel.dto.UpdateStatusRequest;
import com.dataleaksentinel.dto.UserResponse;
import com.dataleaksentinel.entity.AppUser;
import com.dataleaksentinel.repository.AppUserRepository;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;

@Service
public class UserManagementService {

    private final AppUserRepository userRepository;
    private final PasswordEncoder passwordEncoder;

    public UserManagementService(
            AppUserRepository userRepository,
            PasswordEncoder passwordEncoder
    ) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
    }

    @Transactional(readOnly = true)
    public List<UserResponse> getAllUsers() {

        return userRepository.findAll()
                .stream()
                .map(this::toResponse)
                .toList();
    }

    @Transactional
    public UserResponse createUser(CreateUserRequest request) {

        if (userRepository.existsByUsername(request.username())) {
            throw new IllegalArgumentException(
                    "Username already exists"
            );
        }

        AppUser user = new AppUser();

        user.setUsername(request.username());
        user.setPasswordHash(
                passwordEncoder.encode(request.password())
        );
        user.setRole(request.role());
        user.setEnabled(true);

        AppUser savedUser = userRepository.save(user);

        return toResponse(savedUser);
    }

    @Transactional
    public UserResponse updateUserRole(
            Long userId,
            UpdateRoleRequest request,
            String currentUsername
    ) {

        AppUser user = getUser(userId);

        if (user.getUsername().equals(currentUsername)
                && !user.getRole().equals(request.role())) {
            throw new IllegalStateException(
                    "You cannot change your own role"
            );
        }

        if (user.isEnabled()
                && "SUPERVISOR".equals(user.getRole())
                && !"SUPERVISOR".equals(request.role())) {

            ensureAnotherEnabledSupervisorExists(user);
        }

        user.setRole(request.role());

        return toResponse(userRepository.save(user));
    }

    @Transactional
    public UserResponse updateUserStatus(
            Long userId,
            UpdateStatusRequest request,
            String currentUsername
    ) {

        AppUser user = getUser(userId);

        if (user.getUsername().equals(currentUsername)
                && !request.enabled()) {
            throw new IllegalStateException(
                    "You cannot deactivate your own account"
            );
        }

        if (!request.enabled()
                && user.isEnabled()
                && "SUPERVISOR".equals(user.getRole())) {

            ensureAnotherEnabledSupervisorExists(user);
        }

        user.setEnabled(request.enabled());

        return toResponse(userRepository.save(user));
    }

    private AppUser getUser(Long userId) {

        return userRepository.findById(userId)
                .orElseThrow(() ->
                        new IllegalArgumentException(
                                "User not found"
                        )
                );
    }

    private void ensureAnotherEnabledSupervisorExists(
            AppUser currentUser
    ) {

        long enabledSupervisors = userRepository.findAll()
                .stream()
                .filter(AppUser::isEnabled)
                .filter(user ->
                        "SUPERVISOR".equals(user.getRole())
                )
                .filter(user ->
                        !user.getId().equals(currentUser.getId())
                )
                .count();

        if (enabledSupervisors == 0) {
            throw new IllegalStateException(
                    "Cannot remove the last active Supervisor"
            );
        }
    }

    private UserResponse toResponse(AppUser user) {

        return new UserResponse(
                user.getId(),
                user.getUsername(),
                user.getRole(),
                user.isEnabled(),
                user.getCreatedAt()
        );
    }
}
