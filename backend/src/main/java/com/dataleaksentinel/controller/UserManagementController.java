
package com.dataleaksentinel.controller;

import com.dataleaksentinel.dto.CreateUserRequest;
import com.dataleaksentinel.dto.UpdateRoleRequest;
import com.dataleaksentinel.dto.UpdateStatusRequest;
import com.dataleaksentinel.dto.UserResponse;
import com.dataleaksentinel.service.UserManagementService;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

import java.util.List;

@RestController
@RequestMapping("/api/v1/users")
@PreAuthorize("hasRole('SUPERVISOR')")
public class UserManagementController {

    private final UserManagementService userManagementService;

    public UserManagementController(
            UserManagementService userManagementService
    ) {
        this.userManagementService = userManagementService;
    }

    @GetMapping
    public List<UserResponse> getAllUsers() {

        return userManagementService.getAllUsers();
    }

    @PostMapping
    @ResponseStatus(HttpStatus.CREATED)
    public UserResponse createUser(
            @Valid @RequestBody CreateUserRequest request
    ) {

        return userManagementService.createUser(request);
    }

    @PatchMapping("/{userId}/role")
    public UserResponse updateUserRole(
            @PathVariable Long userId,
            @Valid @RequestBody UpdateRoleRequest request,
            Authentication authentication
    ) {

        return userManagementService.updateUserRole(
                userId,
                request,
                authentication.getName()
        );
    }

    @PatchMapping("/{userId}/status")
    public UserResponse updateUserStatus(
            @PathVariable Long userId,
            @Valid @RequestBody UpdateStatusRequest request,
            Authentication authentication
    ) {

        return userManagementService.updateUserStatus(
                userId,
                request,
                authentication.getName()
        );
    }
}
