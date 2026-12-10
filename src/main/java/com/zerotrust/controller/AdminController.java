package com.zerotrust.controller;

import com.zerotrust.model.User;
import com.zerotrust.service.DataStorageService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.io.IOException;
import java.util.*;

@RestController
@RequestMapping("/api/admin")
public class AdminController {

    @Autowired private DataStorageService storageService;

    @GetMapping("/users")
    public ResponseEntity<?> getAllUsers() {
        List<User> users = storageService.loadUsers();
        // Mask password hashes
        users.forEach(u -> u.setPasswordHash("[PROTECTED]"));
        return ResponseEntity.ok(users);
    }

    @PostMapping("/users")
    public ResponseEntity<?> createUser(@RequestBody Map<String, String> body) throws IOException {
        String username = body.get("username");
        String email = body.get("email");
        String password = body.get("password");
        String role = body.get("role");
        String department = body.get("department");

        if (username == null || password == null || role == null) {
            return ResponseEntity.badRequest().body(Map.of("error", "username, password, and role are required."));
        }

        if (storageService.findUserByUsername(username).isPresent()) {
            return ResponseEntity.badRequest().body(Map.of("error", "Username already exists."));
        }

        User user = new User(
                UUID.randomUUID().toString(),
                username,
                email,
                storageService.hashPassword(password),
                User.Role.valueOf(role.toUpperCase()),
                department
        );
        storageService.addUser(user);
        return ResponseEntity.ok(Map.of("success", true, "message", "User created.", "id", user.getId()));
    }

    @PutMapping("/users/{id}/lock")
    public ResponseEntity<?> lockUser(@PathVariable String id) throws IOException {
        Optional<User> userOpt = storageService.findUserById(id);
        if (userOpt.isEmpty()) return ResponseEntity.notFound().build();
        User user = userOpt.get();
        user.setLocked(true);
        storageService.updateUser(user);
        return ResponseEntity.ok(Map.of("success", true, "message", "User locked."));
    }

    @PutMapping("/users/{id}/unlock")
    public ResponseEntity<?> unlockUser(@PathVariable String id) throws IOException {
        Optional<User> userOpt = storageService.findUserById(id);
        if (userOpt.isEmpty()) return ResponseEntity.notFound().build();
        User user = userOpt.get();
        user.setLocked(false);
        user.setFailedLoginAttempts(0);
        storageService.updateUser(user);
        return ResponseEntity.ok(Map.of("success", true, "message", "User unlocked."));
    }

    @PutMapping("/users/{id}/role")
    public ResponseEntity<?> changeRole(@PathVariable String id, @RequestBody Map<String, String> body) throws IOException {
        Optional<User> userOpt = storageService.findUserById(id);
        if (userOpt.isEmpty()) return ResponseEntity.notFound().build();
        User user = userOpt.get();
        user.setRole(User.Role.valueOf(body.get("role").toUpperCase()));
        storageService.updateUser(user);
        return ResponseEntity.ok(Map.of("success", true, "message", "Role updated."));
    }

    @DeleteMapping("/users/{id}")
    public ResponseEntity<?> deactivateUser(@PathVariable String id) throws IOException {
        Optional<User> userOpt = storageService.findUserById(id);
        if (userOpt.isEmpty()) return ResponseEntity.notFound().build();
        User user = userOpt.get();
        user.setActive(false);
        storageService.updateUser(user);
        return ResponseEntity.ok(Map.of("success", true, "message", "User deactivated."));
    }
}
