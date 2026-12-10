package com.zerotrust.controller;

import com.zerotrust.model.AccessLog;
import com.zerotrust.model.User;
import com.zerotrust.service.AuthService;
import com.zerotrust.service.DataStorageService;
import com.zerotrust.util.JwtUtil;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

import java.io.IOException;
import java.util.Map;
import java.util.Optional;

@RestController
@RequestMapping("/api/auth")
public class AuthController {

    @Autowired private AuthService authService;
    @Autowired private DataStorageService storageService;
    @Autowired private JwtUtil jwtUtil;

    @PostMapping("/login")
    public ResponseEntity<?> login(@RequestBody Map<String, String> body, HttpServletRequest req) throws IOException {
        String username = body.get("username");
        String password = body.get("password");
        String ip = getClientIp(req);
        String userAgent = req.getHeader("User-Agent");

        if (username == null || password == null) {
            return ResponseEntity.badRequest().body(Map.of("success", false, "message", "Username and password required."));
        }

        Map<String, Object> result = authService.login(username, password, ip, userAgent);
        if ((boolean) result.get("success")) {
            return ResponseEntity.ok(result);
        } else {
            return ResponseEntity.status(401).body(result);
        }
    }

    @PostMapping("/mfa")
    public ResponseEntity<?> verifyMfa(@RequestBody Map<String, Object> body, HttpServletRequest req) throws IOException {
        String userId = (String) body.get("userId");
        int code = Integer.parseInt(body.get("code").toString());
        String ip = getClientIp(req);
        String userAgent = req.getHeader("User-Agent");

        Map<String, Object> result = authService.verifyMfa(userId, code, ip, userAgent);
        if ((boolean) result.get("success")) {
            return ResponseEntity.ok(result);
        } else {
            return ResponseEntity.status(401).body(result);
        }
    }

    @GetMapping("/me")
    public ResponseEntity<?> getMe(Authentication auth) {
        if (auth == null) return ResponseEntity.status(401).body(Map.of("error", "Not authenticated"));
        String username = auth.getName();
        Optional<User> user = storageService.findUserByUsername(username);
        if (user.isEmpty()) return ResponseEntity.status(404).body(Map.of("error", "User not found"));

        User u = user.get();
        return ResponseEntity.ok(Map.of(
                "id", u.getId(),
                "username", u.getUsername(),
                "email", u.getEmail(),
                "role", u.getRole().name(),
                "department", u.getDepartment() != null ? u.getDepartment() : "",
                "mfaEnabled", u.isMfaEnabled(),
                "lastLogin", u.getLastLogin() != null ? u.getLastLogin().toString() : "Never"
        ));
    }

    @PostMapping("/mfa-setup")
    public ResponseEntity<?> setupMfa(Authentication auth) throws IOException {
        if (auth == null) return ResponseEntity.status(401).build();
        Optional<User> user = storageService.findUserByUsername(auth.getName());
        if (user.isEmpty()) return ResponseEntity.notFound().build();
        return ResponseEntity.ok(authService.setupMfa(user.get().getId()));
    }

    @PostMapping("/mfa-disable")
    public ResponseEntity<?> disableMfa(Authentication auth) throws IOException {
        if (auth == null) return ResponseEntity.status(401).build();
        Optional<User> user = storageService.findUserByUsername(auth.getName());
        if (user.isEmpty()) return ResponseEntity.notFound().build();
        authService.disableMfa(user.get().getId());
        return ResponseEntity.ok(Map.of("success", true, "message", "MFA disabled."));
    }

    @PostMapping("/logout")
    public ResponseEntity<?> logout(HttpServletRequest req) throws IOException {
        String token = extractToken(req);
        String username = "unknown";
        String sessionId = null;
        if (token != null && jwtUtil.isTokenValid(token)) {
            username = jwtUtil.extractUsername(token);
            sessionId = jwtUtil.extractSessionId(token);
        }

        AccessLog log = new AccessLog(null, username, "LOGOUT", "/api/auth/logout",
                getClientIp(req), true, "User logged out", sessionId);
        storageService.addAccessLog(log);

        return ResponseEntity.ok(Map.of("success", true, "message", "Logged out successfully."));
    }

    private String getClientIp(HttpServletRequest req) {
        String xff = req.getHeader("X-Forwarded-For");
        if (xff != null && !xff.isEmpty()) return xff.split(",")[0].trim();
        return req.getRemoteAddr();
    }

    private String extractToken(HttpServletRequest req) {
        String header = req.getHeader("Authorization");
        return (header != null && header.startsWith("Bearer ")) ? header.substring(7) : null;
    }
}
