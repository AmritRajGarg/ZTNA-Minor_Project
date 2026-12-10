package com.zerotrust.controller;

import com.zerotrust.model.AccessLog;
import com.zerotrust.model.User;
import com.zerotrust.service.DataStorageService;
import com.zerotrust.service.ThreatDetectionService;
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
@RequestMapping("/api/user")
public class UserController {

    @Autowired private DataStorageService storageService;
    @Autowired private ThreatDetectionService threatDetection;
    @Autowired private JwtUtil jwtUtil;

    // Zero Trust: Each resource access is logged and verified independently
    @GetMapping("/resources")
    public ResponseEntity<?> getResources(Authentication auth, HttpServletRequest req) throws IOException {
        String username = auth.getName();
        String role = extractRole(auth);
        String ip = getClientIp(req);
        String sessionId = extractSessionId(req);

        // Log every access attempt (Zero Trust principle: log everything)
        AccessLog log = new AccessLog(null, username, "ACCESS", "/api/user/resources",
                ip, true, "Resource access granted", sessionId);
        storageService.addAccessLog(log);

        return ResponseEntity.ok(Map.of(
                "role", role,
                "resources", getRoleResources(role),
                "message", "Access granted for role: " + role
        ));
    }

    @GetMapping("/profile")
    public ResponseEntity<?> getProfile(Authentication auth, HttpServletRequest req) throws IOException {
        String username = auth.getName();
        Optional<User> userOpt = storageService.findUserByUsername(username);
        if (userOpt.isEmpty()) return ResponseEntity.notFound().build();

        User user = userOpt.get();
        String ip = getClientIp(req);
        String sessionId = extractSessionId(req);

        AccessLog log = new AccessLog(user.getId(), username, "ACCESS",
                "/api/user/profile", ip, true, "Profile viewed", sessionId);
        storageService.addAccessLog(log);

        return ResponseEntity.ok(Map.of(
                "id", user.getId(),
                "username", user.getUsername(),
                "email", user.getEmail() != null ? user.getEmail() : "",
                "role", user.getRole().name(),
                "department", user.getDepartment() != null ? user.getDepartment() : "",
                "mfaEnabled", user.isMfaEnabled(),
                "createdAt", user.getCreatedAt() != null ? user.getCreatedAt().toString() : "",
                "lastLogin", user.getLastLogin() != null ? user.getLastLogin().toString() : "Never"
        ));
    }

    private Object getRoleResources(String role) {
        return switch (role) {
            case "ADMIN" -> new String[]{
                "User Management", "System Configuration", "All Reports",
                "Threat Management", "Audit Logs", "Network Policy", "Security Dashboard"
            };
            case "ANALYST" -> new String[]{
                "Security Dashboard", "Threat Reports", "Access Logs",
                "Incident Reports", "Network Monitoring"
            };
            case "USER" -> new String[]{
                "My Profile", "File Storage", "Email", "Internal Wiki", "Project Tools"
            };
            default -> new String[]{"Public Resources", "Help Center"};
        };
    }

    private String extractRole(Authentication auth) {
        return auth.getAuthorities().stream()
                .findFirst()
                .map(a -> a.getAuthority().replace("ROLE_", ""))
                .orElse("GUEST");
    }

    private String getClientIp(HttpServletRequest req) {
        String xff = req.getHeader("X-Forwarded-For");
        return (xff != null && !xff.isEmpty()) ? xff.split(",")[0].trim() : req.getRemoteAddr();
    }

    private String extractSessionId(HttpServletRequest req) {
        String header = req.getHeader("Authorization");
        if (header != null && header.startsWith("Bearer ")) {
            try { return jwtUtil.extractSessionId(header.substring(7)); } catch (Exception ignored) {}
        }
        return null;
    }
}
