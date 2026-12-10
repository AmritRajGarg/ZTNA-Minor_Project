package com.zerotrust.service;

import com.zerotrust.model.AccessLog;
import com.zerotrust.model.ThreatAlert;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

import java.io.IOException;
import java.time.LocalDateTime;
import java.time.LocalTime;
import java.util.*;
import java.util.stream.Collectors;

@Service
public class ThreatDetectionService {

    @Autowired
    private DataStorageService storageService;

    @Value("${threat.max.failed.logins}")
    private int maxFailedLogins;

    // In-memory IP block list: ip -> blocked until time
    private final Map<String, LocalDateTime> blockedIps = new HashMap<>();

    // In-memory failed attempts tracker: ip -> count
    private final Map<String, Integer> failedAttempts = new HashMap<>();

    // ─── REAL-TIME CHECKS ───────────────────────────────────────────────────────

    public boolean isIpBlocked(String ip) {
        if (blockedIps.containsKey(ip)) {
            if (LocalDateTime.now().isBefore(blockedIps.get(ip))) {
                return true;
            } else {
                blockedIps.remove(ip);
            }
        }
        return false;
    }

    public void recordFailedLogin(String ip, String username) throws IOException {
        int count = failedAttempts.getOrDefault(ip, 0) + 1;
        failedAttempts.put(ip, count);

        if (count >= maxFailedLogins) {
            // Block IP for 15 minutes
            blockedIps.put(ip, LocalDateTime.now().plusMinutes(15));
            failedAttempts.remove(ip);

            ThreatAlert alert = new ThreatAlert(
                    ThreatAlert.ThreatType.BRUTE_FORCE,
                    ThreatAlert.Severity.HIGH,
                    String.format("Brute force detected: %d failed login attempts from IP %s targeting user '%s'",
                            count, ip, username),
                    ip, username, "/api/auth/login"
            );
            storageService.addThreatAlert(alert);
        } else if (count >= 2) {
            ThreatAlert alert = new ThreatAlert(
                    ThreatAlert.ThreatType.MULTIPLE_FAILED_LOGINS,
                    ThreatAlert.Severity.MEDIUM,
                    String.format("Multiple failed login attempts (%d) from IP %s for user '%s'",
                            count, ip, username),
                    ip, username, "/api/auth/login"
            );
            storageService.addThreatAlert(alert);
        }
    }

    public void clearFailedAttempts(String ip) {
        failedAttempts.remove(ip);
    }

    public void checkOffHoursAccess(String username, String ip, String resource) throws IOException {
        LocalTime now = LocalTime.now();
        // Flag access outside 8AM-8PM as suspicious
        if (now.isBefore(LocalTime.of(8, 0)) || now.isAfter(LocalTime.of(20, 0))) {
            ThreatAlert alert = new ThreatAlert(
                    ThreatAlert.ThreatType.OFF_HOURS_ACCESS,
                    ThreatAlert.Severity.MEDIUM,
                    String.format("Off-hours access detected by user '%s' from IP %s at %s",
                            username, ip, now),
                    ip, username, resource
            );
            storageService.addThreatAlert(alert);
        }
    }

    public void checkUnauthorizedAccess(String username, String role, String resource) throws IOException {
        // Check if GUEST tries to access restricted resources
        if ("GUEST".equals(role) && (resource.contains("/admin") || resource.contains("/analyst"))) {
            ThreatAlert alert = new ThreatAlert(
                    ThreatAlert.ThreatType.UNAUTHORIZED_ACCESS,
                    ThreatAlert.Severity.HIGH,
                    String.format("Unauthorized access attempt by GUEST user '%s' to restricted resource: %s",
                            username, resource),
                    "N/A", username, resource
            );
            storageService.addThreatAlert(alert);
        }
    }

    public void checkPrivilegeEscalation(String username, String currentRole, String requestedRole) throws IOException {
        if (!currentRole.equals(requestedRole)) {
            ThreatAlert alert = new ThreatAlert(
                    ThreatAlert.ThreatType.PRIVILEGE_ESCALATION,
                    ThreatAlert.Severity.CRITICAL,
                    String.format("Privilege escalation attempt by user '%s': tried to access '%s' resources with role '%s'",
                            username, requestedRole, currentRole),
                    "N/A", username, "/api/" + requestedRole.toLowerCase()
            );
            storageService.addThreatAlert(alert);
        }
    }

    // ─── SCHEDULED ANALYSIS ─────────────────────────────────────────────────────

    @Scheduled(fixedDelay = 60000) // Every 60 seconds
    public void analyzeAccessPatterns() throws IOException {
        List<AccessLog> logs = storageService.loadAccessLogs();
        if (logs.isEmpty()) return;

        // Check for anomalous request volume per user in last 5 minutes
        LocalDateTime fiveMinutesAgo = LocalDateTime.now().minusMinutes(5);
        Map<String, Long> requestCounts = logs.stream()
                .filter(l -> l.getTimestamp() != null && l.getTimestamp().isAfter(fiveMinutesAgo))
                .collect(Collectors.groupingBy(AccessLog::getUsername, Collectors.counting()));

        for (Map.Entry<String, Long> entry : requestCounts.entrySet()) {
            if (entry.getValue() > 50) {
                ThreatAlert alert = new ThreatAlert(
                        ThreatAlert.ThreatType.ANOMALOUS_BEHAVIOR,
                        ThreatAlert.Severity.MEDIUM,
                        String.format("Anomalous request volume: user '%s' made %d requests in last 5 minutes",
                                entry.getKey(), entry.getValue()),
                        "N/A", entry.getKey(), "Multiple Resources"
                );
                storageService.addThreatAlert(alert);
            }
        }
    }

    public Map<String, Object> getBlockedIpsInfo() {
        Map<String, Object> info = new HashMap<>();
        info.put("blockedIps", blockedIps.entrySet().stream()
                .map(e -> Map.of("ip", e.getKey(), "blockedUntil", e.getValue().toString()))
                .collect(Collectors.toList()));
        info.put("failedAttempts", failedAttempts);
        return info;
    }
}
