package com.zerotrust.controller;

import com.zerotrust.model.AccessLog;
import com.zerotrust.model.ThreatAlert;
import com.zerotrust.model.User;
import com.zerotrust.service.DataStorageService;
import com.zerotrust.service.ThreatDetectionService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.io.IOException;
import java.time.LocalDateTime;
import java.util.*;
import java.util.stream.Collectors;

@RestController
@RequestMapping("/api/monitor")
public class MonitorController {

    @Autowired private DataStorageService storageService;
    @Autowired private ThreatDetectionService threatDetection;

    @GetMapping("/logs")
    public ResponseEntity<?> getAccessLogs(
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "50") int size,
            @RequestParam(required = false) String username,
            @RequestParam(required = false) String action) {

        List<AccessLog> logs = storageService.loadAccessLogs();

        if (username != null && !username.isEmpty()) {
            logs = logs.stream().filter(l -> l.getUsername() != null &&
                    l.getUsername().toLowerCase().contains(username.toLowerCase()))
                    .collect(Collectors.toList());
        }
        if (action != null && !action.isEmpty()) {
            logs = logs.stream().filter(l -> action.equalsIgnoreCase(l.getAction()))
                    .collect(Collectors.toList());
        }

        int total = logs.size();
        int from = Math.min(page * size, total);
        int to = Math.min(from + size, total);

        Map<String, Object> result = new HashMap<>();
        result.put("logs", logs.subList(from, to));
        result.put("total", total);
        result.put("page", page);
        result.put("pageSize", size);
        return ResponseEntity.ok(result);
    }

    @GetMapping("/stats")
    public ResponseEntity<?> getDashboardStats() {
        List<AccessLog> logs = storageService.loadAccessLogs();
        List<ThreatAlert> threats = storageService.loadThreatAlerts();
        List<User> users = storageService.loadUsers();

        LocalDateTime last24h = LocalDateTime.now().minusHours(24);

        long totalRequests = logs.size();
        long requestsLast24h = logs.stream()
                .filter(l -> l.getTimestamp() != null && l.getTimestamp().isAfter(last24h))
                .count();
        long failedLogins = logs.stream()
                .filter(l -> "LOGIN".equals(l.getAction()) && !l.isSuccess())
                .count();
        long activeThreats = threats.stream().filter(t -> !t.isResolved()).count();
        long criticalThreats = threats.stream()
                .filter(t -> !t.isResolved() && t.getSeverity() == ThreatAlert.Severity.CRITICAL)
                .count();
        long activeUsers = users.stream().filter(User::isActive).count();
        long lockedUsers = users.stream().filter(User::isLocked).count();

        // Requests per hour (last 12 hours)
        List<Map<String, Object>> hourlyActivity = new ArrayList<>();
        for (int i = 11; i >= 0; i--) {
            LocalDateTime hourStart = LocalDateTime.now().minusHours(i + 1);
            LocalDateTime hourEnd = LocalDateTime.now().minusHours(i);
            final LocalDateTime start = hourStart;
            final LocalDateTime end = hourEnd;
            long count = logs.stream()
                    .filter(l -> l.getTimestamp() != null &&
                            l.getTimestamp().isAfter(start) && l.getTimestamp().isBefore(end))
                    .count();
            Map<String, Object> hourMap = new HashMap<>();
            hourMap.put("hour", hourEnd.getHour() + ":00");
            hourMap.put("requests", count);
            hourlyActivity.add(hourMap);
        }

        // Threat severity breakdown
        Map<String, Long> threatsBySeverity = threats.stream()
                .filter(t -> !t.isResolved())
                .collect(Collectors.groupingBy(t -> t.getSeverity().name(), Collectors.counting()));

        // Top users by activity
        Map<String, Long> userActivity = logs.stream()
                .filter(l -> l.getUsername() != null)
                .collect(Collectors.groupingBy(AccessLog::getUsername, Collectors.counting()));

        Map<String, Object> stats = new HashMap<>();
        stats.put("totalRequests", totalRequests);
        stats.put("requestsLast24h", requestsLast24h);
        stats.put("failedLogins", failedLogins);
        stats.put("activeThreats", activeThreats);
        stats.put("criticalThreats", criticalThreats);
        stats.put("activeUsers", activeUsers);
        stats.put("lockedUsers", lockedUsers);
        stats.put("totalUsers", users.size());
        stats.put("hourlyActivity", hourlyActivity);
        stats.put("threatsBySeverity", threatsBySeverity);
        stats.put("topUserActivity", userActivity);
        stats.put("blockedIpsInfo", threatDetection.getBlockedIpsInfo());
        return ResponseEntity.ok(stats);
    }

    @GetMapping("/threats")
    public ResponseEntity<?> getThreats(
            @RequestParam(defaultValue = "false") boolean resolvedOnly) {
        List<ThreatAlert> threats = storageService.loadThreatAlerts();
        if (!resolvedOnly) {
            threats = threats.stream().filter(t -> !t.isResolved()).collect(Collectors.toList());
        }
        return ResponseEntity.ok(threats);
    }

    @PostMapping("/threats/{id}/resolve")
    public ResponseEntity<?> resolveThreat(@PathVariable String id,
                                            @RequestParam String resolvedBy) throws IOException {
        storageService.resolveThreatAlert(id, resolvedBy);
        Map<String, Object> res = new HashMap<>();
        res.put("success", true);
        res.put("message", "Threat resolved.");
        return ResponseEntity.ok(res);
    }
}