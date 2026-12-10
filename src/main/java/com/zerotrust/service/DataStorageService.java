package com.zerotrust.service;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
import com.zerotrust.model.AccessLog;
import com.zerotrust.model.ThreatAlert;
import com.zerotrust.model.User;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import jakarta.annotation.PostConstruct;
import java.io.File;
import java.io.IOException;
import java.util.*;

@Service
public class DataStorageService {

    @Value("${data.storage.path}")
    private String storagePath;

    @Value("${data.users.file}")
    private String usersFile;

    @Value("${data.logs.file}")
    private String logsFile;

    @Value("${data.threats.file}")
    private String threatsFile;

    private final ObjectMapper mapper;

    public DataStorageService() {
        this.mapper = new ObjectMapper();
        this.mapper.registerModule(new JavaTimeModule());
        this.mapper.findAndRegisterModules();
    }

    @PostConstruct
    public void init() throws IOException {
        // Create data directory
        File dir = new File(storagePath);
        if (!dir.exists()) dir.mkdirs();

        // Always ensure default users exist with correct hashes
        seedDefaultUsers();

        // Initialize empty logs and threats if not exist
        if (!new File(logsFile).exists()) saveAccessLogs(new ArrayList<>());
        if (!new File(threatsFile).exists()) saveThreatAlerts(new ArrayList<>());

        System.out.println("[ZeroTrust] Data stored at: " + dir.getAbsolutePath());
    }

    private void seedDefaultUsers() throws IOException {
        // Load existing users if any
        List<User> existing = new ArrayList<>();
        File usersF = new File(usersFile);
        if (usersF.exists()) {
            try {
                existing = mapper.readValue(usersF, new TypeReference<List<User>>() {});
            } catch (Exception e) {
                existing = new ArrayList<>();
            }
        }

        // Define default users
        Map<String, String[]> defaults = new LinkedHashMap<>();
        // id, username, email, password, role, department
        defaults.put("1", new String[]{"admin", "admin@enterprise.com", "admin123", "ADMIN", "IT Security"});
        defaults.put("2", new String[]{"analyst", "analyst@enterprise.com", "analyst123", "ANALYST", "Security Operations"});
        defaults.put("3", new String[]{"mangoman", "mangoman@enterprise.com", "user123", "USER", "Finance"});
        defaults.put("4", new String[]{"guest", "guest@enterprise.com", "guest123", "GUEST", "External"});

        // Update or add each default user with correct hash
        for (Map.Entry<String, String[]> entry : defaults.entrySet()) {
            String id = entry.getKey();
            String[] info = entry.getValue();
            String username = info[0];
            String email = info[1];
            String password = info[2];
            User.Role role = User.Role.valueOf(info[3]);
            String dept = info[4];
            String correctHash = hashPassword(password);

            boolean found = false;
            for (User u : existing) {
                if (u.getUsername().equals(username)) {
                    // Always fix the hash for default users
                    u.setPasswordHash(correctHash);
                    u.setLocked(false);
                    u.setFailedLoginAttempts(0);
                    found = true;
                    break;
                }
            }
            if (!found) {
                User u = new User(id, username, email, correctHash, role, dept);
                existing.add(u);
            }
        }

        saveUsers(existing);
        System.out.println("[ZeroTrust] Users seeded with correct hashes.");
    }

    public String hashPassword(String password) {
        try {
            java.security.MessageDigest md = java.security.MessageDigest.getInstance("SHA-256");
            byte[] hash = md.digest(password.getBytes("UTF-8"));
            StringBuilder sb = new StringBuilder();
            for (byte b : hash) sb.append(String.format("%02x", b));
            return sb.toString();
        } catch (Exception e) {
            throw new RuntimeException("Hashing failed", e);
        }
    }

    // ─── USERS ──────────────────────────────────────────────────────────────────

    public List<User> loadUsers() {
        try {
            return mapper.readValue(new File(usersFile), new TypeReference<List<User>>() {});
        } catch (IOException e) {
            return new ArrayList<>();
        }
    }

    public void saveUsers(List<User> users) throws IOException {
        mapper.writerWithDefaultPrettyPrinter().writeValue(new File(usersFile), users);
    }

    public Optional<User> findUserByUsername(String username) {
        return loadUsers().stream()
                .filter(u -> u.getUsername().equals(username))
                .findFirst();
    }

    public Optional<User> findUserById(String id) {
        return loadUsers().stream()
                .filter(u -> u.getId().equals(id))
                .findFirst();
    }

    public void updateUser(User updated) throws IOException {
        List<User> users = loadUsers();
        users.replaceAll(u -> u.getId().equals(updated.getId()) ? updated : u);
        saveUsers(users);
    }

    public void addUser(User user) throws IOException {
        List<User> users = loadUsers();
        users.add(user);
        saveUsers(users);
    }

    // ─── ACCESS LOGS ────────────────────────────────────────────────────────────

    public List<AccessLog> loadAccessLogs() {
        try {
            return mapper.readValue(new File(logsFile), new TypeReference<List<AccessLog>>() {});
        } catch (IOException e) {
            return new ArrayList<>();
        }
    }

    public void saveAccessLogs(List<AccessLog> logs) throws IOException {
        mapper.writerWithDefaultPrettyPrinter().writeValue(new File(logsFile), logs);
    }

    public void addAccessLog(AccessLog log) throws IOException {
        List<AccessLog> logs = loadAccessLogs();
        logs.add(0, log);
        if (logs.size() > 1000) logs = logs.subList(0, 1000);
        saveAccessLogs(logs);
    }

    // ─── THREAT ALERTS ──────────────────────────────────────────────────────────

    public List<ThreatAlert> loadThreatAlerts() {
        try {
            return mapper.readValue(new File(threatsFile), new TypeReference<List<ThreatAlert>>() {});
        } catch (IOException e) {
            return new ArrayList<>();
        }
    }

    public void saveThreatAlerts(List<ThreatAlert> alerts) throws IOException {
        mapper.writerWithDefaultPrettyPrinter().writeValue(new File(threatsFile), alerts);
    }

    public void addThreatAlert(ThreatAlert alert) throws IOException {
        List<ThreatAlert> alerts = loadThreatAlerts();
        alerts.add(0, alert);
        saveThreatAlerts(alerts);
    }

    public void resolveThreatAlert(String alertId, String resolvedBy) throws IOException {
        List<ThreatAlert> alerts = loadThreatAlerts();
        alerts.stream()
              .filter(a -> a.getId().equals(alertId))
              .findFirst()
              .ifPresent(a -> {
                  a.setResolved(true);
                  a.setResolvedBy(resolvedBy);
                  a.setResolvedAt(java.time.LocalDateTime.now());
              });
        saveThreatAlerts(alerts);
    }
}