package com.zerotrust.model;

import java.time.LocalDateTime;

public class AccessLog {
    private String id;
    private String userId;
    private String username;
    private String action;
    private String resource;
    private String ipAddress;
    private String userAgent;
    private boolean success;
    private String reason;
    private LocalDateTime timestamp;
    private String sessionId;
    private RiskLevel riskLevel;

    public enum RiskLevel {
        LOW, MEDIUM, HIGH, CRITICAL
    }

    public AccessLog() {}

    public AccessLog(String userId, String username, String action, String resource,
                     String ipAddress, boolean success, String reason, String sessionId) {
        this.id = java.util.UUID.randomUUID().toString();
        this.userId = userId;
        this.username = username;
        this.action = action;
        this.resource = resource;
        this.ipAddress = ipAddress;
        this.success = success;
        this.reason = reason;
        this.sessionId = sessionId;
        this.timestamp = LocalDateTime.now();
        this.riskLevel = RiskLevel.LOW;
    }

    // Getters and Setters
    public String getId() { return id; }
    public void setId(String id) { this.id = id; }

    public String getUserId() { return userId; }
    public void setUserId(String userId) { this.userId = userId; }

    public String getUsername() { return username; }
    public void setUsername(String username) { this.username = username; }

    public String getAction() { return action; }
    public void setAction(String action) { this.action = action; }

    public String getResource() { return resource; }
    public void setResource(String resource) { this.resource = resource; }

    public String getIpAddress() { return ipAddress; }
    public void setIpAddress(String ipAddress) { this.ipAddress = ipAddress; }

    public String getUserAgent() { return userAgent; }
    public void setUserAgent(String userAgent) { this.userAgent = userAgent; }

    public boolean isSuccess() { return success; }
    public void setSuccess(boolean success) { this.success = success; }

    public String getReason() { return reason; }
    public void setReason(String reason) { this.reason = reason; }

    public LocalDateTime getTimestamp() { return timestamp; }
    public void setTimestamp(LocalDateTime timestamp) { this.timestamp = timestamp; }

    public String getSessionId() { return sessionId; }
    public void setSessionId(String sessionId) { this.sessionId = sessionId; }

    public RiskLevel getRiskLevel() { return riskLevel; }
    public void setRiskLevel(RiskLevel riskLevel) { this.riskLevel = riskLevel; }
}
