package com.zerotrust.model;

import java.time.LocalDateTime;

public class ThreatAlert {
    private String id;
    private ThreatType type;
    private Severity severity;
    private String description;
    private String sourceIp;
    private String targetUser;
    private String targetResource;
    private boolean resolved;
    private LocalDateTime detectedAt;
    private LocalDateTime resolvedAt;
    private String resolvedBy;

    public enum ThreatType {
        BRUTE_FORCE,
        UNAUTHORIZED_ACCESS,
        SUSPICIOUS_IP,
        PRIVILEGE_ESCALATION,
        ANOMALOUS_BEHAVIOR,
        MULTIPLE_FAILED_LOGINS,
        OFF_HOURS_ACCESS,
        CONCURRENT_SESSION,
        POLICY_VIOLATION
    }

    public enum Severity {
        INFO, LOW, MEDIUM, HIGH, CRITICAL
    }

    public ThreatAlert() {}

    public ThreatAlert(ThreatType type, Severity severity, String description,
                       String sourceIp, String targetUser, String targetResource) {
        this.id = java.util.UUID.randomUUID().toString();
        this.type = type;
        this.severity = severity;
        this.description = description;
        this.sourceIp = sourceIp;
        this.targetUser = targetUser;
        this.targetResource = targetResource;
        this.resolved = false;
        this.detectedAt = LocalDateTime.now();
    }

    // Getters and Setters
    public String getId() { return id; }
    public void setId(String id) { this.id = id; }

    public ThreatType getType() { return type; }
    public void setType(ThreatType type) { this.type = type; }

    public Severity getSeverity() { return severity; }
    public void setSeverity(Severity severity) { this.severity = severity; }

    public String getDescription() { return description; }
    public void setDescription(String description) { this.description = description; }

    public String getSourceIp() { return sourceIp; }
    public void setSourceIp(String sourceIp) { this.sourceIp = sourceIp; }

    public String getTargetUser() { return targetUser; }
    public void setTargetUser(String targetUser) { this.targetUser = targetUser; }

    public String getTargetResource() { return targetResource; }
    public void setTargetResource(String targetResource) { this.targetResource = targetResource; }

    public boolean isResolved() { return resolved; }
    public void setResolved(boolean resolved) { this.resolved = resolved; }

    public LocalDateTime getDetectedAt() { return detectedAt; }
    public void setDetectedAt(LocalDateTime detectedAt) { this.detectedAt = detectedAt; }

    public LocalDateTime getResolvedAt() { return resolvedAt; }
    public void setResolvedAt(LocalDateTime resolvedAt) { this.resolvedAt = resolvedAt; }

    public String getResolvedBy() { return resolvedBy; }
    public void setResolvedBy(String resolvedBy) { this.resolvedBy = resolvedBy; }
}
