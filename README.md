# Zero Trust Secure Enterprise Network
### With Access Monitoring & Threat Detection
**Minor Project | Java Spring Boot + HTML/CSS/JS**

---

## 🚀 Quick Start (Run in 3 Steps)

### Prerequisites
- Java 17+
- Maven 3.8+

### Step 1 — Navigate to project folder
```bash
cd zero-trust-network
```

### Step 2 — Build the project
```bash
mvn clean install -DskipTests
```

### Step 3 — Run the application
```bash
mvn spring-boot:run
```

### Step 4 — Open in browser
```
http://localhost:8080
```

---

## 🔐 Default Login Credentials

| Username   | Password     | Role     | Access Level         |
|------------|-------------|----------|----------------------|
| admin      | admin123    | ADMIN    | Full system access   |
| analyst    | analyst123  | ANALYST  | Dashboard + threats  |
| john.doe   | user123     | USER     | Portal + resources   |
| guest      | guest123    | GUEST    | Limited access only  |

---

## 📁 Project Structure

```
zero-trust-network/
├── src/main/java/com/zerotrust/
│   ├── ZeroTrustApplication.java       # Main entry point
│   ├── SecurityConfig.java             # Spring Security + JWT config
│   ├── controller/
│   │   ├── AuthController.java         # Login, MFA, logout
│   │   ├── MonitorController.java      # Dashboard stats, logs, threats
│   │   ├── AdminController.java        # User management (ADMIN only)
│   │   └── UserController.java        # Role-based resource access
│   ├── service/
│   │   ├── AuthService.java            # Authentication logic
│   │   ├── DataStorageService.java     # Text-file based storage (no SQL)
│   │   └── ThreatDetectionService.java # Rule-based threat engine
│   ├── model/
│   │   ├── User.java                   # User entity
│   │   ├── AccessLog.java             # Access log entry
│   │   └── ThreatAlert.java           # Threat alert entity
│   ├── filter/
│   │   └── JwtAuthFilter.java          # JWT request filter
│   └── util/
│       └── JwtUtil.java                # JWT generation & validation
│
├── src/main/resources/
│   ├── application.properties          # Config
│   └── static/
│       ├── index.html                  # Login page
│       └── pages/
│           ├── dashboard.html          # Admin/Analyst dashboard
│           └── portal.html            # User/Guest portal
│
├── data/                               # Auto-created on first run
│   ├── users.json                      # User store
│   ├── access_logs.json               # Access log store
│   └── threats.json                   # Threat alert store
│
└── pom.xml                            # Maven dependencies
```

---

## 🏗️ Architecture — Zero Trust Principles

### 1. Never Trust, Always Verify
- Every API request requires a valid JWT token
- Tokens are validated on EVERY request via `JwtAuthFilter`
- No session persistence — stateless architecture

### 2. Least Privilege Access
- 4 roles: ADMIN → ANALYST → USER → GUEST
- Each role sees only its authorized resources
- Role-based route protection enforced by Spring Security

### 3. Continuous Monitoring
- Every login, logout, and resource access is logged to `access_logs.json`
- Logs include: user, action, resource, IP, timestamp, success/failure
- Real-time dashboard shows hourly activity charts

### 4. Threat Detection (Rule-Based Engine)
| Threat Type | Trigger | Severity |
|-------------|---------|----------|
| Brute Force | 3+ failed logins from same IP | HIGH |
| Multiple Failed Logins | 2+ failures | MEDIUM |
| IP Blocking | After brute force detection (15 min block) | — |
| Off-Hours Access | Login outside 8AM–8PM | MEDIUM |
| Unauthorized Access | GUEST accessing restricted routes | HIGH |
| Privilege Escalation | Role mismatch detected | CRITICAL |
| Anomalous Behavior | 50+ requests in 5 min | MEDIUM |

### 5. Multi-Factor Authentication (TOTP)
- Compatible with Google Authenticator / Authy
- TOTP secrets stored per user
- MFA can be enabled/disabled from the user portal

---

## 🔒 Security Features

- **JWT Tokens** — Signed with HMAC-SHA256
- **Password Hashing** — SHA-256 one-way hash
- **IP Blocking** — Automatic after brute force detection
- **Account Locking** — After 5 consecutive failed logins
- **CORS Protection** — Configurable allowed origins
- **CSRF Disabled** — Stateless JWT doesn't need CSRF
- **Audit Trail** — Complete log of all access events

---

## 📊 Dashboard Features (ADMIN / ANALYST)

- **Overview** — Live stats: requests, threats, failed logins, active users
- **Hourly Activity Chart** — Visual traffic over last 12 hours
- **Threat Severity Breakdown** — Doughnut chart by severity
- **Threat Alerts** — Live feed with resolve functionality
- **Access Logs** — Paginated, filterable audit trail
- **User Management** — Create, lock, unlock, deactivate users (ADMIN only)

---

## 🗄️ Data Storage (No SQL)

All data is stored as JSON files in the `./data/` directory:

- `users.json` — User accounts with hashed passwords
- `access_logs.json` — Full audit trail (newest first, max 1000)
- `threats.json` — Detected threat alerts

> **Note:** SQL (MySQL/PostgreSQL) integration is planned for v2.0

---

## 🧪 Demo Scenarios for Presentation

### Scenario 1 — Brute Force Detection
1. Log out
2. Try logging in with wrong password 3 times
3. IP gets blocked → threat alert appears in dashboard

### Scenario 2 — Role-Based Access
1. Login as `guest` → see limited resources
2. Login as `admin` → see full dashboard and user management

### Scenario 3 — MFA Setup
1. Login as any user → go to Portal
2. Click "ENABLE MFA" → get secret key
3. Add to Google Authenticator
4. Log out and log back in → MFA code required

### Scenario 4 — Threat Resolution
1. Login as `admin` → go to Threats section
2. View active alerts generated by failed logins
3. Click RESOLVE to dismiss threats

---

## 🔮 Future Enhancements (v2.0)
- MySQL/PostgreSQL database integration
- Email alerts for critical threats
- Network micro-segmentation simulation
- HTTPS/TLS configuration
- Detailed session management
- Export logs to CSV/PDF
