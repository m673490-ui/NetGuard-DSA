<p align="center">
  <img src="public/assets/netguard-logo.jpg" width="96" height="96" alt="NetGuard scientific emblem" />
</p>

<h1 align="center">NetGuard</h1>
<p align="center">
  <strong>Intelligent Network Monitoring, Traffic Analytics &amp; Threat Detection SOC Platform</strong>
</p>

---

## Overview

**NetGuard** is a full-stack network monitoring, anomaly detection, and Security Operations Center (SOC) platform featuring:

- **Layered Detection Engines**: Rule-based detection, statistical Z-Score burst scoring, and Isolation Forest anomaly scoring over dual-stack IPv4/IPv6 flows.
- **Live Telemetry &amp; Classroom Demo Tools**: Dynamic device fleet, live packet capture, traffic spike trigger &amp; alert banner, traffic playback, automated 5-stage Presentation Mode, Auto-Mitigation threshold rules, and live WiFi/Network Speed Test.
- **Strict 3-Portal Role Separation**: Every user must authenticate against Cloud SQL PostgreSQL through their dedicated role portal:
  - **Admin Portal (`#/admin-login`)** — Sky-blue console with full system governance, user provisioning/approvals, role assignment, retention policies, SHA-256 backups, firewall, and simulations.
  - **Analyst Portal (`#/analyst-login`)** — Amber SOC operations console for alert triage, incident playbooks, firewall rules, auto-mitigation, and traffic simulations (admin-only controls remain locked).
  - **Viewer Portal (`#/viewer-login`)** — Emerald read-only monitoring console with live traffic visibility, speed test, topology inspection, report/PCAP export, alert comments, and pending viewer access requests.
- **Shared Role &amp; Portal Abstraction**: `js/core/roles.js` acts as the single source of truth shared across both frontend views (`js/components/roleUi.js`, `js/components/loginView.js`, `js/components/shell.js`, `js/pages/*`) and backend enforcement (`server.js`, `src/db/users.js`, `src/middleware/auth.js`).

## Provisioning Analyst Credentials

Self-registration is restricted to **Viewer** accounts (pending Admin approval). Separate **Analyst** (or Admin/Viewer) credentials are provisioned securely by an authenticated Administrator inside:

> **Settings → Provision Analyst or Staff Account** (`POST /api/users/create`)

All passwords are validated for strength and hashed server-side using salted `scrypt`.

## Role Access Summary

| Capability | Admin | Analyst | Viewer |
| :--- | :---: | :---: | :---: |
| Dedicated Login Portal | `#/admin-login` | `#/analyst-login` | `#/viewer-login` |
| Live Monitoring, Topology, Playback &amp; Speed Test | Yes | Yes | Yes |
| Export Reports, PCAP &amp; Post Alert Comments | Yes | Yes | Yes |
| Triage Alerts, Escalate Incidents &amp; Firewall Rules | Yes | Yes | No |
| Trigger Traffic Spikes, Auto-Mitigation &amp; Simulation Lab | Yes | Yes | No |
| Create/Approve Users, Manage Roles &amp; All Sessions | Yes | No | No |
| Change Retention Policy &amp; Run SHA-256 Backups | Yes | No | No |

## Project Structure

- `index.html`, `css/styles.css`, `js/` — Pure HTML, CSS3, and vanilla JavaScript ES modules frontend.
- `public/assets/netguard-logo.jpg` — Scientific NetGuard emblem logo used across login portals, navigation shell, topbar, Presentation Mode, Settings, and favicon.
- `server.js`, `src/db/`, `src/middleware/`, `src/lib/` — Express API server with Cloud SQL (PostgreSQL), Drizzle ORM, SSE real-time updates (`/api/events`), and salted `scrypt` authentication.
- `NetGuard/` — Parallel C# / .NET 8 Clean Architecture solution (ASP.NET Core Web host, WPF client, SQL Server T-SQL schema &amp; repositories, xUnit tests).
- `Documentation/PROGRESS_AND_LIMITATIONS.md` — Detailed architecture, progress, and environment notes.

## Development &amp; Verification

```bash
# Run unit tests (DSA, IP/CIDR, CSV, detection, security, PCAP, roles/portals)
node --test js/core/netguard.test.js

# Syntax check
npm run lint

# Build frontend
npm run build

# Start server on port 3000
npm start
```
