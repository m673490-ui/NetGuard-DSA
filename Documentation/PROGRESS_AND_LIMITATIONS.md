# NetGuard — Environment Inspection, Progress & Limitations Tracker

## 1. Environment Inspection Results
- **Host OS**: Debian GNU/Linux 12 (bookworm), `x86_64` (containerized Node.js / Vite environment)
- **.NET 8 SDK (`dotnet`)**: Installed **`.NET 8.0.428`** at `/usr/share/dotnet` (symlinked at `/usr/local/bin/dotnet`)
- **Windows Desktop Runtime (WPF / XAML)**: Unavailable on Linux
- **Packet Capture Driver (Npcap / SharpPcap)**: Unavailable on Linux browser container
- **WiX Toolset MSI Builder**: Unavailable on Linux

## 2. C# / .NET 8 Solution (`/NetGuard/NetGuard.sln`)
Modular Clean Architecture / MVVM C# `.NET 8` projects under `/NetGuard/`:
- `NetGuard.Domain` (`net8.0`): Core entities, enums, and service contracts.
- `NetGuard.Shared` (`net8.0`): Dual-stack IPv4/IPv6 RFC 5952 normalization, CIDR containment, subnet derivation.
- `NetGuard.DSA` (`net8.0`): `CustomHashTable`, `CircularQueue`, `MaxHeap`, `CustomLinkedList`, `AdjacencyListGraph` (BFS/DFS/Dijkstra), `MergeSort`, `BinarySearch`.
- `NetGuard.PacketCapture` (`net8.0`): `FiveTupleFlowEngine`, `CsvTrafficImporter`, `TrafficSimulatorService` (8 scenarios), `SharpPcapLiveCaptureService` (`SharpPcap 6.3.1`, `PacketDotNet 1.4.8`).
- `NetGuard.Detection` (`net8.0`): `ZScoreEngine`, `IsolationForestEngine`, `DetectionPipeline`.
- `NetGuard.Analytics` (`net8.0`): `DeviceIntelligenceService`, `NetworkHealthBreakdown`, `PlaybookAndIncidentFactory`.
- `NetGuard.Security` (`net8.0`): `Pbkdf2PasswordHasher`, `RbacAuthorizationService`, `AuthenticationService`.
- `NetGuard.Reporting` (`net8.0`): `ReportingAndBackupService` (CSV export + SHA-256 signed backup/restore verification).
- `NetGuard.Infrastructure` (`net8.0`): `NetGuardDbContext` (`Microsoft.EntityFrameworkCore.Sqlite 8.0.8`), `SqliteTrafficRepository` (`Dapper 2.1.35` with `DateTimeOffsetHandler` fix), `SqlServerAuthRepository`, `SqlServerTrafficRepository`, and `SqlServerSecurityOpsRepository` (`Microsoft.Data.SqlClient 5.2.2`).
- `NetGuard.Application` (`net8.0`): `SocOrchestratorService` & `AddNetGuardServices()` (`Microsoft.Extensions.DependencyInjection 8.0.1`).
- `NetGuard.Web` (`net8.0`): ASP.NET Core minimal API host serving the pure HTML/CSS/JS frontend and exposing REST + Server-Sent Events (`/api/events`) endpoints for alerts, persistent triage & notes, firewall rule generation (`iptables`/`ip6tables`, Windows Firewall PowerShell, `pfSense`), and active session management.
- `NetGuard.Presentation.WPF` (`net8.0-windows`): WPF MVVM `MainWindow.xaml`, `DarkTheme.xaml`, `MainViewModel` (`LiveChartsCore.SkiaSharpView.WPF 2.2.0`).
- `NetGuard.Tests.Unit` (`xunit 2.9.2`), `NetGuard.Tests.Integration` (`xunit 2.9.2`), `NetGuard.Benchmarks` (`BenchmarkDotNet 0.14.0`), `Installer/NetGuard.wxs`, `SampleData/sample_traffic.csv`.

## 3. Live Web Runtime (`index.html`, `css/styles.css`, `js/`, `server.js`)
- Frontend uses **pure HTML, CSS3, and vanilla JavaScript ES modules** with unused React/Tailwind dependencies removed from `package.json`, served by a **pure JavaScript Express host (`server.js`)** on port `3000`.
- **Scientific Brand Identity**: Custom NetGuard scientific hexagon/orbital emblem generated and stored at `/public/assets/netguard-logo.jpg` (served at `/assets/netguard-logo.jpg`). Rendered via `netGuardLogoSvg()` in `js/dom.js` across the login portal hero, mobile login header, portal gateway card, sidebar, mobile drawer, desktop topbar breadcrumb, Presentation Mode header, Settings architecture header, and browser favicon/touch icon (`index.html`).
- `src/db/schema.ts` and `src/db/drizzle.config.ts` define schema metadata for AI Studio's `cloudsql.UpdateSchema` migration tool; `src/db/schema.js` is kept in sync as the runtime JavaScript Drizzle schema (including `users.last_login_portal`, `login_sessions.portal`, and `auth_audit_logs.portal`). Zero TypeScript runs at runtime.
- **Database-backed Authentication & Strict 3-Portal Isolation**:
  - Guest and sandbox bypasses are removed; valid Cloud SQL-verified sign-in is required to enter the app.
  - Shared single-source-of-truth role and portal logic lives in `js/core/roles.js` (imported by both browser UI and Node.js server middleware/database helpers) and reusable badge/banner helpers live in `js/components/roleUi.js`.
  - **Three Dedicated Login Portals** with strict 1:1 role enforcement on `/api/auth/login`, `/api/auth/register`, and `/api/auth/google`:
    - **Admin Portal (`#/admin-login`, sky-blue)**: Full system governance, user creation/approvals, role assignment, retention policies, SHA-256 backups, firewall, and simulations.
    - **Analyst Portal (`#/analyst-login`, amber)**: Dedicated SOC operations portal for Analyst credentials only (alert triage, incident playbooks, firewall blocking, auto-mitigation, and simulations; user/retention/backup controls locked).
    - **Viewer Portal (`#/viewer-login`, emerald)**: Read-only monitoring, speed test, topology inspection, report/PCAP export, alert comments, and pending viewer access requests.
  - **Admin-Only Analyst Provisioning**: Admins can create approved accounts with separate credentials directly via **Settings → Provision Analyst or Staff Account** (`POST /api/users/create`, protected by `requireAdmin`, hashed with salted `scrypt`).
  - **Access Matrix & Role Separation**: Settings includes a live **Admin vs Analyst vs Viewer Access Matrix** highlighting the signed-in user's active column, alongside persistent role-tinted banners (`Analyst Operations Mode` and `Viewer Read-Only Mode`), locked sidebar sections, and `requireOps` / `requireAdmin` backend middleware.
- **Real-Time Traffic & Classroom Demo Features**:
  1. **Live Telemetry & Sudden Traffic Spike Alerts**: Dynamic device fleet, live stream rate tracking, sudden spike detection banner with alert chime option, and Admin/Analyst spike trigger controls.
  2. **Live Capture, Traffic Playback & Presentation Mode**: Saved capture sessions, step-by-step replay controls, and an automated 5-stage guided classroom attack walkthrough.
  3. **Auto-Mitigation Threshold Rules**: Configurable burst thresholds (`source_pps`, `syn_burst`, `dst_ports`) for automated recommendations or TTL firewall blocks.
  4. **WiFi & Network Speed Test**: Live auth-protected latency/download/upload test endpoints (`/api/network/speedtest/*`).
  5. **Persistent Alert Triage & Shared Incident Notes**: SQL-backed alert status, assignee, Saved Triage History tab, and cross-user comment threads (Viewers can read & post observations).
  6. **Firewall & Blocking Page**: Persistent IP/CIDR blocklist, quick suggestions from live alerts, one-click `Block IP`, and export scripts for `iptables`/`ip6tables`, Windows Firewall PowerShell, and `pfSense`.
  7. **Active Session Manager**: View and revoke active device sessions (Admin can revoke any session; Analysts/Viewers revoke their own).
  8. **Real-Time SSE Notifications**: `GET /api/events` stream broadcasting instant updates for pending requests, alert triage changes, comments, blocked IPs, saved captures, and forced session revocation.
- **Microsoft SQL Server Support (C# Backend)**: `/NetGuard/Database/SqlServer_Schema.sql` defines all 8 T-SQL tables paired with parameterized `SqlServerAuthRepository.cs`, `SqlServerTrafficRepository.cs`, and `SqlServerSecurityOpsRepository.cs`.
- Pure JS unit tests live in `js/core/netguard.test.js` (`node --test js/core/netguard.test.js` — **14/14 tests passing**, including strict 3-portal RBAC/role abstraction tests).

## 4. Truthful Verification Status
- **Hosted Preview Host vs C# Host**: AI Studio's preview container runs port `3000` through the pure JavaScript Express host (`server.js`) so hosted Cloud SQL (PostgreSQL) and Google Sign-In continue working seamlessly. The complete **C# .NET 8** backend (`NetGuard/NetGuard.Web`) implements full API parity for standalone deployment with Microsoft SQL Server.
- **Cloud SQL Database**: Hosted Cloud SQL in AI Studio provisions **PostgreSQL**, not Microsoft SQL Server. All 8 PostgreSQL tables (including portal tracking columns) are applied, synced in `src/db/schema.js`, and live; the Microsoft SQL Server T-SQL script and C# repositories are compiled and ready in `/NetGuard/`.
- **Windows-Only Targets**: `NetGuard.Presentation.WPF` (`net8.0-windows`), Npcap live packet capture, and WiX `.msi` packaging require a Windows 10/11 host and cannot compile on Debian Linux.
