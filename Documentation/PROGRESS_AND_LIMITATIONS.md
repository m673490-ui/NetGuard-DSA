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
- `src/db/schema.ts` and `src/db/drizzle.config.ts` remain only as schema metadata for AI Studio's `cloudsql.UpdateSchema` migration tool; zero TypeScript runs at runtime.
- **Database-backed Authentication & Security Ops**: Live user accounts, hashed opaque sessions (`login_sessions`), sign-in audit events (`auth_audit_logs`), simulation/live-capture/CSV sessions (`capture_sessions`), packet records (`traffic_records`), triggered alerts with triage (`saved_alerts`), shared investigation comments (`alert_comments`), and blocked IP rules (`blocked_ips`) run on hosted **Cloud SQL (PostgreSQL)**.
- **4 Major Multi-User Features**:
  1. **Persistent Alert Triage & Shared Incident Notes**: SQL-backed alert status, assignee, Saved Triage History tab, and cross-user comment threads (Viewers can read & post observations).
  2. **Firewall & Blocking Page**: Dedicated page with persistent IP/CIDR blocklist, quick suggestions from live alerts, one-click `Block IP` from Alerts Center, and copy/download scripts for `iptables`/`ip6tables`, Windows Firewall PowerShell, and `pfSense`.
  3. **Active Session Manager**: Section in Settings listing signed-in devices/browsers with `Current Device` label and one-click `Revoke` (Admin can revoke any session; Analysts/Viewers revoke their own).
  4. **Real-Time SSE Notifications**: `GET /api/events` stream broadcasting instant updates for pending viewer requests, alert triage changes, new comments, blocked IPs, saved captures, and forced session revocation.
- **Microsoft SQL Server Support (C# Backend)**: `/NetGuard/Database/SqlServer_Schema.sql` defines all 8 T-SQL tables paired with parameterized `SqlServerAuthRepository.cs`, `SqlServerTrafficRepository.cs`, and `SqlServerSecurityOpsRepository.cs`.
- Pure JS unit tests live in `js/core/netguard.test.js` (`node --test`).

## 4. Truthful Verification Status
- **Hosted Preview Host vs C# Host**: AI Studio's preview container runs port `3000` through the pure JavaScript Express host (`server.js`) so hosted Cloud SQL (PostgreSQL) and Google Sign-In continue working seamlessly. The complete **C# .NET 8** backend (`NetGuard/NetGuard.Web`) implements full API parity for standalone deployment with Microsoft SQL Server.
- **Cloud SQL Database**: Hosted Cloud SQL in AI Studio provisions **PostgreSQL**, not Microsoft SQL Server. All 8 PostgreSQL tables are applied and live; the Microsoft SQL Server T-SQL script and C# repositories are compiled and ready in `/NetGuard/`.
- **Windows-Only Targets**: `NetGuard.Presentation.WPF` (`net8.0-windows`), Npcap live packet capture, and WiX `.msi` packaging require a Windows 10/11 host and cannot compile on Debian Linux.

