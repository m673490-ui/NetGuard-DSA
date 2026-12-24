-- NetGuard Microsoft SQL Server (T-SQL) Complete Database Schema
-- Compatible with SQL Server 2019+ / Azure SQL Database.
-- Note: In the hosted AI Studio preview environment, live storage runs on Cloud SQL (PostgreSQL).
-- Use this script when deploying the C# .NET 8 backend against Microsoft SQL Server.

IF OBJECT_ID(N'dbo.AuthAuditLogs', N'U') IS NULL
BEGIN
    CREATE TABLE dbo.AuthAuditLogs (
        Id          BIGINT IDENTITY(1,1) NOT NULL CONSTRAINT PK_AuthAuditLogs PRIMARY KEY,
        UserId      INT NULL,
        Actor       NVARCHAR(128) NOT NULL,
        EventType   NVARCHAR(64) NOT NULL,
        DeviceInfo  NVARCHAR(160) NULL,
        IpAddress   NVARCHAR(64) NULL,
        Details     NVARCHAR(512) NULL,
        CreatedAt   DATETIME2(3) NOT NULL CONSTRAINT DF_AuthAuditLogs_CreatedAt DEFAULT SYSUTCDATETIME()
    );
END;
GO

IF OBJECT_ID(N'dbo.Users', N'U') IS NULL
BEGIN
    CREATE TABLE dbo.Users (
        Id               INT IDENTITY(1,1) NOT NULL CONSTRAINT PK_Users PRIMARY KEY,
        Uid              NVARCHAR(128) NOT NULL,
        Username         NVARCHAR(64) NOT NULL,
        DisplayName      NVARCHAR(120) NOT NULL,
        Email            NVARCHAR(256) NOT NULL,
        Role             NVARCHAR(24) NOT NULL CONSTRAINT DF_Users_Role DEFAULT N'Viewer',
        Provider         NVARCHAR(32) NOT NULL CONSTRAINT DF_Users_Provider DEFAULT N'password',
        Approved         BIT NOT NULL CONSTRAINT DF_Users_Approved DEFAULT 0,
        PasswordSalt     NVARCHAR(128) NULL,
        PasswordHash     NVARCHAR(256) NULL,
        FailedAttempts   INT NOT NULL CONSTRAINT DF_Users_FailedAttempts DEFAULT 0,
        LockedUntil      DATETIME2(3) NULL,
        AvatarUrl        NVARCHAR(512) NULL,
        LastLoginAt      DATETIME2(3) NULL,
        LastLoginDevice  NVARCHAR(160) NULL,
        CreatedAt        DATETIME2(3) NOT NULL CONSTRAINT DF_Users_CreatedAt DEFAULT SYSUTCDATETIME(),
        UpdatedAt        DATETIME2(3) NOT NULL CONSTRAINT DF_Users_UpdatedAt DEFAULT SYSUTCDATETIME(),
        CONSTRAINT UQ_Users_Uid UNIQUE (Uid),
        CONSTRAINT UQ_Users_Username UNIQUE (Username),
        CONSTRAINT UQ_Users_Email UNIQUE (Email),
        CONSTRAINT CK_Users_Role CHECK (Role IN (N'Admin', N'Analyst', N'Viewer'))
    );
END;
GO

IF OBJECT_ID(N'dbo.LoginSessions', N'U') IS NULL
BEGIN
    CREATE TABLE dbo.LoginSessions (
        Id           BIGINT IDENTITY(1,1) NOT NULL CONSTRAINT PK_LoginSessions PRIMARY KEY,
        UserId       INT NOT NULL,
        TokenHash    CHAR(64) NOT NULL,
        DeviceLabel  NVARCHAR(160) NOT NULL,
        UserAgent    NVARCHAR(300) NULL,
        ExpiresAt    DATETIME2(3) NOT NULL,
        RevokedAt    DATETIME2(3) NULL,
        CreatedAt    DATETIME2(3) NOT NULL CONSTRAINT DF_LoginSessions_CreatedAt DEFAULT SYSUTCDATETIME(),
        CONSTRAINT UQ_LoginSessions_TokenHash UNIQUE (TokenHash),
        CONSTRAINT FK_LoginSessions_Users FOREIGN KEY (UserId) REFERENCES dbo.Users(Id) ON DELETE CASCADE
    );
END;
GO

IF OBJECT_ID(N'dbo.CaptureSessions', N'U') IS NULL
BEGIN
    CREATE TABLE dbo.CaptureSessions (
        Id             INT IDENTITY(1,1) NOT NULL CONSTRAINT PK_CaptureSessions PRIMARY KEY,
        UserId         INT NULL,
        OwnerUsername  NVARCHAR(64) NOT NULL,
        SourceType     NVARCHAR(32) NOT NULL, -- 'Simulation' | 'LiveCapture' | 'CsvImport'
        ScenarioName   NVARCHAR(128) NOT NULL,
        SourceIp       NVARCHAR(64) NULL,
        TargetIp       NVARCHAR(64) NULL,
        SpeedProfile   NVARCHAR(32) NULL,
        Status         NVARCHAR(24) NOT NULL CONSTRAINT DF_CaptureSessions_Status DEFAULT N'Running',
        PacketCount    INT NOT NULL CONSTRAINT DF_CaptureSessions_PacketCount DEFAULT 0,
        ByteCount      BIGINT NOT NULL CONSTRAINT DF_CaptureSessions_ByteCount DEFAULT 0,
        AlertCount     INT NOT NULL CONSTRAINT DF_CaptureSessions_AlertCount DEFAULT 0,
        Notes          NVARCHAR(512) NULL,
        StartedAt      DATETIME2(3) NOT NULL CONSTRAINT DF_CaptureSessions_StartedAt DEFAULT SYSUTCDATETIME(),
        CompletedAt    DATETIME2(3) NULL,
        CONSTRAINT FK_CaptureSessions_Users FOREIGN KEY (UserId) REFERENCES dbo.Users(Id) ON DELETE SET NULL,
        CONSTRAINT CK_CaptureSessions_Status CHECK (Status IN (N'Running', N'Completed', N'Stopped'))
    );
END;
GO

IF OBJECT_ID(N'dbo.TrafficRecords', N'U') IS NULL
BEGIN
    CREATE TABLE dbo.TrafficRecords (
        Id               BIGINT IDENTITY(1,1) NOT NULL CONSTRAINT PK_TrafficRecords PRIMARY KEY,
        SessionId        INT NOT NULL,
        PacketId         NVARCHAR(96) NOT NULL,
        TimestampMs      BIGINT NOT NULL,
        SourceIp         NVARCHAR(64) NOT NULL,
        DestinationIp    NVARCHAR(64) NOT NULL,
        SourcePort       INT NOT NULL,
        DestinationPort  INT NOT NULL,
        Protocol         NVARCHAR(24) NOT NULL,
        IpVersion        NVARCHAR(8) NOT NULL,
        PacketSize       INT NOT NULL,
        Direction        NVARCHAR(24) NOT NULL,
        SourceType       NVARCHAR(32) NOT NULL,
        TcpFlags         NVARCHAR(64) NULL,
        Label            NVARCHAR(128) NULL,
        VlanId           INT NULL,
        CreatedAt        DATETIME2(3) NOT NULL CONSTRAINT DF_TrafficRecords_CreatedAt DEFAULT SYSUTCDATETIME(),
        CONSTRAINT FK_TrafficRecords_Sessions FOREIGN KEY (SessionId) REFERENCES dbo.CaptureSessions(Id) ON DELETE CASCADE
    );
END;
GO

IF OBJECT_ID(N'dbo.SavedAlerts', N'U') IS NULL
BEGIN
    CREATE TABLE dbo.SavedAlerts (
        Id             BIGINT IDENTITY(1,1) NOT NULL CONSTRAINT PK_SavedAlerts PRIMARY KEY,
        SessionId      INT NULL,
        AlertKey       NVARCHAR(128) NOT NULL,
        Severity       NVARCHAR(24) NOT NULL,
        Scenario       NVARCHAR(128) NOT NULL,
        SourceIp       NVARCHAR(64) NOT NULL,
        DestinationIp  NVARCHAR(64) NOT NULL,
        Engines        NVARCHAR(160) NOT NULL,
        Confidence     INT NOT NULL CONSTRAINT DF_SavedAlerts_Confidence DEFAULT 0,
        Status         NVARCHAR(24) NOT NULL CONSTRAINT DF_SavedAlerts_Status DEFAULT N'New',
        Assignee       NVARCHAR(64) NULL,
        UpdatedBy      NVARCHAR(64) NULL,
        Explanation    NVARCHAR(1024) NULL,
        CreatedAt      DATETIME2(3) NOT NULL CONSTRAINT DF_SavedAlerts_CreatedAt DEFAULT SYSUTCDATETIME(),
        UpdatedAt      DATETIME2(3) NOT NULL CONSTRAINT DF_SavedAlerts_UpdatedAt DEFAULT SYSUTCDATETIME(),
        CONSTRAINT UQ_SavedAlerts_AlertKey UNIQUE (AlertKey),
        CONSTRAINT FK_SavedAlerts_Sessions FOREIGN KEY (SessionId) REFERENCES dbo.CaptureSessions(Id) ON DELETE SET NULL
    );
END;
GO

IF OBJECT_ID(N'dbo.AlertComments', N'U') IS NULL
BEGIN
    CREATE TABLE dbo.AlertComments (
        Id          BIGINT IDENTITY(1,1) NOT NULL CONSTRAINT PK_AlertComments PRIMARY KEY,
        AlertKey    NVARCHAR(128) NOT NULL,
        Author      NVARCHAR(64) NOT NULL,
        AuthorRole  NVARCHAR(24) NOT NULL CONSTRAINT DF_AlertComments_AuthorRole DEFAULT N'Viewer',
        Body        NVARCHAR(1000) NOT NULL,
        CreatedAt   DATETIME2(3) NOT NULL CONSTRAINT DF_AlertComments_CreatedAt DEFAULT SYSUTCDATETIME()
    );
END;
GO

IF OBJECT_ID(N'dbo.BlockedIps', N'U') IS NULL
BEGIN
    CREATE TABLE dbo.BlockedIps (
        Id         INT IDENTITY(1,1) NOT NULL CONSTRAINT PK_BlockedIps PRIMARY KEY,
        IpOrCidr   NVARCHAR(64) NOT NULL,
        Direction  NVARCHAR(16) NOT NULL CONSTRAINT DF_BlockedIps_Direction DEFAULT N'Inbound',
        Severity   NVARCHAR(24) NOT NULL CONSTRAINT DF_BlockedIps_Severity DEFAULT N'High',
        Reason     NVARCHAR(256) NOT NULL,
        CreatedBy  NVARCHAR(64) NOT NULL,
        Active     BIT NOT NULL CONSTRAINT DF_BlockedIps_Active DEFAULT 1,
        CreatedAt  DATETIME2(3) NOT NULL CONSTRAINT DF_BlockedIps_CreatedAt DEFAULT SYSUTCDATETIME(),
        CONSTRAINT UQ_BlockedIps_IpOrCidr UNIQUE (IpOrCidr),
        CONSTRAINT CK_BlockedIps_Direction CHECK (Direction IN (N'Inbound', N'Outbound', N'Both'))
    );
END;
GO

IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'IX_AuthAuditLogs_UserId_CreatedAt')
    CREATE INDEX IX_AuthAuditLogs_UserId_CreatedAt ON dbo.AuthAuditLogs (UserId, CreatedAt DESC);
GO

IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'IX_LoginSessions_UserId_ExpiresAt')
    CREATE INDEX IX_LoginSessions_UserId_ExpiresAt ON dbo.LoginSessions (UserId, ExpiresAt DESC);
GO

IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'IX_TrafficRecords_SessionId_TimestampMs')
    CREATE INDEX IX_TrafficRecords_SessionId_TimestampMs ON dbo.TrafficRecords (SessionId, TimestampMs DESC);
GO

IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'IX_CaptureSessions_StartedAt')
    CREATE INDEX IX_CaptureSessions_StartedAt ON dbo.CaptureSessions (StartedAt DESC);
GO

IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'IX_AlertComments_AlertKey_CreatedAt')
    CREATE INDEX IX_AlertComments_AlertKey_CreatedAt ON dbo.AlertComments (AlertKey, CreatedAt DESC);
GO
