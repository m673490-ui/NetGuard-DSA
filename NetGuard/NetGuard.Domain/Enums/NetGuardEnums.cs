namespace NetGuard.Domain.Enums;

public enum UserRole
{
    Admin,
    Analyst,
    Viewer
}

public enum AlertSeverity
{
    Low = 1,
    Medium = 2,
    High = 3,
    Critical = 4
}

public enum AlertStatus
{
    New,
    Acknowledged,
    Investigating,
    Resolved,
    FalsePositive
}

public enum IncidentStatus
{
    Open,
    Investigating,
    Contained,
    Resolved,
    Closed
}

public enum DetectionEngineKind
{
    RuleBased,
    StatisticalZScore,
    IsolationForest,
    Watchlist
}

public enum RuleSensitivityProfile
{
    Balanced,
    Strict,
    Conservative,
    Custom
}

public enum TrafficDirection
{
    Internal,
    Inbound,
    Outbound,
    External
}

public enum TcpLifecycleState
{
    NotApplicable,
    SynSent,
    Established,
    FinClosing,
    Reset
}

public enum FlowState
{
    Active,
    Idle,
    Expired
}

public enum DeviceCategory
{
    Gateway,
    Server,
    Workstation,
    Firewall,
    IoT,
    Unknown
}

public enum DeviceStatus
{
    Online,
    Suspicious,
    Offline
}

public enum ProvenanceKind
{
    Observed,
    Inferred,
    Manual
}

public enum IpReputationClass
{
    Trusted,
    Neutral,
    Suspicious,
    Malicious
}

public enum ScenarioKind
{
    Normal,
    SynFlood,
    PortScan,
    DdosSpike,
    SuspiciousIp,
    DeviceFailure,
    AbnormalRate,
    ProtocolAnomaly
}
