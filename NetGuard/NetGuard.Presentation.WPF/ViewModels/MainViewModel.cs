using System.Collections.ObjectModel;
using LiveChartsCore;
using LiveChartsCore.SkiaSharpView;
using LiveChartsCore.SkiaSharpView.Painting;
using NetGuard.Application;
using NetGuard.Domain.Entities;
using NetGuard.Domain.Enums;
using NetGuard.Domain.Interfaces;
using NetGuard.Security;
using SkiaSharp;

namespace NetGuard.Presentation.WPF.ViewModels;

public sealed class MainViewModel : ObservableObject
{
    private readonly SocOrchestratorService _orchestrator;
    private readonly AuthenticationService _auth;
    private readonly ILiveCaptureService _liveCapture;
    private readonly IRbacAuthorizationService _rbac;

    private string _activeSection = "Dashboard";
    private string _statusMessage = "Initialized baseline metadata stream.";
    private string _npcapStatus = string.Empty;
    private bool _isDarkTheme = true;
    private ScenarioKind _selectedScenario = ScenarioKind.SynFlood;
    private UserAccount? _currentUser;

    public MainViewModel(
        SocOrchestratorService orchestrator,
        AuthenticationService auth,
        ILiveCaptureService liveCapture,
        IRbacAuthorizationService rbac)
    {
        _orchestrator = orchestrator;
        _auth = auth;
        _liveCapture = liveCapture;
        _rbac = rbac;

        _liveCapture.IsNpcapAvailable(out _npcapStatus);

        NavigateCommand = new RelayCommand(p => ActiveSection = p?.ToString() ?? "Dashboard");
        RunScenarioCommand = new RelayCommand(async _ => await RunSelectedScenarioAsync(), _ => CanRunSimulation);
        ToggleThemeCommand = new RelayCommand(_ => IsDarkTheme = !IsDarkTheme);
        EscalateTopAlertCommand = new RelayCommand(async _ => await EscalateTopAlertAsync(), _ => Alerts.Count > 0 && CanManageAlerts);
    }

    public ObservableCollection<TrafficRecord> RecentPackets { get; } = new();
    public ObservableCollection<AlertItem> Alerts { get; } = new();
    public ObservableCollection<IncidentRecord> Incidents { get; } = new();
    public ObservableCollection<DeviceProfile> Devices { get; } = new();
    public ObservableCollection<double> PacketRateValues { get; } = new();

    public ISeries[] PacketRateSeries =>
    [
        new LineSeries<double>
        {
            Values = PacketRateValues,
            Fill = new SolidColorPaint(new SKColor(14, 165, 233, 45)),
            Stroke = new SolidColorPaint(new SKColor(56, 189, 248)) { StrokeThickness = 2 },
            GeometrySize = 6
        }
    ];

    public RelayCommand NavigateCommand { get; }
    public RelayCommand RunScenarioCommand { get; }
    public RelayCommand ToggleThemeCommand { get; }
    public RelayCommand EscalateTopAlertCommand { get; }

    public string ActiveSection { get => _activeSection; set => SetProperty(ref _activeSection, value); }
    public string StatusMessage { get => _statusMessage; set => SetProperty(ref _statusMessage, value); }
    public string NpcapStatus { get => _npcapStatus; private set => SetProperty(ref _npcapStatus, value); }
    public bool IsDarkTheme { get => _isDarkTheme; set => SetProperty(ref _isDarkTheme, value); }
    public ScenarioKind SelectedScenario { get => _selectedScenario; set => SetProperty(ref _selectedScenario, value); }
    public UserAccount? CurrentUser
    {
        get => _currentUser;
        set
        {
            if (SetProperty(ref _currentUser, value))
            {
                OnPropertyChanged(nameof(CanRunSimulation));
                OnPropertyChanged(nameof(CanManageAlerts));
            }
        }
    }

    public bool CanRunSimulation => _currentUser is not null && _rbac.CanPerform(_currentUser.Role, "run_simulation");
    public bool CanManageAlerts => _currentUser is not null && _rbac.CanPerform(_currentUser.Role, "manage_alerts");

    public int ActiveDeviceCount => Devices.Count;
    public int BufferedPacketCount => _orchestrator.PacketBuffer.Count;
    public int CriticalAlertCount => Alerts.Count(a => a.Severity == AlertSeverity.Critical && a.Status != AlertStatus.Resolved);
    public int HealthScore => _orchestrator.NetworkHealth.Score;
    public int AuditTrailCount => _auth.GetAuditTrail().Count;

    public async Task InitializeAsync()
    {
        await _orchestrator.InitializeAsync();
        SyncCollections();
    }

    private async Task RunSelectedScenarioAsync()
    {
        await _orchestrator.RunScenarioAsync(SelectedScenario, 14);
        StatusMessage = $"Executed {SelectedScenario} simulation batch (metadata-only).";
        SyncCollections();
    }

    private async Task EscalateTopAlertAsync()
    {
        var top = Alerts.FirstOrDefault(a => a.LinkedIncidentId is null);
        if (top is null) return;
        string actor = CurrentUser?.Username ?? "analyst";
        var inc = await _orchestrator.EscalateAlertToIncidentAsync(top, actor);
        StatusMessage = $"Created incident {inc.Id} with {inc.PlaybookSteps.Count} playbook steps.";
        SyncCollections();
    }

    private void SyncCollections()
    {
        RecentPackets.Clear();
        foreach (var r in _orchestrator.PacketBuffer.SnapshotOldestToNewest().TakeLast(100).Reverse())
        {
            RecentPackets.Add(r);
        }

        Alerts.Clear();
        foreach (var a in _orchestrator.Alerts.OrderByDescending(x => x.PriorityScore))
        {
            Alerts.Add(a);
        }

        Incidents.Clear();
        foreach (var i in _orchestrator.Incidents)
        {
            Incidents.Add(i);
        }

        Devices.Clear();
        foreach (var d in _orchestrator.Devices)
        {
            Devices.Add(d);
        }

        PacketRateValues.Add(_orchestrator.PacketBuffer.Count);
        if (PacketRateValues.Count > 24) PacketRateValues.RemoveAt(0);

        OnPropertyChanged(nameof(ActiveDeviceCount));
        OnPropertyChanged(nameof(BufferedPacketCount));
        OnPropertyChanged(nameof(CriticalAlertCount));
        OnPropertyChanged(nameof(HealthScore));
        OnPropertyChanged(nameof(PacketRateSeries));
    }
}
