using System.Windows;
using Microsoft.Extensions.DependencyInjection;
using NetGuard.Application;
using NetGuard.Presentation.WPF.ViewModels;
using NetGuard.Presentation.WPF.Views;

namespace NetGuard.Presentation.WPF;

public partial class App : System.Windows.Application
{
    private ServiceProvider? _serviceProvider;

    protected override async void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        var services = new ServiceCollection();
        services.AddNetGuardServices("Data Source=netguard.db");
        services.AddSingleton<MainViewModel>();
        services.AddSingleton<MainWindow>();
        _serviceProvider = services.BuildServiceProvider();

        var vm = _serviceProvider.GetRequiredService<MainViewModel>();
        await vm.InitializeAsync();

        var mainWindow = _serviceProvider.GetRequiredService<MainWindow>();
        mainWindow.DataContext = vm;
        mainWindow.Show();
    }

    protected override void OnExit(ExitEventArgs e)
    {
        _serviceProvider?.Dispose();
        base.OnExit(e);
    }
}
