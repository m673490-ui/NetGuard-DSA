# Run on Windows 10/11 (x64) with .NET 8 SDK installed
$ErrorActionPreference = "Stop"

dotnet restore NetGuard.sln
dotnet build NetGuard.sln -c Release --no-restore
dotnet test NetGuard.sln -c Release --no-build
dotnet publish NetGuard.Presentation.WPF/NetGuard.Presentation.WPF.csproj -c Release -r win-x64 --self-contained false -o ./publish/win-x64
Write-Host "Published NetGuard WPF binaries to ./publish/win-x64"
