param([string]$Destination = (Join-Path $PSScriptRoot 'dist'))
$ErrorActionPreference = 'Stop'
$compiler = Join-Path $env:WINDIR 'Microsoft.NET/Framework64/v4.0.30319/csc.exe'
if (-not (Test-Path -LiteralPath $compiler)) { throw '.NET Framework 4.8 und der Windows-C#-Compiler werden benötigt.' }
$assetDirectory = Join-Path $PSScriptRoot 'assets'
$requiredAssets = @('browserguard.ico','favicon.png','browserguard-256.png')
$missingAssets = @($requiredAssets | Where-Object { -not (Test-Path -LiteralPath (Join-Path $assetDirectory $_)) })
if ($missingAssets.Count -gt 0) {
    & (Join-Path $PSScriptRoot 'GenerateIcon.ps1') -OutputDirectory $assetDirectory
    foreach ($asset in $requiredAssets) {
        if (-not (Test-Path -LiteralPath (Join-Path $assetDirectory $asset))) { throw ('Generiertes Symbol fehlt: ' + $asset) }
    }
}
$portalDirectory = Join-Path $PSScriptRoot 'portal'
if (Test-Path -LiteralPath $portalDirectory) {
    Copy-Item -LiteralPath (Join-Path $assetDirectory 'favicon.png') -Destination (Join-Path $portalDirectory 'favicon.png') -Force
    Copy-Item -LiteralPath (Join-Path $assetDirectory 'browserguard-256.png') -Destination (Join-Path $portalDirectory 'logo.png') -Force
}
New-Item -ItemType Directory -Force -Path $Destination | Out-Null
$Destination = (Resolve-Path -LiteralPath $Destination).Path
$refs = @('/r:System.dll','/r:System.Core.dll','/r:System.Runtime.Serialization.dll','/r:Microsoft.CSharp.dll')
$base = @((Join-Path $PSScriptRoot 'Core.cs'),(Join-Path $PSScriptRoot 'FirewallBackend.cs'),(Join-Path $PSScriptRoot 'Protocol.cs'),(Join-Path $PSScriptRoot 'WindowsSessionGuard.cs'),(Join-Path $PSScriptRoot 'ProductInfo.cs'))
$icon = '/win32icon:' + (Join-Path $PSScriptRoot 'assets/browserguard.ico')
$portalResources = @(
    ('/resource:'+(Join-Path $PSScriptRoot 'portal/index.html')+',portal.index.html'),
    ('/resource:'+(Join-Path $PSScriptRoot 'portal/app.js')+',portal.app.js'),
    ('/resource:'+(Join-Path $PSScriptRoot 'portal/style.css')+',portal.style.css'),
    ('/resource:'+(Join-Path $PSScriptRoot 'assets/favicon.png')+',portal.favicon.png'),
    ('/resource:'+(Join-Path $PSScriptRoot 'assets/browserguard-256.png')+',portal.logo.png')
)
function Compile([string[]]$Arguments) {
    & $compiler /nologo /langversion:5 /optimize+ /platform:x64 $icon @refs @Arguments
    if ($LASTEXITCODE -ne 0) { throw 'Kompilierung fehlgeschlagen.' }
}
Compile (@('/target:winexe',('/out:'+(Join-Path $Destination 'BrowserGuard.exe')),'/main:BrowserGuardFirewall.GuiProgram','/r:System.Drawing.dll','/r:System.Windows.Forms.dll') + $portalResources + $base + @((Join-Path $PSScriptRoot 'App.cs'),(Join-Path $PSScriptRoot 'BrowserPinServer.cs'),(Join-Path $PSScriptRoot 'GitHubUpdates.cs'),(Join-Path $PSScriptRoot 'UpdateWindows.cs')))
Compile (@('/target:exe',('/out:'+(Join-Path $Destination 'BrowserGuardService.exe')),'/main:BrowserGuardFirewall.ServiceProgram','/r:System.ServiceProcess.dll') + $base + (Join-Path $PSScriptRoot 'Service.cs'))
Compile (@('/target:exe',('/out:'+(Join-Path $Destination 'BrowserGuardBridge.exe')),'/main:BrowserGuardFirewall.NativeBrowserHostProgram') + $portalResources + $base + @((Join-Path $PSScriptRoot 'BrowserPinServer.cs'),(Join-Path $PSScriptRoot 'NativeBrowserHost.cs')))
Compile (@('/target:winexe',('/out:'+(Join-Path $Destination 'BrowserGuardUpdate.exe')),'/main:BrowserGuardFirewall.UpdateProgram','/r:System.Drawing.dll','/r:System.Windows.Forms.dll',('/win32manifest:'+(Join-Path $PSScriptRoot 'admin.manifest'))) + @((Join-Path $PSScriptRoot 'ProductInfo.cs'),(Join-Path $PSScriptRoot 'GitHubUpdates.cs'),(Join-Path $PSScriptRoot 'UpdateWindows.cs')))
& (Join-Path $PSScriptRoot 'GenerateExtensionIcons.ps1')
$extensionFiles = @('manifest.json','background.js','popup.html','popup.js','popup.css','icons/icon16.png','icons/icon32.png','icons/icon48.png','icons/icon128.png')
foreach ($file in $extensionFiles) {
    $output = Join-Path $Destination ('extension/' + $file)
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $output) | Out-Null
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot ('extension/' + $file)) -Destination $output -Force
}
foreach ($file in @('ANLEITUNG.txt','PRUEFBERICHT.txt','ERWEITERUNG.txt')) { Copy-Item -LiteralPath (Join-Path $PSScriptRoot $file) -Destination (Join-Path $Destination $file) -Force }
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem
$package = Join-Path $Destination 'payload.zip'
if (Test-Path -LiteralPath $package) { Remove-Item -LiteralPath $package -Force }
$zip = [IO.Compression.ZipFile]::Open($package, [IO.Compression.ZipArchiveMode]::Create)
try { foreach ($file in (@('BrowserGuard.exe','BrowserGuardService.exe','BrowserGuardUpdate.exe','BrowserGuardBridge.exe','ANLEITUNG.txt','PRUEFBERICHT.txt','ERWEITERUNG.txt') + @($extensionFiles | ForEach-Object { 'extension/' + $_ }))) { [IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip,(Join-Path $Destination $file),$file) | Out-Null } } finally { $zip.Dispose() }
Compile (@('/target:winexe',('/out:'+(Join-Path $Destination 'BrowserGuard-Installation.exe')),'/main:BrowserGuardFirewall.SetupProgram','/r:System.Drawing.dll','/r:System.Windows.Forms.dll','/r:System.ServiceProcess.dll','/r:System.IO.Compression.dll','/r:System.IO.Compression.FileSystem.dll',('/win32manifest:'+(Join-Path $PSScriptRoot 'admin.manifest')),('/resource:'+$package+',payload.zip')) + $base + @((Join-Path $PSScriptRoot 'Setup.cs'),(Join-Path $PSScriptRoot 'NativeBrowserHost.cs'),(Join-Path $PSScriptRoot 'BrowserPinServer.cs'),(Join-Path $PSScriptRoot 'UpdateProcessLifecycle.cs'),(Join-Path $PSScriptRoot 'UpdateMaintenance.cs')))
Write-Output ('Windows-x64-Build erstellt: ' + $Destination)
