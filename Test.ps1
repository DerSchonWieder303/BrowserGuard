param([switch]$LiveFirewall, [switch]$ValidateRuleStore, [switch]$LoopbackFirewall)
$ErrorActionPreference = 'Stop'
$compiler = Join-Path $env:WINDIR 'Microsoft.NET/Framework64/v4.0.30319/csc.exe'
$testRoot = Join-Path $PSScriptRoot 'tests'
$binaries = Join-Path $testRoot 'bin'
New-Item -ItemType Directory -Force -Path $binaries | Out-Null
$common = @((Join-Path $PSScriptRoot 'Core.cs'),(Join-Path $PSScriptRoot 'FirewallBackend.cs'),(Join-Path $PSScriptRoot 'WindowsSessionGuard.cs'),(Join-Path $PSScriptRoot 'ProductInfo.cs'))
$refs = @('/r:System.Core.dll','/r:System.Runtime.Serialization.dll','/r:Microsoft.CSharp.dll')
& $compiler /nologo /langversion:5 /optimize+ /platform:x64 /target:exe ('/out:'+(Join-Path $binaries 'EngineTests.exe')) @refs @common (Join-Path $PSScriptRoot 'Protocol.cs') (Join-Path $testRoot 'TestRunner.cs')
if ($LASTEXITCODE -ne 0) { throw 'Test-Build fehlgeschlagen.' }
& (Join-Path $binaries 'EngineTests.exe')
if ($LASTEXITCODE -ne 0) { throw 'Mindestens eine Verhaltensprüfung ist fehlgeschlagen.' }
& $compiler /nologo /langversion:5 /optimize+ /platform:x64 /target:exe ('/out:'+(Join-Path $binaries 'NativeRuleRegression.exe')) @refs @common (Join-Path $testRoot 'NativeRuleRegression.cs')
if ($LASTEXITCODE -ne 0) { throw 'Native-Regelprüfung konnte nicht gebaut werden.' }
if ($ValidateRuleStore) { & (Join-Path $binaries 'NativeRuleRegression.exe') --validate-store }
else { & (Join-Path $binaries 'NativeRuleRegression.exe') }
if ($LASTEXITCODE -ne 0) { throw 'Native-Regelprüfung fehlgeschlagen.' }
& $compiler /nologo /langversion:5 /optimize+ /platform:x64 /target:exe ('/out:'+(Join-Path $binaries 'WebPortalTests.exe')) @refs @common (Join-Path $PSScriptRoot 'Protocol.cs') (Join-Path $PSScriptRoot 'BrowserPinServer.cs') (Join-Path $testRoot 'WebPortalTests.cs')
if ($LASTEXITCODE -ne 0) { throw 'Browser-PIN-Tests konnten nicht gebaut werden.' }
& (Join-Path $binaries 'WebPortalTests.exe') (Join-Path $PSScriptRoot 'portal')
if ($LASTEXITCODE -ne 0) { throw 'Browser-PIN-Test fehlgeschlagen.' }
& $compiler /nologo /langversion:5 /optimize+ /platform:x64 /target:exe ('/out:'+(Join-Path $binaries 'SessionTests.exe')) @refs @common (Join-Path $PSScriptRoot 'Protocol.cs') (Join-Path $testRoot 'SessionTests.cs')
if ($LASTEXITCODE -ne 0) { throw 'Sitzungstests konnten nicht gebaut werden.' }
& (Join-Path $binaries 'SessionTests.exe')
if ($LASTEXITCODE -ne 0) { throw 'Sitzungstest fehlgeschlagen.' }
& $compiler /nologo /langversion:5 /optimize+ /platform:x64 /target:exe ('/out:'+(Join-Path $binaries 'UpdateTests.exe')) @refs (Join-Path $PSScriptRoot 'ProductInfo.cs') (Join-Path $PSScriptRoot 'GitHubUpdates.cs') (Join-Path $testRoot 'UpdateTests.cs')
if ($LASTEXITCODE -ne 0) { throw 'Update-Tests konnten nicht gebaut werden.' }
& (Join-Path $binaries 'UpdateTests.exe')
if ($LASTEXITCODE -ne 0) { throw 'Update-Test fehlgeschlagen.' }
& $compiler /nologo /langversion:5 /optimize+ /platform:x64 /target:exe ('/out:'+(Join-Path $binaries 'UpdateProcessLifecycleTests.exe')) /main:UpdateProcessLifecycleTests (Join-Path $PSScriptRoot 'UpdateProcessLifecycle.cs') (Join-Path $testRoot 'UpdateProcessLifecycleTests.cs')
if ($LASTEXITCODE -ne 0) { throw 'Prozessabschluss-Tests konnten nicht gebaut werden.' }
& (Join-Path $binaries 'UpdateProcessLifecycleTests.exe')
if ($LASTEXITCODE -ne 0) { throw 'Prozessabschluss-Test fehlgeschlagen.' }
& $compiler /nologo /langversion:5 /optimize+ /platform:x64 /target:exe ('/out:'+(Join-Path $binaries 'UpdateOrchestrationTests.exe')) /main:UpdateOrchestrationTests @refs @common (Join-Path $PSScriptRoot 'Protocol.cs') (Join-Path $PSScriptRoot 'BrowserPinServer.cs') (Join-Path $PSScriptRoot 'NativeBrowserHost.cs') (Join-Path $PSScriptRoot 'UpdateMaintenance.cs') (Join-Path $PSScriptRoot 'UpdateProcessLifecycle.cs') (Join-Path $testRoot 'UpdateOrchestrationTests.cs')
if ($LASTEXITCODE -ne 0) { throw 'Update-Ablauftests konnten nicht gebaut werden.' }
& (Join-Path $binaries 'UpdateOrchestrationTests.exe')
if ($LASTEXITCODE -ne 0) { throw 'Update-Ablauftest fehlgeschlagen.' }
& $compiler /nologo /langversion:5 /optimize+ /platform:x64 /target:exe ('/out:'+(Join-Path $binaries 'NativeHostTests.exe')) /main:NativeBrowserHostTests @refs @common (Join-Path $PSScriptRoot 'Protocol.cs') (Join-Path $PSScriptRoot 'BrowserPinServer.cs') (Join-Path $PSScriptRoot 'NativeBrowserHost.cs') (Join-Path $testRoot 'NativeBrowserHostTests.cs')
if ($LASTEXITCODE -ne 0) { throw 'Native-Bridge-Tests konnten nicht gebaut werden.' }
& (Join-Path $binaries 'NativeHostTests.exe')
if ($LASTEXITCODE -ne 0) { throw 'Native-Bridge-Test fehlgeschlagen.' }
& $compiler /nologo /langversion:5 /optimize+ /platform:x64 /target:exe ('/out:'+(Join-Path $binaries 'NativeBridgeIntegrationTests.exe')) /main:NativeBridgeIntegrationTests @refs @common (Join-Path $PSScriptRoot 'Protocol.cs') (Join-Path $PSScriptRoot 'BrowserPinServer.cs') (Join-Path $PSScriptRoot 'NativeBrowserHost.cs') (Join-Path $testRoot 'NativeBridgeIntegrationTests.cs')
if ($LASTEXITCODE -ne 0) { throw 'Native-Bridge-Integrationstest konnte nicht gebaut werden.' }
& (Join-Path $binaries 'NativeBridgeIntegrationTests.exe') (Join-Path $PSScriptRoot 'portal')
if ($LASTEXITCODE -ne 0) { throw 'Native-Bridge-Integrationstest fehlgeschlagen.' }
& node --test (Join-Path $testRoot 'extension.test.cjs')
if ($LASTEXITCODE -ne 0) { throw 'Browser-Erweiterungstest fehlgeschlagen. Node.js 18 oder neuer wird benötigt.' }
if ($LoopbackFirewall) {
    & $compiler /nologo /langversion:5 /optimize+ /platform:x64 /target:exe ('/out:'+(Join-Path $binaries 'BrowserGuardLoopbackProbe.exe')) (Join-Path $testRoot 'LoopbackProbe.cs')
    if ($LASTEXITCODE -ne 0) { throw 'Loopback-Prüfprogramm konnte nicht gebaut werden.' }
    & $compiler /nologo /langversion:5 /optimize+ /platform:x64 /target:exe ('/out:'+(Join-Path $binaries 'LoopbackFirewallTest.exe')) @refs @common (Join-Path $testRoot 'LoopbackFirewallTest.cs')
    if ($LASTEXITCODE -ne 0) { throw 'Loopback-Firewalltest konnte nicht gebaut werden.' }
    & (Join-Path $binaries 'LoopbackFirewallTest.exe') (Join-Path $binaries 'BrowserGuardLoopbackProbe.exe')
    if ($LASTEXITCODE -ne 0) { throw 'Loopback-Firewalltest fehlgeschlagen.' }
}
if ($LiveFirewall) {
    $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Der optionale Live-Test benötigt eine als Administrator gestartete PowerShell.' }
    & $compiler /nologo /optimize+ /platform:x64 /target:exe ('/out:'+(Join-Path $binaries 'BrowserGuardProbe.exe')) (Join-Path $testRoot 'NetworkProbe.cs')
    if ($LASTEXITCODE -ne 0) { throw 'Probe-Build fehlgeschlagen.' }
    & $compiler /nologo /langversion:5 /optimize+ /platform:x64 /target:exe ('/out:'+(Join-Path $binaries 'LiveFirewallTest.exe')) @refs @common (Join-Path $testRoot 'LiveFirewallTest.cs')
    if ($LASTEXITCODE -ne 0) { throw 'Live-Test-Build fehlgeschlagen.' }
    & (Join-Path $binaries 'LiveFirewallTest.exe') (Join-Path $binaries 'BrowserGuardProbe.exe')
    if ($LASTEXITCODE -ne 0) { throw 'Der Live-Test konnte nicht erfolgreich abgeschlossen werden; Ausgabe beachten.' }
}
