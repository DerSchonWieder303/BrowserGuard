param([switch]$LiveFirewall, [switch]$ValidateRuleStore)
$ErrorActionPreference = 'Stop'
$compiler = Join-Path $env:WINDIR 'Microsoft.NET/Framework64/v4.0.30319/csc.exe'
$testRoot = Join-Path $PSScriptRoot 'tests'
$binaries = Join-Path $testRoot 'bin'
New-Item -ItemType Directory -Force -Path $binaries | Out-Null
$common = @((Join-Path $PSScriptRoot 'Core.cs'),(Join-Path $PSScriptRoot 'FirewallBackend.cs'),(Join-Path $PSScriptRoot 'WindowsSessionGuard.cs'))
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
