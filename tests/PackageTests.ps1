param([Parameter(Mandatory = $true)][string]$Distribution)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.IO.Compression
$root = (Resolve-Path -LiteralPath $Distribution).Path
$installer = [Reflection.Assembly]::LoadFile((Join-Path $root 'BrowserGuard-Installation.exe'))
$stream = $installer.GetManifestResourceStream('payload.zip')
if ($null -eq $stream) { throw 'Installer has no embedded payload.' }
$zip = New-Object IO.Compression.ZipArchive($stream, [IO.Compression.ZipArchiveMode]::Read)
try {
    $required = @('BrowserGuard.exe','BrowserGuardService.exe','BrowserGuardUpdate.exe','BrowserGuardBridge.exe','ANLEITUNG.txt','PRUEFBERICHT.txt','ERWEITERUNG.txt',
        'extension/manifest.json','extension/background.js','extension/popup.html','extension/popup.js','extension/popup.css',
        'extension/icons/icon16.png','extension/icons/icon32.png','extension/icons/icon48.png','extension/icons/icon128.png')
    $names = @($zip.Entries | ForEach-Object { $_.FullName })
    if ($names.Count -ne $required.Count -or @($names | Sort-Object -Unique).Count -ne $required.Count) { throw 'Unexpected installer payload file count.' }
    foreach ($name in $required) {
        $entry = $zip.GetEntry($name)
        if ($null -eq $entry -or $entry.Length -eq 0) { throw "Installer payload missing: $name" }
        $content = $entry.Open()
        $hash = [Security.Cryptography.SHA256]::Create()
        try { $embeddedHash = [BitConverter]::ToString($hash.ComputeHash($content)).Replace('-', '') }
        finally { $hash.Dispose(); $content.Dispose() }
        if ($embeddedHash -ne (Get-FileHash -LiteralPath (Join-Path $root $name) -Algorithm SHA256).Hash) { throw "Installer payload differs from distribution: $name" }
    }
    $manifest = Get-Content -LiteralPath (Join-Path $root 'extension/manifest.json') -Raw | ConvertFrom-Json
    $publicKey = [Convert]::FromBase64String($manifest.key)
    $hash = [Security.Cryptography.SHA256]::Create()
    try { $hex = [BitConverter]::ToString($hash.ComputeHash($publicKey)).Replace('-', '').Substring(0,32).ToLowerInvariant() }
    finally { $hash.Dispose() }
    $extensionId = -join ($hex.ToCharArray() | ForEach-Object { [char](97 + [Convert]::ToInt32([string]$_, 16)) })
    $bridge = [Reflection.Assembly]::LoadFile((Join-Path $root 'BrowserGuardBridge.exe'))
    $info = $bridge.GetType('BrowserGuardFirewall.BrowserBridgeInfo', $true)
    if ($extensionId -ne $info.GetField('ExtensionId').GetRawConstantValue()) { throw 'Extension identity does not match the native host.' }
    if ($manifest.version -ne $installer.GetName().Version.ToString(3)) { throw 'Extension and installer versions differ.' }
    foreach ($size in @(16,32,48,128)) {
        $bytes = [IO.File]::ReadAllBytes((Join-Path $root "extension/icons/icon$size.png"))
        if ($bytes.Length -lt 24 -or $bytes[0] -ne 137 -or $bytes[1] -ne 80 -or $bytes[2] -ne 78 -or $bytes[3] -ne 71) { throw 'Extension icon is not PNG.' }
    }
    Write-Output 'PASS Installer payload: all 16 files match; extension identity, version and PNG icons verified. Installer not executed.'
} finally { $zip.Dispose(); $stream.Dispose() }
