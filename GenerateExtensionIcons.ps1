param()
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing
$source = Join-Path $PSScriptRoot 'assets/browserguard-256.png'
if (-not (Test-Path -LiteralPath $source)) { & (Join-Path $PSScriptRoot 'GenerateIcon.ps1') }
$destination = Join-Path $PSScriptRoot 'extension/icons'
New-Item -ItemType Directory -Force -Path $destination | Out-Null
$original = [Drawing.Image]::FromFile($source)
try {
    foreach ($size in @(16,32,48,128)) {
        $bitmap = New-Object Drawing.Bitmap($size, $size)
        $graphics = [Drawing.Graphics]::FromImage($bitmap)
        try {
            $graphics.InterpolationMode = [Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
            $graphics.DrawImage($original, 0, 0, $size, $size)
            $bitmap.Save((Join-Path $destination "icon$size.png"), [Drawing.Imaging.ImageFormat]::Png)
        } finally { $graphics.Dispose(); $bitmap.Dispose() }
    }
} finally { $original.Dispose() }
Write-Output 'Browser-Erweiterung: vier Symbole erzeugt.'
