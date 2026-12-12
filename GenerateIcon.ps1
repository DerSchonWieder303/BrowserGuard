param([string]$OutputDirectory = (Join-Path $PSScriptRoot 'assets'))

# Geometric vector drawing only. Requires Windows and System.Drawing; no downloads.
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing
New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null
$OutputDirectory = [System.IO.Path]::GetFullPath($OutputDirectory)

function New-RoundedRectanglePath([single]$x, [single]$y, [single]$width, [single]$height, [single]$radius) {
    $path = New-Object System.Drawing.Drawing2D.GraphicsPath
    $diameter = $radius * 2
    $path.AddArc($x, $y, $diameter, $diameter, 180, 90)
    $path.AddArc($x + $width - $diameter, $y, $diameter, $diameter, 270, 90)
    $path.AddArc($x + $width - $diameter, $y + $height - $diameter, $diameter, $diameter, 0, 90)
    $path.AddArc($x, $y + $height - $diameter, $diameter, $diameter, 90, 90)
    $path.CloseFigure()
    return $path
}

function New-BrowserGuardBitmap([int]$size) {
    $bitmap = New-Object System.Drawing.Bitmap($size, $size, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $graphics = [System.Drawing.Graphics]::FromImage($bitmap)
    $graphics.Clear([System.Drawing.Color]::Transparent)
    $graphics.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
    $graphics.PixelOffsetMode = [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality
    $graphics.CompositingQuality = [System.Drawing.Drawing2D.CompositingQuality]::HighQuality
    $graphics.ScaleTransform([single]($size / 256.0), [single]($size / 256.0))
    $navy = New-Object System.Drawing.SolidBrush([System.Drawing.ColorTranslator]::FromHtml('#103D52'))
    $mint = New-Object System.Drawing.SolidBrush([System.Drawing.ColorTranslator]::FromHtml('#65E0C3'))
    $upper = New-Object System.Drawing.SolidBrush([System.Drawing.ColorTranslator]::FromHtml('#174B5F'))
    $shackle = New-Object System.Drawing.Pen([System.Drawing.ColorTranslator]::FromHtml('#65E0C3'), 17)
    $shackle.StartCap = [System.Drawing.Drawing2D.LineCap]::Round
    $shackle.EndCap = [System.Drawing.Drawing2D.LineCap]::Round
    $shield = New-Object System.Drawing.Drawing2D.GraphicsPath
    $shield.StartFigure()
    $shield.AddLine(128, 12, 228, 48)
    $shield.AddLine(228, 48, 216, 145)
    $shield.AddBezier(216, 145, 210, 192, 173, 226, 128, 246)
    $shield.AddBezier(128, 246, 83, 226, 46, 192, 40, 145)
    $shield.AddLine(40, 145, 28, 48)
    $shield.CloseFigure()
    $graphics.FillPath($navy, $shield)
    # A quiet upper facet remains readable against light and dark taskbars.
    $facet = New-Object System.Drawing.Drawing2D.GraphicsPath
    $facet.AddPolygon([System.Drawing.PointF[]]@((New-Object System.Drawing.PointF(128, 12)), (New-Object System.Drawing.PointF(228, 48)), (New-Object System.Drawing.PointF(218, 129)), (New-Object System.Drawing.PointF(128, 163))))
    $graphics.FillPath($upper, $facet)
    $graphics.DrawArc($shackle, 92, 68, 72, 76, 180, 180)
    $graphics.DrawLine($shackle, 92, 106, 92, 128)
    $graphics.DrawLine($shackle, 164, 106, 164, 128)
    $lockBody = New-RoundedRectanglePath 76 117 104 78 14
    $graphics.FillPath($mint, $lockBody)
    $graphics.FillEllipse($navy, 119, 140, 18, 18)
    $keyStem = New-RoundedRectanglePath 124 151 8 20 3
    $graphics.FillPath($navy, $keyStem)
    $graphics.Dispose()
    $shield.Dispose(); $facet.Dispose(); $lockBody.Dispose(); $keyStem.Dispose()
    $navy.Dispose(); $mint.Dispose(); $upper.Dispose(); $shackle.Dispose()
    return $bitmap
}

function Get-DibIconBytes([System.Drawing.Bitmap]$bitmap) {
    # 32-bit BGRA + classic AND mask for small Windows icon resources.
    $size = $bitmap.Width
    $maskStride = [int]([Math]::Ceiling($size / 32.0) * 4)
    $buffer = New-Object System.IO.MemoryStream
    $writer = New-Object System.IO.BinaryWriter($buffer)
    $writer.Write([int]40); $writer.Write([int]$size); $writer.Write([int]($size * 2))
    $writer.Write([uint16]1); $writer.Write([uint16]32); $writer.Write([uint32]0)
    $writer.Write([uint32]($size * $size * 4 + $maskStride * $size))
    $writer.Write([int]0); $writer.Write([int]0); $writer.Write([uint32]0); $writer.Write([uint32]0)
    $rectangle = New-Object System.Drawing.Rectangle(0, 0, $size, $size)
    $bits = $bitmap.LockBits($rectangle, [System.Drawing.Imaging.ImageLockMode]::ReadOnly, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
    try {
        $row = New-Object byte[] ($size * 4)
        for ($y = $size - 1; $y -ge 0; $y--) {
            [System.Runtime.InteropServices.Marshal]::Copy([IntPtr]::Add($bits.Scan0, $y * $bits.Stride), $row, 0, $row.Length)
            $writer.Write($row)
        }
        for ($y = $size - 1; $y -ge 0; $y--) {
            $mask = New-Object byte[] $maskStride
            [System.Runtime.InteropServices.Marshal]::Copy([IntPtr]::Add($bits.Scan0, $y * $bits.Stride), $row, 0, $row.Length)
            for ($x = 0; $x -lt $size; $x++) {
                $maskIndex = [int][Math]::Floor($x / 8.0)
                if ($row[$x * 4 + 3] -eq 0) { $mask[$maskIndex] = $mask[$maskIndex] -bor (128 -shr ($x % 8)) }
            }
            $writer.Write($mask)
        }
    } finally { $bitmap.UnlockBits($bits) }
    $writer.Flush()
    $result = $buffer.ToArray()
    $writer.Dispose(); $buffer.Dispose()
    return ,$result
}

$sizes = @(16, 24, 32, 48, 64, 128, 256)
$entries = New-Object System.Collections.Generic.List[object]
foreach ($size in $sizes) {
    $bitmap = New-BrowserGuardBitmap $size
    try {
        $pngPath = Join-Path $OutputDirectory ('browserguard-' + $size + '.png')
        $bitmap.Save($pngPath, [System.Drawing.Imaging.ImageFormat]::Png)
        $bytes = Get-DibIconBytes $bitmap
        $entries.Add([PSCustomObject]@{ Size = $size; Data = $bytes })
    } finally { $bitmap.Dispose() }
}

$iconPath = Join-Path $OutputDirectory 'browserguard.ico'
$stream = [System.IO.File]::Create($iconPath)
$icon = New-Object System.IO.BinaryWriter($stream)
try {
    $icon.Write([uint16]0); $icon.Write([uint16]1); $icon.Write([uint16]$entries.Count)
    $offset = 6 + 16 * $entries.Count
    foreach ($entry in $entries) {
        $dimension = if ($entry.Size -eq 256) { 0 } else { $entry.Size }
        $icon.Write([byte]$dimension); $icon.Write([byte]$dimension); $icon.Write([byte]0); $icon.Write([byte]0)
        $icon.Write([uint16]1); $icon.Write([uint16]32)
        $icon.Write([uint32]$entry.Data.Length); $icon.Write([uint32]$offset)
        $offset += $entry.Data.Length
    }
    foreach ($entry in $entries) { $icon.Write([byte[]]$entry.Data) }
} finally { $icon.Dispose(); $stream.Dispose() }

Copy-Item -LiteralPath (Join-Path $OutputDirectory 'browserguard-32.png') -Destination (Join-Path $OutputDirectory 'favicon.png') -Force
$validationIcon = New-Object System.Drawing.Icon($iconPath, 32, 32)
try { Write-Output ('Created ' + $iconPath + ' · ' + $entries.Count + ' resolutions · System.Drawing.Icon loaded ' + $validationIcon.Width + 'x' + $validationIcon.Height) }
finally { $validationIcon.Dispose() }
