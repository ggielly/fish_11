# Generates the switchbar padlock icons used by fish_11.mrc.
#
#   .\scripts\generate-icons.ps1
#
# Output: assets/icons/fish11-lock.ico and fish11-unlock.ico
[CmdletBinding()]
param(
    [string]$OutDir = (Join-Path $PSScriptRoot '..\assets\icons')
)

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

function New-LockIcon {
    param(
        [string]$Path,
        [switch]$Open
    )

    $bmp = New-Object System.Drawing.Bitmap 32, 32
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
    $g.Clear([System.Drawing.Color]::Transparent)

    $gold = New-Object System.Drawing.SolidBrush ([System.Drawing.Color]::FromArgb(255, 230, 180, 40))
    $outline = New-Object System.Drawing.Pen ([System.Drawing.Color]::FromArgb(255, 120, 80, 0)), 1
    $shackle = New-Object System.Drawing.Pen ([System.Drawing.Color]::FromArgb(255, 90, 90, 90)), 3

    # Shackle: a half circle above the body. The open variant is shifted right
    # so that the padlock reads as unlocked.
    if ($Open) {
        $g.DrawArc($shackle, 15, 3, 12, 16, 180, 150)
    }
    else {
        $g.DrawArc($shackle, 10, 3, 12, 16, 180, 180)
    }

    # Body
    $g.FillRectangle($gold, 8, 14, 16, 14)
    $g.DrawRectangle($outline, 8, 14, 16, 14)

    # Keyhole
    $g.FillEllipse([System.Drawing.Brushes]::Black, 14, 18, 4, 4)
    $g.FillRectangle([System.Drawing.Brushes]::Black, 15, 21, 2, 4)

    $g.Dispose()
    $handle = $bmp.GetHicon()
    $icon = [System.Drawing.Icon]::FromHandle($handle)
    $stream = [System.IO.File]::Create($Path)
    try {
        $icon.Save($stream)
    }
    finally {
        $stream.Close()
        $icon.Dispose()
    }

    # 16x16 PNG for the mIRC toolbar button.
    $small = New-Object System.Drawing.Bitmap $bmp, 16, 16
    try {
        $small.Save([System.IO.Path]::ChangeExtension($Path, 'png'), [System.Drawing.Imaging.ImageFormat]::Png)
    }
    finally {
        $small.Dispose()
        $bmp.Dispose()
    }
}

New-LockIcon -Path (Join-Path $OutDir 'fish11-lock.ico')
New-LockIcon -Path (Join-Path $OutDir 'fish11-unlock.ico') -Open
Write-Host "icons written to $OutDir"
