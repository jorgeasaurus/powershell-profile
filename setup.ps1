#Requires -Version 5.1

<#
.SYNOPSIS
    Complete PowerShell environment setup for Windows and macOS.

.DESCRIPTION
    Comprehensive setup script that:
    - Bootstraps to PowerShell 7 (Windows: auto-installs if needed)
    - Installs PowerShell profile and local Oh My Posh theme (starbase.omp.json)
    - Installs Oh My Posh prompt engine
    - Installs CaskaydiaCove Nerd Font
    - Installs Terminal-Icons
    - Windows only: Windows Terminal configuration
    - macOS: Homebrew-based installations

.PARAMETER NoElevate
    Don't attempt to self-elevate on Windows (will fail if not admin).

.EXAMPLE
    git clone https://github.com/jorgeasaurus/powershell-profile.git
    cd powershell-profile
    .\setup.ps1

.EXAMPLE
    .\setup.ps1 -Verbose

.NOTES
    Author: jorgeasaurus
    Repository: https://github.com/jorgeasaurus/powershell-profile
    Supports: Windows (PowerShell 5.1+), macOS (PowerShell 7+)
#>

[CmdletBinding()]
param(
    [switch]$NoElevate
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$reranInWindowsTerminal = $env:WINDOWSTERMINAL_RERAN -eq '1'

$isWindowsPlatform = if ($null -ne (Get-Variable -Name IsWindows -ErrorAction SilentlyContinue)) {
    [bool]$IsWindows
} else {
    $PSVersionTable.PSEdition -ne 'Core'
}
$isMacOSPlatform = if ($null -ne (Get-Variable -Name IsMacOS -ErrorAction SilentlyContinue)) {
    [bool]$IsMacOS
} else {
    $false
}

# ============================================================================
# Helper Functions
# ============================================================================

function Format-ProcessArgument {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string]$Argument
    )

    if ($Argument -eq '') {
        return '""'
    }

    if ($Argument -notmatch '[\s"]') {
        return $Argument
    }

    $escaped = $Argument -replace '(\\*)"', '$1$1\"'
    $escaped = $escaped -replace '(\\+)$', '$1$1'
    return '"' + $escaped + '"'
}

function Get-RelaunchArgumentList {
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [Parameter(Mandatory)]
        [string]$ScriptPath,

        [object[]]$ExtraArguments
    )

    $argsList = [System.Collections.Generic.List[string]]::new()
    $argsList.Add('-NoProfile')
    $argsList.Add('-ExecutionPolicy')
    $argsList.Add('Bypass')
    $argsList.Add('-File')
    $argsList.Add((Format-ProcessArgument -Argument $ScriptPath))

    if ($VerbosePreference -eq 'Continue') {
        $argsList.Add('-Verbose')
    }

    foreach ($arg in $ExtraArguments) {
        if ($null -ne $arg) {
            $argsList.Add((Format-ProcessArgument -Argument ([string]$arg)))
        }
    }

    return $argsList.ToArray()
}

function Test-CaskaydiaCoveFontInstalled {
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    $fontNamePatterns = @(
        '*CaskaydiaCove NF*',
        '*CaskaydiaCove Nerd Font*',
        '*Caskaydia Cove*Nerd*'
    )

    $registryPaths = @(
        'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Fonts',
        'HKCU:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Fonts'
    )

    foreach ($regPath in $registryPaths) {
        if (-not (Test-Path -LiteralPath $regPath)) {
            continue
        }

        try {
            $item = Get-ItemProperty -LiteralPath $regPath -ErrorAction Stop
            foreach ($prop in $item.PSObject.Properties) {
                if ($prop.Name -like 'PS*') {
                    continue
                }

                $propName = [string]$prop.Name
                $propValue = [string]$prop.Value
                foreach ($pattern in $fontNamePatterns) {
                    if ($propName -like $pattern -or $propValue -like '*CaskaydiaCove*') {
                        return $true
                    }
                }
            }
        } catch {
            Write-Verbose "Unable to query font registry key '$regPath': $($_.Exception.Message)"
        }
    }

    $fontDirs = @()
    if ($env:WINDIR) {
        $fontDirs += (Join-Path -Path $env:WINDIR -ChildPath 'Fonts')
    } else {
        $fontDirs += 'C:\Windows\Fonts'
    }
    if ($env:LOCALAPPDATA) {
        $fontDirs += (Join-Path -Path $env:LOCALAPPDATA -ChildPath 'Microsoft\Windows\Fonts')
    }

    foreach ($dir in $fontDirs) {
        if (-not (Test-Path -LiteralPath $dir)) {
            continue
        }

        $match = Get-ChildItem -LiteralPath $dir -File -ErrorAction SilentlyContinue |
            Where-Object {
                $_.Extension -in @('.ttf', '.otf') -and (
                    $_.Name -like '*CaskaydiaCove*Nerd*' -or
                    $_.Name -like '*CaskaydiaCove*NF*' -or
                    $_.Name -like '*Caskaydia Cove*Nerd*'
                )
            } |
            Select-Object -First 1

        if ($match) {
            return $true
        }
    }

    return $false
}

# ============================================================================
# Self-Elevation (Windows Only)
# ============================================================================

if ($isWindowsPlatform) {
    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

    if (-not $isAdmin -and -not $NoElevate) {
        $scriptPath = $MyInvocation.MyCommand.Path
        if (-not $scriptPath -or -not (Test-Path -LiteralPath $scriptPath -PathType Leaf)) {
            Write-Error "Administrator privileges are required, and self-elevation requires running setup.ps1 from a local file. Download setup.ps1, inspect it, and run '.\setup.ps1' in an elevated PowerShell session."
            exit 1
        }

        Write-Host "Administrator privileges required. Relaunching as administrator..." -ForegroundColor Yellow

        try {
            $shell = if ($PSVersionTable.PSEdition -eq 'Core') { 'pwsh' } else { 'powershell' }
            $relaunchArgs = Get-RelaunchArgumentList -ScriptPath $scriptPath -ExtraArguments $MyInvocation.UnboundArguments
            Start-Process -FilePath $shell -ArgumentList ($relaunchArgs -join ' ') -Verb RunAs
            exit
        } catch {
            Write-Error "Failed to elevate privileges. Please run as administrator manually."
            exit 1
        }
    }

    if (-not $isAdmin) {
        Write-Error "Administrator privileges required. Run as administrator or omit -NoElevate flag."
        exit 1
    }
}

# ============================================================================
# Bootstrap to PowerShell 7 (Windows Only)
# ============================================================================

if ($isWindowsPlatform -and $PSVersionTable.PSVersion.Major -lt 7) {
    Write-Host "PowerShell 7 required. Installing..." -ForegroundColor Cyan

    if (-not (Get-Command pwsh -ErrorAction SilentlyContinue)) {
        $installedViaMsi = $false

        if (-not (Get-Command winget -ErrorAction SilentlyContinue)) {
            Write-Host "Installing WinGet..." -ForegroundColor Yellow

            try {
                Add-AppxPackage -RegisterByFamilyName -MainPackage Microsoft.DesktopAppInstaller_8wekyb3d8bbwe -ErrorAction Stop
                $env:PATH = [Environment]::GetEnvironmentVariable('PATH', 'Machine') + ';' + [Environment]::GetEnvironmentVariable('PATH', 'User')

                if (-not (Get-Command winget -ErrorAction SilentlyContinue)) {
                    throw "WinGet registration failed"
                }
                Write-Host "[OK] WinGet installed via App Installer" -ForegroundColor Green
            } catch {
                Write-Verbose "App Installer registration failed, trying direct MSI installation for PowerShell 7..."

                $tempDir = $null
                try {
                    Write-Host "Downloading PowerShell 7 MSI..." -ForegroundColor Yellow
                    $tempDir = Join-Path -Path $env:TEMP -ChildPath ("pwsh-install-{0}" -f [guid]::NewGuid().ToString('N'))
                    New-Item -ItemType Directory -Path $tempDir -Force | Out-Null

                    $psRelease = Invoke-RestMethod -Uri 'https://api.github.com/repos/PowerShell/PowerShell/releases/latest' -TimeoutSec 30 -UseBasicParsing
                    $msiAsset = $psRelease.assets | Where-Object { $_.name -like '*win-x64.msi' } | Select-Object -First 1

                    if (-not $msiAsset) {
                        throw "Could not find PowerShell MSI in latest release"
                    }

                    $msiPath = Join-Path -Path $tempDir -ChildPath 'PowerShell-7-win-x64.msi'
                    Write-Verbose "Downloading from: $($msiAsset.browser_download_url)"
                    Invoke-WebRequest -Uri $msiAsset.browser_download_url -OutFile $msiPath -TimeoutSec 120 -UseBasicParsing

                    Write-Host "Installing PowerShell 7..." -ForegroundColor Cyan
                    $msiArgs = @(
                        '/i', (Format-ProcessArgument -Argument $msiPath),
                        '/qn',
                        '/norestart',
                        'ADD_EXPLORER_CONTEXT_MENU_OPENPOWERSHELL=1',
                        'ADD_FILE_CONTEXT_MENU_RUNPOWERSHELL=1',
                        'ENABLE_PSREMOTING=1',
                        'REGISTER_MANIFEST=1',
                        'USE_MU=1',
                        'ENABLE_MU=1'
                    )
                    $msiProcess = Start-Process msiexec.exe -ArgumentList $msiArgs -Wait -NoNewWindow -PassThru

                    if ($msiProcess.ExitCode -ne 0) {
                        throw "MSI installation failed with exit code: $($msiProcess.ExitCode)"
                    }

                    # Refresh PATH
                    $env:PATH = [Environment]::GetEnvironmentVariable('PATH', 'Machine') + ';' + [Environment]::GetEnvironmentVariable('PATH', 'User')

                    if (-not (Get-Command pwsh -ErrorAction SilentlyContinue)) {
                        throw "PowerShell 7 installation succeeded but command not found. Reboot may be required."
                    }

                    $installedViaMsi = $true
                    Write-Host "[OK] PowerShell 7 installed via MSI" -ForegroundColor Green
                } catch {
                    Write-Verbose "Direct MSI installation failed: $($_.Exception.Message)"

                    $installScriptPath = $null
                    try {
                        Write-Host "Trying Microsoft's official PowerShell installer..." -ForegroundColor Yellow
                        $installScriptPath = Join-Path -Path $env:TEMP -ChildPath ("install-powershell-{0}.ps1" -f [guid]::NewGuid().ToString('N'))
                        Invoke-WebRequest -Uri 'https://aka.ms/install-powershell.ps1' -OutFile $installScriptPath -TimeoutSec 60 -UseBasicParsing
                        & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $installScriptPath -UseMSI -Quiet

                        # Refresh PATH
                        $env:PATH = [Environment]::GetEnvironmentVariable('PATH', 'Machine') + ';' + [Environment]::GetEnvironmentVariable('PATH', 'User')

                        if (-not (Get-Command pwsh -ErrorAction SilentlyContinue)) {
                            throw "Microsoft installer completed but PowerShell 7 command not found"
                        }

                        $installedViaMsi = $true
                        Write-Host "[OK] PowerShell 7 installed via Microsoft installer" -ForegroundColor Green
                    } catch {
                        Write-Host ""
                        Write-Host "PowerShell 7 installation failed. Manual installation required:" -ForegroundColor Red
                        Write-Host "  1. Download: https://github.com/PowerShell/PowerShell/releases/latest" -ForegroundColor Yellow
                        Write-Host "  2. Install the win-x64.msi package" -ForegroundColor Yellow
                        Write-Host "  3. Rerun this script in PowerShell 7" -ForegroundColor Yellow
                        Write-Host ""
                        Write-Verbose "Error details: $($_.Exception.Message)"
                        exit 1
                    } finally {
                        if ($installScriptPath -and (Test-Path -LiteralPath $installScriptPath)) {
                            Remove-Item -LiteralPath $installScriptPath -Force -ErrorAction SilentlyContinue
                        }
                    }
                } finally {
                    if ($tempDir -and (Test-Path -LiteralPath $tempDir)) {
                        Remove-Item -LiteralPath $tempDir -Recurse -Force -ErrorAction SilentlyContinue
                    }
                }
            }
        }

        if (-not $installedViaMsi -and (Get-Command winget -ErrorAction SilentlyContinue)) {
            Write-Host "Installing PowerShell 7..." -ForegroundColor Cyan
            winget install -e --id Microsoft.PowerShell --accept-package-agreements --accept-source-agreements --silent --source winget

            # Refresh PATH
            $env:PATH = [Environment]::GetEnvironmentVariable('PATH', 'Machine') + ';' + [Environment]::GetEnvironmentVariable('PATH', 'User')

            if (-not (Get-Command pwsh -ErrorAction SilentlyContinue)) {
                Write-Error "PowerShell 7 installation via WinGet failed. Please install manually."
                exit 1
            }
            Write-Host "[OK] PowerShell 7 installed via WinGet" -ForegroundColor Green
        }
    }

    # Relaunch in PowerShell 7
    $scriptPath = $MyInvocation.MyCommand.Path

    if ($scriptPath -and (Test-Path -LiteralPath $scriptPath -PathType Leaf)) {
        Write-Host "Relaunching in PowerShell 7..." -ForegroundColor Green
        $pwshArgs = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $scriptPath)
        if ($VerbosePreference -eq 'Continue') {
            $pwshArgs += '-Verbose'
        }
        if ($MyInvocation.UnboundArguments) {
            $pwshArgs += $MyInvocation.UnboundArguments
        }
        & pwsh @pwshArgs
        exit $LASTEXITCODE
    } else {
        Write-Host "[OK] PowerShell 7 is installed. Because setup was not run from a local script file, open PowerShell 7 (pwsh) and run setup.ps1 locally to finish setup." -ForegroundColor Yellow
        exit 0
    }
}

# ============================================================================
# PowerShell 7+ Execution Starts Here
# ============================================================================

Write-Host "`n========================================" -ForegroundColor Cyan
Write-Host "  PowerShell Environment Setup" -ForegroundColor Cyan
Write-Host "========================================`n" -ForegroundColor Cyan

# Match WinPSSetup: ensure process-level execution policy is relaxed for installs
try {
    Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
} catch {
    Write-Verbose "Execution policy change failed: $($_.Exception.Message)"
}

# ============================================================================
# Windows Prerequisites
# ============================================================================

if ($isWindowsPlatform) {
    Write-Verbose "Checking NuGet provider..."
    $nuget = Get-PackageProvider -Name NuGet -ErrorAction SilentlyContinue
    if (-not $nuget -or $nuget.Version -lt [version]'2.8.5.201') {
        Write-Verbose "Installing NuGet provider..."
        Install-PackageProvider -Name NuGet -MinimumVersion 2.8.5.201 -Force -Scope CurrentUser | Out-Null
        Write-Host "[OK] NuGet provider installed" -ForegroundColor Green
    }

    Write-Verbose "Configuring PSGallery..."
    if ((Get-PSRepository -Name PSGallery).InstallationPolicy -ne 'Trusted') {
        Set-PSRepository -Name PSGallery -InstallationPolicy Trusted
        Write-Host "[OK] PSGallery trusted" -ForegroundColor Green
    }
}

# ============================================================================
# Install Profile
# ============================================================================

Write-Verbose "Installing PowerShell profile..."

$profileDir = Split-Path -Parent $PROFILE
if (-not (Test-Path -LiteralPath $profileDir)) {
    New-Item -Path $profileDir -ItemType Directory -Force | Out-Null
}

$localProfilePath = if ($PSScriptRoot) { Join-Path -Path $PSScriptRoot -ChildPath 'Microsoft.PowerShell_profile.ps1' } else { $null }
if ($localProfilePath -and (Test-Path -LiteralPath $localProfilePath -PathType Leaf)) {
    Copy-Item -LiteralPath $localProfilePath -Destination $PROFILE -Force
    Write-Host "[OK] Profile installed from local checkout" -ForegroundColor Green
} else {
    $tempProfilePath = $null
    try {
        $tempProfilePath = [System.IO.Path]::GetTempFileName()
        Invoke-WebRequest -Uri 'https://raw.githubusercontent.com/jorgeasaurus/powershell-profile/main/Microsoft.PowerShell_profile.ps1' -OutFile $tempProfilePath -TimeoutSec 30
        $profileContent = Get-Content -LiteralPath $tempProfilePath -Raw -Encoding UTF8
        if ([string]::IsNullOrWhiteSpace($profileContent)) {
            throw "Downloaded profile is empty."
        }
        $parseTokens = $null
        $parseErrors = $null
        $null = [System.Management.Automation.Language.Parser]::ParseInput($profileContent, [ref]$parseTokens, [ref]$parseErrors)
        if ($parseErrors -and $parseErrors.Count -gt 0) {
            throw "Downloaded profile has PowerShell syntax errors: $(($parseErrors | ForEach-Object { $_.Message }) -join '; ')"
        }
        Copy-Item -LiteralPath $tempProfilePath -Destination $PROFILE -Force
        Write-Host "[OK] Profile installed" -ForegroundColor Green
    } catch {
        throw "Failed to install profile: $_"
    } finally {
        if ($tempProfilePath -and (Test-Path -LiteralPath $tempProfilePath)) {
            Remove-Item -LiteralPath $tempProfilePath -Force -ErrorAction SilentlyContinue
        }
    }
}

# ============================================================================
# Install Oh My Posh Theme (starbase.omp.json)
# ============================================================================

Write-Verbose "Installing Oh My Posh theme (starbase.omp.json)..."

$themeDir = [IO.Path]::Combine($HOME, '.config', 'oh-my-posh')
$themeDestPath = [IO.Path]::Combine($themeDir, 'starbase.omp.json')
if (-not (Test-Path -LiteralPath $themeDir)) {
    New-Item -Path $themeDir -ItemType Directory -Force | Out-Null
}

$localThemePath = if ($PSScriptRoot) { Join-Path -Path $PSScriptRoot -ChildPath 'starbase.omp.json' } else { $null }
if ($localThemePath -and (Test-Path -LiteralPath $localThemePath -PathType Leaf)) {
    Copy-Item -LiteralPath $localThemePath -Destination $themeDestPath -Force
    Write-Host "[OK] Oh My Posh theme installed locally ($themeDestPath)" -ForegroundColor Green
} else {
    $tempThemePath = $null
    try {
        $tempThemePath = [System.IO.Path]::GetTempFileName()
        Invoke-WebRequest -Uri 'https://raw.githubusercontent.com/jorgeasaurus/powershell-profile/main/starbase.omp.json' -OutFile $tempThemePath -TimeoutSec 30
        $null = Get-Content -LiteralPath $tempThemePath -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
        Copy-Item -LiteralPath $tempThemePath -Destination $themeDestPath -Force
        Write-Host "[OK] Oh My Posh theme installed ($themeDestPath)" -ForegroundColor Green
    } catch {
        Write-Warning "Failed to install local Oh My Posh theme (starbase.omp.json): $_"
    } finally {
        if ($tempThemePath -and (Test-Path -LiteralPath $tempThemePath)) {
            Remove-Item -LiteralPath $tempThemePath -Force -ErrorAction SilentlyContinue
        }
    }
}

# ============================================================================
# Install Oh My Posh
# ============================================================================

if ($isWindowsPlatform) {
    if (-not (Get-Command oh-my-posh -ErrorAction SilentlyContinue)) {
        if (Get-Command winget -ErrorAction SilentlyContinue) {
            Write-Verbose "Installing Oh My Posh..."
            winget install -e --id JanDeDobbeleer.OhMyPosh --accept-package-agreements --accept-source-agreements --silent | Out-Null
            if ($LASTEXITCODE -eq 0) {
                Write-Host "[OK] Oh My Posh installed" -ForegroundColor Green
            } else {
                Write-Warning "Oh My Posh installation via WinGet exited with code $LASTEXITCODE. Install manually: https://ohmyposh.dev/docs/installation/windows"
            }
        } else {
            Write-Warning "WinGet is not available; skipping Oh My Posh installation. Install manually: https://ohmyposh.dev/docs/installation/windows"
        }
    }
} elseif ($isMacOSPlatform) {
    if (-not (Get-Command oh-my-posh -ErrorAction SilentlyContinue)) {
        if (Get-Command brew -ErrorAction SilentlyContinue) {
            Write-Verbose "Installing Oh My Posh..."
            brew install oh-my-posh 2>&1 | Out-Null
            Write-Host "[OK] Oh My Posh installed" -ForegroundColor Green
        } else {
            Write-Warning "Homebrew is not available; skipping Oh My Posh installation."
        }
    }
}

# ============================================================================
# Install Nerd Font
# ============================================================================

if ($isWindowsPlatform) {
    $fontInstalled = Test-CaskaydiaCoveFontInstalled

    if (-not $fontInstalled) {
        Write-Verbose "Installing CaskaydiaCove Nerd Font..."

        $fontTempId = [guid]::NewGuid().ToString('N')
        $zipPath = Join-Path -Path $env:TEMP -ChildPath "CascadiaCode-$fontTempId.zip"
        $extractPath = Join-Path -Path $env:TEMP -ChildPath "CascadiaCode-$fontTempId"

        try {
            Invoke-WebRequest -Uri 'https://github.com/ryanoasis/nerd-fonts/releases/download/v3.2.1/CascadiaCode.zip' -OutFile $zipPath -TimeoutSec 120
            Expand-Archive -Path $zipPath -DestinationPath $extractPath -Force

            $shellFonts = (New-Object -ComObject Shell.Application).Namespace(0x14)
            $systemFontsDir = if ($env:WINDIR) { Join-Path -Path $env:WINDIR -ChildPath 'Fonts' } else { 'C:\Windows\Fonts' }
            $userFontsDir = if ($env:LOCALAPPDATA) { Join-Path -Path $env:LOCALAPPDATA -ChildPath 'Microsoft\Windows\Fonts' } else { $null }

            Get-ChildItem -Path $extractPath -Filter '*.ttf' -Recurse | ForEach-Object {
                $inSystemFonts = Test-Path -LiteralPath (Join-Path -Path $systemFontsDir -ChildPath $_.Name)
                $inUserFonts = $userFontsDir -and (Test-Path -LiteralPath (Join-Path -Path $userFontsDir -ChildPath $_.Name))
                if (-not $inSystemFonts -and -not $inUserFonts) {
                    $shellFonts.CopyHere($_.FullName, 0x10)
                }
            }

            Write-Host "[OK] CaskaydiaCove Nerd Font installed" -ForegroundColor Green
        } finally {
            if (Test-Path -LiteralPath $extractPath) {
                Remove-Item -LiteralPath $extractPath -Recurse -Force -ErrorAction SilentlyContinue
            }
            if (Test-Path -LiteralPath $zipPath) {
                Remove-Item -LiteralPath $zipPath -Force -ErrorAction SilentlyContinue
            }
        }
    }
} elseif ($isMacOSPlatform) {
    $macFontDir = Join-Path -Path $HOME -ChildPath 'Library/Fonts'
    $macFontInstalled = (Test-Path -LiteralPath $macFontDir) -and [bool](
        Get-ChildItem -LiteralPath $macFontDir -Filter 'CaskaydiaCove*' -File -ErrorAction SilentlyContinue | Select-Object -First 1
    )
    if (-not $macFontInstalled) {
        if (Get-Command brew -ErrorAction SilentlyContinue) {
            Write-Verbose "Installing CaskaydiaCove Nerd Font..."
            brew install --cask font-cascadia-code-nf 2>&1 | Out-Null
            Write-Host "[OK] CaskaydiaCove Nerd Font installed" -ForegroundColor Green
        } else {
            Write-Warning "Homebrew is not available; skipping CaskaydiaCove Nerd Font installation."
        }
    }
}

# ============================================================================
# Install Core Modules
# ============================================================================

if (-not (Get-Module -ListAvailable -Name Terminal-Icons)) {
    Write-Verbose "Installing Terminal-Icons..."
    Install-Module -Name Terminal-Icons -Scope CurrentUser -Force -AllowClobber -Repository PSGallery
    Write-Host "[OK] Terminal-Icons installed" -ForegroundColor Green
}

# ============================================================================
# Windows Terminal Install/Configure/Relaunch (Windows Only)
# ============================================================================

if ($isWindowsPlatform) {
    Write-Verbose "Ensuring Windows Terminal is installed..."

    $wtExecutable = (Get-Command wt -ErrorAction SilentlyContinue).Source

    if (-not $wtExecutable) {
        if (Get-Command winget -ErrorAction SilentlyContinue) {
            try {
                winget install -e --id Microsoft.WindowsTerminal --accept-package-agreements --accept-source-agreements --silent --disable-interactivity --source winget 2>&1 | Out-Null
                $wtExecutable = (Get-Command wt -ErrorAction SilentlyContinue).Source
                if ($wtExecutable) {
                    Write-Host "[OK] Windows Terminal installed" -ForegroundColor Green
                }
            } catch {
                Write-Verbose "Windows Terminal installation skipped: $_"
            }
        } else {
            Write-Verbose "WinGet is not available; skipping Windows Terminal installation"
        }
    }

    if (-not $wtExecutable -and $env:LOCALAPPDATA) {
        $fallbackWt = Join-Path -Path $env:LOCALAPPDATA -ChildPath 'Microsoft\WindowsApps\wt.exe'
        if (Test-Path -LiteralPath $fallbackWt) {
            $wtExecutable = $fallbackWt
        }
    }

    if ($wtExecutable) {
        Write-Verbose "Configuring Windows Terminal..."

        $wtSettingsPath = Join-Path -Path $env:LOCALAPPDATA -ChildPath 'Packages\Microsoft.WindowsTerminal_8wekyb3d8bbwe\LocalState\settings.json'

        if (Test-Path -LiteralPath $wtSettingsPath) {
            try {
                $backupPath = "$wtSettingsPath.backup_$(Get-Date -Format 'yyyyMMdd_HHmmss')"
                Copy-Item -LiteralPath $wtSettingsPath -Destination $backupPath -Force
                Write-Verbose "Settings backed up to: $backupPath"

                $settings = Get-Content -LiteralPath $wtSettingsPath -Raw | ConvertFrom-Json

                $pwshProfile = $settings.profiles.list | Where-Object {
                    $_.name -eq 'PowerShell' -and $_.source -eq 'Windows.Terminal.PowershellCore'
                }

                if ($pwshProfile) {
                    $settings.defaultProfile = $pwshProfile.guid

                    if (-not $settings.profiles.defaults) {
                        $settings.profiles | Add-Member -NotePropertyName 'defaults' -NotePropertyValue ([PSCustomObject]@{}) -Force
                    }
                    if (-not $settings.profiles.defaults.font) {
                        $settings.profiles.defaults | Add-Member -NotePropertyName 'font' -NotePropertyValue ([PSCustomObject]@{}) -Force
                    }

                    $settings.profiles.defaults.font | Add-Member -NotePropertyName 'face' -NotePropertyValue 'CaskaydiaCove Nerd Font Mono' -Force
                    $settings.profiles.defaults | Add-Member -NotePropertyName 'opacity' -NotePropertyValue 87 -Force
                    $settings.profiles.defaults | Add-Member -NotePropertyName 'useAcrylic' -NotePropertyValue $true -Force
                    $settings | Add-Member -NotePropertyName 'initialCols' -NotePropertyValue 150 -Force

                    $settings | ConvertTo-Json -Depth 100 | Set-Content -LiteralPath $wtSettingsPath -Encoding UTF8

                    Write-Host "[OK] Windows Terminal configured (PowerShell 7 default)" -ForegroundColor Green
                } else {
                    Write-Verbose "PowerShell Core profile not found in Windows Terminal"
                }
            } catch {
                Write-Verbose "Windows Terminal configuration skipped: $_"
            }
        } else {
            Write-Verbose "Windows Terminal settings not found yet (launch once to generate settings.json)"
        }

        if (-not $reranInWindowsTerminal -and -not $env:WT_SESSION) {
            $scriptPath = $MyInvocation.MyCommand.Path
            if ($scriptPath -and (Test-Path -LiteralPath $scriptPath -PathType Leaf)) {
                try {
                    $wtArgs = @('pwsh') + (Get-RelaunchArgumentList -ScriptPath $scriptPath -ExtraArguments $MyInvocation.UnboundArguments)
                    $wtArgumentList = $wtArgs -join ' '
                    Write-Host "Relaunching this script inside Windows Terminal..." -ForegroundColor Yellow
                    Start-Process -FilePath $wtExecutable -ArgumentList $wtArgumentList -Environment @{ 'WINDOWSTERMINAL_RERAN' = '1' }
                    exit
                } catch {
                    Write-Verbose "Windows Terminal relaunch skipped: $_"
                }
            } else {
                Write-Verbose "Windows Terminal relaunch skipped (not running from a local script file)"
            }
        }
    } else {
        Write-Verbose "Windows Terminal not available; skipping configuration"
    }
}

# ============================================================================
# Completion
# ============================================================================

Write-Host "`n========================================" -ForegroundColor Cyan
Write-Host "  Setup Complete!" -ForegroundColor Green
Write-Host "========================================" -ForegroundColor Cyan

if ($isWindowsPlatform) {
    Write-Host "`n  -> Close and reopen Windows Terminal" -ForegroundColor Yellow
    Write-Host "  -> PowerShell 7 is now your default shell`n" -ForegroundColor Yellow
} else {
    Write-Host "`n  -> Restart PowerShell to apply changes`n" -ForegroundColor Yellow
}
