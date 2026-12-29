### PowerShell Profile Refactor
### Version 1.05 - Hardened
$OutputEncoding = [System.Text.UTF8Encoding]::new()
try {
    if (-not [Console]::IsInputRedirected) {
        [Console]::InputEncoding = $OutputEncoding
    }
    if (-not [Console]::IsOutputRedirected) {
        [Console]::OutputEncoding = $OutputEncoding
    }
} catch {
    Write-Verbose "Skipping console encoding update in non-interactive host: $($_.Exception.Message)"
}
$debug = $false

# Light mode: Set $env:PROFILE_LIGHT=1 to skip network calls, theme init, and module imports
# Useful for non-interactive shells, scripts, or constrained environments
$script:LightMode = $env:PROFILE_LIGHT -eq '1'

# Auto-update on startup is opt-in to avoid silently overwriting $PROFILE from remote main.
# Set $env:PROFILE_AUTO_UPDATE=1 to enable periodic startup checks, or run Update-Profile / Update-PowerShell manually.
$script:AutoUpdate = $env:PROFILE_AUTO_UPDATE -eq '1'

# Platform flags with Windows PowerShell 5.1 fallback ($IsWindows/$IsMacOS are PS 6+ only)
$script:IsWindowsPlatform = if ($null -ne (Get-Variable -Name IsWindows -ErrorAction SilentlyContinue)) {
    [bool]$IsWindows
} else {
    $PSVersionTable.PSEdition -ne 'Core'
}
$script:IsMacOSPlatform = if ($null -ne (Get-Variable -Name IsMacOS -ErrorAction SilentlyContinue)) {
    [bool]$IsMacOS
} else {
    $false
}

# Define the update interval in days, set to -1 to always check
$updateInterval = 7

if ($debug) {
    Write-Host "#######################################" -ForegroundColor Red
    Write-Host "#           Debug mode enabled        #" -ForegroundColor Red
    Write-Host "#          ONLY FOR DEVELOPMENT       #" -ForegroundColor Red
    Write-Host "#                                     #" -ForegroundColor Red
    Write-Host "#       IF YOU ARE NOT DEVELOPING     #" -ForegroundColor Red
    Write-Host "#       JUST RUN \`Update-Profile\`   #" -ForegroundColor Red
    Write-Host "#        to discard all changes       #" -ForegroundColor Red
    Write-Host "#   and update to the latest profile  #" -ForegroundColor Red
    Write-Host "#               version               #" -ForegroundColor Red
    Write-Host "#######################################" -ForegroundColor Red
}

#################################################################################################################################
############                                                                                                         ############
############                                          !!!   WARNING:   !!!                                           ############
############                                                                                                         ############
############                DO NOT MODIFY THIS FILE. THIS FILE IS HASHED AND UPDATED AUTOMATICALLY.                  ############
############                    ANY CHANGES MADE TO THIS FILE WILL BE OVERWRITTEN BY COMMITS TO                      ############
############                       https://github.com/jorgeasaurus/powershell-profile.git.                         ############
############                                                                                                         ############
#!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!#
############                                                                                                         ############
############                      IF YOU WANT TO MAKE CHANGES, USE THE Edit-Profile FUNCTION                         ############
############                              AND SAVE YOUR CHANGES IN THE FILE CREATED.                                 ############
############                                                                                                         ############
#################################################################################################################################

$UserProfile = $HOME
# Ensure $Onedrive variable is defined (if not, set it)
$macOneDrivePath = [IO.Path]::Combine($HOME, 'Library', 'CloudStorage', 'OneDrive-Personal')
if (Test-Path -LiteralPath $macOneDrivePath) {
    Set-Variable -Name Onedrive -Value $macOneDrivePath -Scope Global
} else {
    Set-Variable -Name Onedrive -Value ([IO.Path]::Combine($UserProfile, 'OneDrive')) -Scope Global
}

# Oh My Posh theme configuration
# Prefer a local copy of the theme; fall back to the copy in this repo.
$OhMyPoshTheme = [IO.Path]::Combine($HOME, '.config', 'oh-my-posh', 'starbase.omp.json')
if (-not (Test-Path -LiteralPath $OhMyPoshTheme)) {
    $OhMyPoshTheme = "https://raw.githubusercontent.com/jorgeasaurus/powershell-profile/main/starbase.omp.json"
}

# Default symbol for Get-StockPrice.
$UserStockSymbol = "SPCX"

# Platform-specific initialization
if ($script:IsWindowsPlatform) {
    # Admin Check
    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

    # Opt-out of telemetry if running as Administrator (not SYSTEM)
    if ($isAdmin) {
        try {
            [System.Environment]::SetEnvironmentVariable('POWERSHELL_TELEMETRY_OPTOUT', 'true', [System.EnvironmentVariableTarget]::Machine)
        } catch {
            Write-Verbose "Unable to set machine PowerShell telemetry opt-out: $($_.Exception.Message)"
        }
    }
} else {
    $env:USERPROFILE = $HOME
}

# macOS blocks terminals from ~/Documents until the user grants access, which made the
# update check run on every start. Keep the timestamp beside the profile off Windows.
$profileStatePath = if ($script:IsWindowsPlatform) {
    [IO.Path]::Combine($env:USERPROFILE, 'Documents', 'PowerShell')
} else {
    [IO.Path]::Combine($HOME, '.config', 'powershell')
}
$timeFilePath = [IO.Path]::Combine($profileStatePath, 'LastExecutionTime.txt')

# Import optional profile modules without installing packages during startup.
if (-not $script:LightMode) {
    Import-Module Terminal-Icons -ErrorAction SilentlyContinue
}

# Windows-specific functions
if ($script:IsWindowsPlatform) {
    function Invoke-WindowsPowerShellUpgrade {
        [CmdletBinding()]
        [OutputType([bool])]
        param()

        if (-not (Get-Command -Name winget -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1)) {
            Write-Warning "WinGet is not installed or not on PATH. Please upgrade PowerShell manually."
            return $false
        }

        try {
            $powershellCommand = Get-Command -Name powershell.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
            if (-not $powershellCommand) {
                throw "powershell.exe was not found on PATH."
            }

            $startInfo = [System.Diagnostics.ProcessStartInfo]::new()
            $startInfo.FileName = $powershellCommand.Source
            $startInfo.Arguments = '-NoProfile -Command "winget upgrade Microsoft.PowerShell --accept-source-agreements --accept-package-agreements; if ($LASTEXITCODE) { exit $LASTEXITCODE } elseif (-not $?) { exit 1 }"'
            $startInfo.UseShellExecute = $false

            $process = [System.Diagnostics.Process]::Start($startInfo)
            if ($null -eq $process) {
                throw "Failed to start $($powershellCommand.Source)."
            }
            try {
                $process.WaitForExit()
                if ($process.ExitCode -ne 0) {
                    throw "winget exited with code $($process.ExitCode)."
                }
            } finally {
                $process.Dispose()
            }
            return $true
        } catch {
            Write-Error "Failed to update PowerShell via winget: $_"
            return $false
        }
    }

    function winutil {
        <#
        .SYNOPSIS
            Launches the Chris Titus Tech Windows Utility (stable release)
        .DESCRIPTION
            Downloads and runs the WinUtil script in a new elevated PowerShell window
            for security isolation. The script is NOT executed in the current session.
        #>
        [CmdletBinding()]
        param()

        Write-Warning "This will download and execute a remote script in an elevated window."
        Write-Warning "Source: https://christitus.com/win"
        $confirm = Read-Host "Continue? (y/N)"
        if ($confirm -ne 'y') {
            Write-Host "Cancelled." -ForegroundColor Yellow
            return
        }

        # Run in isolated elevated process - not in current session
        Start-Process powershell.exe -Verb RunAs -ArgumentList @(
            "-NoProfile"
            "-ExecutionPolicy", "Bypass"
            "-Command", "irm https://christitus.com/win | iex; Read-Host 'Press Enter to close'"
        )
    }
    function admin {
        if ($args.Count -gt 0) {
            $argList = $args -join ' '
            Start-Process wt -Verb runAs -ArgumentList "pwsh.exe -NoExit -Command $argList"
        } else {
            Start-Process wt -Verb runAs
        }
    }

    function sys {
        if (-not (Get-Command PsExec -ErrorAction SilentlyContinue)) {
            Write-Warning "PsExec not found. Please download PsExec from https://docs.microsoft.com/en-us/sysinternals/downloads/psexec and place it in a folder included in your PATH."
            return
        }
        Start-Process -FilePath cmd.exe -Verb Runas -ArgumentList '/k PsExec -i -accepteula -s powershell.exe'
    }

    function Search-RegistryUninstallKey {
        param(
            [Parameter(Mandatory = $true)]
            [string]$SearchFor,
            [switch]$Wow6432Node
        )

        $registryPaths = @(
            'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall',
            'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'
        )

        if ($Wow6432Node) {
            $registryPaths += 'HKLM:\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall'
        }

        foreach ($path in $registryPaths) {
            foreach ($key in Get-ChildItem $path -ErrorAction SilentlyContinue) {
                $result = [PSCustomObject]@{
                    GUID            = $key.PSChildName
                    Publisher       = $key.GetValue('Publisher')
                    DisplayName     = $key.GetValue('DisplayName')
                    DisplayVersion  = $key.GetValue('DisplayVersion')
                    InstallLocation = $key.GetValue('InstallLocation')
                    UninstallString = $key.GetValue('UninstallString')
                    EstimatedSizeMB = if ($key.GetValue('EstimatedSize')) { [math]::Round($key.GetValue('EstimatedSize') / 1024, 2) } else { $null }
                    InstallDate     = $key.GetValue('InstallDate')
                    RegistryPath    = $key.PSPath
                }

                if ($result.DisplayName -and $result.DisplayName -match $SearchFor) {
                    $result
                }
            }
        }
    }

}

# macOS-specific functions
if ($script:IsMacOSPlatform) {
    function Invoke-MacPowerShellUpgrade {
        [CmdletBinding()]
        [OutputType([bool])]
        param()

        $brewCommand = Get-Command -Name brew -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
        if (-not $brewCommand) {
            Write-Warning 'Homebrew is not installed. Please install Homebrew first: /bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"'
            return $false
        }

        try {
            foreach ($brewArgs in @('update', 'upgrade powershell --cask')) {
                $startInfo = [System.Diagnostics.ProcessStartInfo]::new()
                $startInfo.FileName = $brewCommand.Source
                $startInfo.Arguments = $brewArgs
                $startInfo.UseShellExecute = $false

                $process = [System.Diagnostics.Process]::Start($startInfo)
                if ($null -eq $process) {
                    throw "Failed to start $($brewCommand.Source) $brewArgs."
                }
                try {
                    $process.WaitForExit()
                    if ($process.ExitCode -ne 0) {
                        throw "brew $brewArgs exited with code $($process.ExitCode)."
                    }
                } finally {
                    $process.Dispose()
                }
            }

            return $true
        } catch {
            Write-Error "Failed to update PowerShell via Homebrew: $_"
            return $false
        }
    }
}

# OS-agnostic functions

function ConvertTo-VersionInfo {
    <#
    .SYNOPSIS
        Parses Version, SemanticVersion, or version strings (including prereleases and 4-part versions) into a normalized comparable structure.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [AllowNull()]
        [object]$Version
    )

    if ($null -eq $Version) {
        return $null
    }

    $raw = $Version.ToString().Trim()
    if ([string]::IsNullOrWhiteSpace($raw)) {
        return $null
    }

    $raw = $raw -replace '^[vV]', ''
    $withoutMeta = ($raw -split '\+', 2)[0]
    $parts = $withoutMeta -split '-', 2
    $corePart = $parts[0]
    $prerelease = if ($parts.Count -gt 1) { $parts[1] } else { '' }

    $numericTokens = $corePart -split '\.'
    if ($numericTokens.Count -lt 1 -or $numericTokens.Count -gt 4) {
        return $null
    }

    $nums = @(0, 0, 0, 0)
    for ($i = 0; $i -lt $numericTokens.Count; $i++) {
        $parsedInt = 0
        if (-not [int]::TryParse($numericTokens[$i], [ref]$parsedInt) -or $parsedInt -lt 0) {
            return $null
        }
        $nums[$i] = $parsedInt
    }

    $prereleaseParts = if ([string]::IsNullOrEmpty($prerelease)) {
        @()
    } else {
        @($prerelease -split '\.')
    }

    $prereleaseSortTokens = foreach ($token in $prereleaseParts) {
        if ($token -match '^\d+$') {
            '0:' + $token.PadLeft(18, '0')
        } else {
            '1:' + $token.ToLowerInvariant()
        }
    }

    [PSCustomObject]@{
        Raw               = $raw
        Major             = $nums[0]
        Minor             = $nums[1]
        Patch             = $nums[2]
        Revision          = $nums[3]
        IsStable          = if ([string]::IsNullOrEmpty($prerelease)) { 1 } else { 0 }
        Prerelease        = $prerelease
        PrereleaseParts   = $prereleaseParts
        PrereleaseSortKey = ($prereleaseSortTokens -join ([char]1))
    }
}

function Compare-VersionSafe {
    <#
    .SYNOPSIS
        Safely compares two versions across [Version], [SemanticVersion], and version strings without throwing on prereleases or 4-part versions.
        Returns -1 if Left < Right, 0 if equal, 1 if Left > Right.
    #>
    [CmdletBinding()]
    [OutputType([int])]
    param(
        [Parameter(Mandatory)]
        [object]$Left,

        [Parameter(Mandatory)]
        [object]$Right
    )

    $leftInfo = ConvertTo-VersionInfo -Version $Left
    $rightInfo = ConvertTo-VersionInfo -Version $Right

    if (-not $leftInfo -or -not $rightInfo) {
        return [string]::Compare($Left.ToString(), $Right.ToString(), [System.StringComparison]::OrdinalIgnoreCase)
    }

    foreach ($field in @('Major', 'Minor', 'Patch', 'Revision')) {
        if ($leftInfo.$field -ne $rightInfo.$field) {
            return $(if ($leftInfo.$field -lt $rightInfo.$field) { -1 } else { 1 })
        }
    }

    if ($leftInfo.IsStable -ne $rightInfo.IsStable) {
        return $(if ($leftInfo.IsStable -lt $rightInfo.IsStable) { -1 } else { 1 })
    }

    if ($leftInfo.IsStable -eq 1) {
        return 0
    }

    $maxLen = [Math]::Max($leftInfo.PrereleaseParts.Count, $rightInfo.PrereleaseParts.Count)
    for ($i = 0; $i -lt $maxLen; $i++) {
        if ($i -ge $leftInfo.PrereleaseParts.Count) { return -1 }
        if ($i -ge $rightInfo.PrereleaseParts.Count) { return 1 }

        $lPart = $leftInfo.PrereleaseParts[$i]
        $rPart = $rightInfo.PrereleaseParts[$i]
        $lNum = [long]0
        $rNum = [long]0
        $lIsNum = [long]::TryParse($lPart, [ref]$lNum)
        $rIsNum = [long]::TryParse($rPart, [ref]$rNum)

        if ($lIsNum -and $rIsNum) {
            if ($lNum -ne $rNum) {
                return $(if ($lNum -lt $rNum) { -1 } else { 1 })
            }
        } elseif ($lIsNum -ne $rIsNum) {
            # Per SemVer 2.0.0, numeric identifiers have lower precedence than non-numeric identifiers
            return $(if ($lIsNum) { -1 } else { 1 })
        } else {
            $cmp = [string]::Compare($lPart, $rPart, [System.StringComparison]::OrdinalIgnoreCase)
            if ($cmp -ne 0) {
                return $(if ($cmp -lt 0) { -1 } else { 1 })
            }
        }
    }

    return 0
}

# Check for Profile Updates
function Update-Profile {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [int]$TimeoutSec = 15,
        [switch]$PassThru
    )

    $tempProfilePath = $null
    $succeeded = $false

    try {
        $url = "https://raw.githubusercontent.com/jorgeasaurus/powershell-profile/main/Microsoft.PowerShell_profile.ps1"
        $tempProfilePath = [System.IO.Path]::GetTempFileName()

        $webParams = @{
            Uri         = $url
            OutFile     = $tempProfilePath
            TimeoutSec  = $TimeoutSec
            ErrorAction = 'Stop'
        }
        if ($PSVersionTable.PSVersion.Major -lt 6) {
            $webParams.UseBasicParsing = $true
        }
        Invoke-WebRequest @webParams

        $downloadedContent = Get-Content -LiteralPath $tempProfilePath -Raw -Encoding UTF8 -ErrorAction Stop
        if ([string]::IsNullOrWhiteSpace($downloadedContent)) {
            throw "Downloaded profile is empty."
        }

        $parseTokens = $null
        $parseErrors = $null
        $null = [System.Management.Automation.Language.Parser]::ParseInput($downloadedContent, [ref]$parseTokens, [ref]$parseErrors)
        if ($parseErrors -and $parseErrors.Count -gt 0) {
            $errorSummary = ($parseErrors | ForEach-Object { $_.Message }) -join '; '
            throw "Downloaded profile failed PowerShell syntax validation: $errorSummary"
        }

        $oldHash = if (Test-Path -LiteralPath $PROFILE -PathType Leaf) {
            (Get-FileHash -LiteralPath $PROFILE -Algorithm SHA256).Hash
        } else {
            $null
        }
        $newHash = (Get-FileHash -LiteralPath $tempProfilePath -Algorithm SHA256).Hash

        if ($newHash -ne $oldHash) {
            if ($PSCmdlet.ShouldProcess($PROFILE, "Replace profile with latest version")) {
                $profileParent = Split-Path -Parent $PROFILE
                if ($profileParent -and -not (Test-Path -LiteralPath $profileParent)) {
                    New-Item -Path $profileParent -ItemType Directory -Force | Out-Null
                }
                Copy-Item -LiteralPath $tempProfilePath -Destination $PROFILE -Force
                Write-Host "Profile has been updated. Please restart your shell to reflect changes" -ForegroundColor Magenta
            }
        } else {
            Write-Host "Profile is up to date." -ForegroundColor Green
        }

        $succeeded = $true
    } catch {
        Write-Error "Unable to check for `$profile updates: $_"
    } finally {
        if ($tempProfilePath -and (Test-Path -LiteralPath $tempProfilePath)) {
            Remove-Item -LiteralPath $tempProfilePath -Force -WhatIf:$false -Confirm:$false -ErrorAction SilentlyContinue
        }
    }

    if ($PassThru) {
        return $succeeded
    }
}

function Test-UpdateDue {
    <#
    .SYNOPSIS
        Checks if an update is due based on the last execution time
    .PARAMETER TimeFilePath
        Path to the file storing the last execution timestamp
    .PARAMETER IntervalDays
        Number of days between updates. Use -1 to always return true.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)]
        [string]$TimeFilePath,

        [Parameter(Mandatory)]
        [int]$IntervalDays
    )

    if ($IntervalDays -eq -1) { return $true }
    if (-not (Test-Path -LiteralPath $TimeFilePath)) { return $true }

    try {
        $rawDate = (Get-Content -LiteralPath $TimeFilePath -Raw -ErrorAction Stop).Trim()
        $lastCheck = [datetime]::ParseExact($rawDate, 'yyyy-MM-dd', [System.Globalization.CultureInfo]::InvariantCulture)
        return ((Get-Date).Date - $lastCheck.Date).TotalDays -ge $IntervalDays
    } catch {
        return $true
    }
}

function Save-UpdateTimestamp {
    <#
    .SYNOPSIS
        Saves the current date as the last update timestamp
    .PARAMETER TimeFilePath
        Path to the file storing the last execution timestamp
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$TimeFilePath
    )

    $parentDir = Split-Path -Parent $TimeFilePath
    if ($parentDir -and -not (Test-Path -LiteralPath $parentDir)) {
        New-Item -Path $parentDir -ItemType Directory -Force | Out-Null
    }
    (Get-Date).ToString('yyyy-MM-dd', [System.Globalization.CultureInfo]::InvariantCulture) | Out-File -LiteralPath $TimeFilePath -Encoding utf8 -Force
}

function Update-PowerShell {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [int]$TimeoutSec = 15,
        [switch]$PassThru
    )

    $succeeded = $false

    try {
        Write-Host "Checking for PowerShell updates..." -ForegroundColor Cyan
        $updateNeeded = $false
        $currentVersion = $PSVersionTable.PSVersion.ToString()
        $gitHubApiUrl = "https://api.github.com/repos/PowerShell/PowerShell/releases/latest"
        $restParams = @{
            Uri         = $gitHubApiUrl
            TimeoutSec  = $TimeoutSec
            ErrorAction = 'Stop'
        }
        if ($PSVersionTable.PSVersion.Major -lt 6) {
            $restParams.UseBasicParsing = $true
        }
        $latestReleaseInfo = Invoke-RestMethod @restParams
        if (-not $latestReleaseInfo -or [string]::IsNullOrWhiteSpace($latestReleaseInfo.tag_name)) {
            throw "GitHub release response did not include a tag_name."
        }

        $latestVersion = $latestReleaseInfo.tag_name.TrimStart('v', 'V')
        if ((Compare-VersionSafe -Left $currentVersion -Right $latestVersion) -lt 0) {
            $updateNeeded = $true
        }

        if ($updateNeeded) {
            $updated = $false
            if ($PSCmdlet.ShouldProcess("PowerShell $currentVersion", "Update to $latestVersion")) {
                if ($script:IsWindowsPlatform) {
                    if (-not (Get-Command -Name winget -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1)) {
                        Write-Warning "WinGet is not installed or not on PATH. Please upgrade PowerShell manually."
                        $succeeded = $true
                    } else {
                        Write-Host "Updating PowerShell..." -ForegroundColor Yellow
                        $updated = Invoke-WindowsPowerShellUpgrade
                        $succeeded = $updated
                    }
                } elseif ($script:IsMacOSPlatform) {
                    if (-not (Get-Command -Name brew -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1)) {
                        Write-Warning 'Homebrew is not installed. Please install Homebrew first: /bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"'
                        $succeeded = $true
                    } else {
                        Write-Host "Updating PowerShell..." -ForegroundColor Yellow
                        $updated = Invoke-MacPowerShellUpgrade
                        $succeeded = $updated
                    }
                } else {
                    Write-Warning "Automatic PowerShell updates are not supported on this operating system."
                    $succeeded = $true
                }
            } else {
                $succeeded = $true
            }

            if ($updated) {
                Write-Host "PowerShell has been updated. Please restart your shell to reflect changes" -ForegroundColor Magenta
            }
        } else {
            Write-Host "Your PowerShell is up to date." -ForegroundColor Green
            $succeeded = $true
        }
    } catch {
        Write-Error "Failed to update PowerShell. Error: $_"
    }

    if ($PassThru) {
        return $succeeded
    }
}

# Check for profile and PowerShell updates (opt-in via $env:PROFILE_AUTO_UPDATE='1') - skip in light/debug mode
if (-not $script:LightMode -and -not $debug -and $script:AutoUpdate -and (Test-UpdateDue -TimeFilePath $timeFilePath -IntervalDays $updateInterval)) {
    $profileCheckOk = Update-Profile -PassThru
    $pwshCheckOk = Update-PowerShell -PassThru
    if ($profileCheckOk -and $pwshCheckOk) {
        Save-UpdateTimestamp -TimeFilePath $timeFilePath
    }
} elseif ($script:LightMode -or -not $script:AutoUpdate) {
    # Silent in light mode or when automatic startup updates are not opted in
} elseif (-not $debug) {
    Write-Warning "Profile/PowerShell update skipped. Last update check was within the last $updateInterval day(s)."
} else {
    Write-Warning "Skipping profile/PowerShell update check in debug mode"
}

# OS-agnostic Utility Functions

# Quick Access to Editing the Profile
function Edit-Profile {
    code $PROFILE
}
Set-Alias -Name ep -Value Edit-Profile

# Network Utilities
function Get-PubIP { (Invoke-WebRequest https://ifconfig.me/ip).Content.Trim() }

function Test-PSGalleryReachable {
    <#
    .SYNOPSIS
        Tests whether the PowerShell Gallery API is reachable and healthy
    .PARAMETER TimeoutSec
        Seconds to wait for a response before returning false
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [int]$TimeoutSec = 10
    )

    try {
        $null = Invoke-WebRequest -Uri 'https://www.powershellgallery.com/api/v2/' -TimeoutSec $TimeoutSec -ErrorAction Stop
        $true
    } catch {
        Write-Verbose "PSGallery unreachable: $($_.Exception.Message)"
        $false
    }
}

function Convert-MkvToMp4 {
    <#
    .SYNOPSIS
        Converts an MKV video to an MP4 using ffmpeg.

    .DESCRIPTION
        Creates an H.264 MP4 with stereo AAC audio for broad media-player compatibility.
        The source must contain audio, and the completed MP4 is verified to contain audio.
        By default, the MP4 is created beside the source MKV with the same base name.

    .PARAMETER Path
        The MKV file to convert. Accepts pipeline input and FileInfo objects.

    .PARAMETER OutputPath
        Optional destination MP4 path.

    .PARAMETER Force
        Overwrites an existing destination MP4.

    .EXAMPLE
        Convert-MkvToMp4 -Path .\movie.mkv

    .EXAMPLE
        Get-ChildItem *.mkv | Convert-MkvToMp4
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory, ValueFromPipeline, ValueFromPipelineByPropertyName)]
        [Alias('FullName')]
        [ValidateNotNullOrEmpty()]
        [ValidateScript({ Test-Path -LiteralPath $_ -PathType Leaf })]
        [string]$Path,

        [ValidateNotNullOrEmpty()]
        [string]$OutputPath,

        [switch]$Force
    )

    process {
        if ([IO.Path]::GetExtension($Path) -ine '.mkv') {
            throw "Input file must have an .mkv extension: $Path"
        }

        $ffmpeg = Get-Command -Name ffmpeg -CommandType Application -ErrorAction SilentlyContinue
        if (-not $ffmpeg) {
            throw 'ffmpeg was not found on PATH. Install ffmpeg and try again.'
        }

        $ffprobe = Get-Command -Name ffprobe -CommandType Application -ErrorAction SilentlyContinue
        if (-not $ffprobe) {
            throw 'ffprobe was not found on PATH. Install the full ffmpeg package and try again.'
        }

        $inputFile = Get-Item -LiteralPath $Path -ErrorAction Stop
        $destinationPath = if ($OutputPath) {
            $OutputPath
        } else {
            [IO.Path]::ChangeExtension($inputFile.FullName, 'mp4')
        }

        if ([IO.Path]::GetExtension($destinationPath) -ine '.mp4') {
            throw "OutputPath must have an .mp4 extension: $destinationPath"
        }

        if ((Test-Path -LiteralPath $destinationPath) -and -not $Force) {
            throw "Output file already exists: $destinationPath. Use -Force to overwrite it."
        }

        $sourceAudioStreams = @(& $ffprobe.Source -v error -select_streams a -show_entries stream=index -of csv=p=0 $inputFile.FullName)
        if ($LASTEXITCODE -ne 0 -or $sourceAudioStreams.Count -eq 0) {
            throw "Input file does not contain a readable audio stream: $($inputFile.FullName)"
        }

        if ($PSCmdlet.ShouldProcess($destinationPath, "Convert '$($inputFile.Name)' to MP4")) {
            $ffmpegArguments = @(
                '-hide_banner'
                $(if ($Force) { '-y' } else { '-n' })
                '-i', $inputFile.FullName
                '-map', '0:v:0'
                '-map', '0:a'
                '-c:v', 'libx264'
                '-c:a', 'aac'
                '-ac:a', '2'
                '-b:a', '192k'
                '-movflags', '+faststart'
                $destinationPath
            )

            & $ffmpeg.Source @ffmpegArguments
            if ($LASTEXITCODE -ne 0) {
                throw "ffmpeg failed to convert '$($inputFile.FullName)' (exit code $LASTEXITCODE)."
            }

            $outputAudioStreams = @(& $ffprobe.Source -v error -select_streams a -show_entries stream=index -of csv=p=0 $destinationPath)
            if ($LASTEXITCODE -ne 0 -or $outputAudioStreams.Count -eq 0) {
                throw "Converted MP4 does not contain a readable audio stream: $destinationPath"
            }

            Get-Item -LiteralPath $destinationPath
        }
    }
}

function Import-Profile {
    . $PROFILE
}
Set-Alias -Name reload-profile -Value Import-Profile

Set-Alias -Name uptime -Value Get-Uptime

# Enhanced Listing
function ll { Get-ChildItem -Path . -Force | Format-Table -AutoSize }

# Git Shortcuts
function gs { git status }

function ga { git add . }

function gc { param($m) git commit -m "$m" }

function gp { git push }

function gcl { git clone @args }

function gcom {
    git add .
    git commit -m "$args"
}
function lazyg {
    git add .
    git commit -m "$args"
    git push
}

# Clipboard Utilities
function cpy { Set-Clipboard $args[0] }

function pst { Get-Clipboard }

# agy with Remote Control: make sure the daemon is running, then launch agy with --remote-control.
function agyrc {
    $agy = (Get-Command -Name agy -CommandType Application -ErrorAction SilentlyContinue).Source
    if (-not $agy) {
        $agy = Join-Path $HOME '.local/bin/agy'
    }
    if (-not (Test-Path -LiteralPath $agy -PathType Leaf)) {
        Write-Error "agy was not found on PATH or at $(Join-Path $HOME '.local/bin/agy')." -ErrorAction Continue
        return
    }
    if (-not ((& $agy remote-control status 2>&1) -match 'Daemon state = running')) {
        & $agy remote-control start
    }
    & $agy --remote-control @args
}

function Get-StockPrice {
    [CmdletBinding()]
    param (
        [Parameter(ValueFromPipeline)]
        [string[]]$Symbol = $UserStockSymbol
    )

    begin {
        $results = @()
    }

    process {
        foreach ($stock in $Symbol) {
            if ([string]::IsNullOrWhiteSpace($stock)) {
                continue
            }

            try {
                $ticker = $stock.Trim().ToUpperInvariant()
                $encodedTicker = [Uri]::EscapeDataString($ticker)
                $url = "https://query1.finance.yahoo.com/v8/finance/chart/$encodedTicker`?interval=1d&range=1d"
                $response = Invoke-RestMethod -Uri $url -Method Get -TimeoutSec 5 -ErrorAction Stop

                if ($response.chart.result) {
                    $quote = $response.chart.result[0].meta
                    $currentPrice = $quote.regularMarketPrice
                    $previousClose = if ($null -ne $quote.previousClose) {
                        $quote.previousClose
                    } else {
                        $quote.chartPreviousClose
                    }
                    $change = if ($null -ne $currentPrice -and $null -ne $previousClose) { $currentPrice - $previousClose } else { $null }
                    $changePercent = if ($null -ne $change -and $previousClose) { ($change / $previousClose) * 100 } else { $null }

                    $results += [PSCustomObject]@{
                        Symbol        = $ticker
                        Price         = $currentPrice
                        Change        = $change
                        ChangePercent = $changePercent
                        MarketState   = $quote.marketState
                    }
                }
            } catch {
                Write-Warning "Failed to fetch price for $stock`: $($_.Exception.Message)"
            }
        }
    }

    end {
        $results
    }
}

function Get-InstalledModuleFast {
    param(
        # Modules to filter for. Wildcards are supported.
        [string]$Name,

        # Paths to search. Defaults to PSModulePath entries.
        [string[]]$ModulePath = ($env:PSModulePath -split [System.IO.Path]::PathSeparator),

        # Return all installed versions, not just the latest version per module.
        [switch]$All
    )

    $allModules = foreach ($pathItem in $ModulePath) {
        if (-not (Test-Path $pathItem)) { continue }

        Get-ChildItem -Path $pathItem -Filter "*.psd1" -Recurse -ErrorAction SilentlyContinue |
        ForEach-Object {
            $manifestPath = $_
            $manifestName = (Split-Path -Path $_ -Leaf) -replace "\.psd1$"
            if ($Name -and $manifestName -notlike $Name) { return }

            $versionPath = Split-Path -Path $_
            [Version]$versionRoot = (Split-Path -Path $versionPath -Leaf) -as [Version]

            if (-not $versionRoot) {
                $versionPath = $_
            }

            $moduleRootName = Split-Path -Path (Split-Path -Path $versionPath) -Leaf
            if ($moduleRootName -ne $manifestName) {
                Write-Verbose "$manifestPath does not match a module folder, skipping."
                return
            }

            try {
                $fullInfo = Import-PowerShellDataFile -Path $_ -ErrorAction Stop
            } catch {
                Write-Warning "Failed to import module manifest for $manifestPath. Skipping."
                return
            }

            if (-not $fullInfo) { return }

            $manifestVersion = $fullInfo.ModuleVersion -as [Version]
            if (-not $manifestVersion) {
                Write-Warning "$manifestPath has an invalid or missing ModuleVersion. Skipping."
                return
            }

            if ($versionRoot -and $versionRoot -ne $manifestVersion) {
                Write-Warning "$_ has manifest version $manifestVersion but folder version $versionRoot. Skipping."
                return
            }

            if ($fullInfo.PrivateData.PSData.Prerelease) {
                $prereleaseTag = ([string]$fullInfo.PrivateData.PSData.Prerelease).TrimStart('-')
                if ($null -ne ('System.Management.Automation.SemanticVersion' -as [type])) {
                    $manifestVersion = [System.Management.Automation.SemanticVersion]"$manifestVersion-$prereleaseTag"
                } else {
                    $manifestVersion = "$manifestVersion-$prereleaseTag"
                }
            }

            [PSCustomObject][ordered]@{
                Name    = $moduleRootName
                Version = $manifestVersion
                Path    = $_.FullName
            }
        }
    }

    $modulesProcessed = @{}

    $allModules |
    Sort-Object -Property @(
        @{ Expression = 'Name'; Descending = $false }
        @{ Expression = { (ConvertTo-VersionInfo -Version $_.Version).Major }; Descending = $true }
        @{ Expression = { (ConvertTo-VersionInfo -Version $_.Version).Minor }; Descending = $true }
        @{ Expression = { (ConvertTo-VersionInfo -Version $_.Version).Patch }; Descending = $true }
        @{ Expression = { (ConvertTo-VersionInfo -Version $_.Version).Revision }; Descending = $true }
        @{ Expression = { (ConvertTo-VersionInfo -Version $_.Version).IsStable }; Descending = $true }
        @{ Expression = { (ConvertTo-VersionInfo -Version $_.Version).PrereleaseSortKey }; Descending = $true }
    ) |
    ForEach-Object {
        if ($All) { return $_ }
        if (-not $modulesProcessed.($_.Name)) {
            $modulesProcessed.($_.Name) = $true
            return $_
        }
    }
}

function Update-Modules {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseSingularNouns', '', Justification = 'Preserves documented Update-Modules command name')]
    [CmdletBinding(SupportsShouldProcess)]
    param (
        [switch]$AllowPrerelease,
        [string]$Name = '*',
        [int]$ThrottleLimit = 20
    )

    Write-Host "Retrieving installed modules ..." -ForegroundColor Green
    [array]$CurrentModules = Get-InstalledModuleFast -Name $Name -ErrorAction SilentlyContinue |
    Select-Object Name, Version |
    Sort-Object Name

    if (-not $CurrentModules) {
        Write-Host "No modules found." -ForegroundColor Gray
        return
    }

    Write-Host ("{0} modules found." -f $CurrentModules.Count) -ForegroundColor Gray
    Write-Host ("Checking for latest {0} versions ..." -f $(if ($AllowPrerelease) { "prerelease" } else { "production" })) -ForegroundColor Green

    $rawDiscoveryResults = $CurrentModules | ForEach-Object -Parallel {
        $Module = $_
        $AllowPrerelease = $using:AllowPrerelease

        Import-Module PowerShellGet -ErrorAction SilentlyContinue

        try {
            $findParams = @{
                Name            = $Module.Name
                AllowPrerelease = $AllowPrerelease
                ErrorAction     = 'Stop'
            }

            $latest = Find-Module @findParams | Select-Object -First 1

            [PSCustomObject]@{
                Name           = $Module.Name
                CurrentVersion = $Module.Version
                LatestVersion  = if ($latest) { $latest.Version } else { $null }
            }
        } catch {
            Write-Warning ("{0}: {1}" -f $Module.Name, $_.Exception.Message)
        }
    } -ThrottleLimit $ThrottleLimit

    $DiscoveryResults = foreach ($entry in @($rawDiscoveryResults)) {
        if (-not $entry) { continue }
        $needsUpdate = (
            $null -ne $entry.LatestVersion -and
            $null -ne $entry.CurrentVersion -and
            (Compare-VersionSafe -Left $entry.LatestVersion -Right $entry.CurrentVersion) -gt 0
        )

        [PSCustomObject]@{
            Name           = $entry.Name
            CurrentVersion = $entry.CurrentVersion
            LatestVersion  = $entry.LatestVersion
            NeedsUpdate    = $needsUpdate
        }
    }

    $DiscoveryResults | Where-Object { -not $_.NeedsUpdate } | ForEach-Object {
        Write-Host ("{0} is up to date (version {1})" -f $_.Name, $_.CurrentVersion) -ForegroundColor Cyan
    }

    $ModulesToUpdate = @($DiscoveryResults | Where-Object { $_.NeedsUpdate })

    if (-not $ModulesToUpdate) {
        Write-Host "`nNo modules need updating." -ForegroundColor Gray
        return
    }

    Write-Host ("`n{0} module(s) to update." -f $ModulesToUpdate.Count) -ForegroundColor Green

    foreach ($Module in $ModulesToUpdate) {
        if ($PSCmdlet.ShouldProcess($Module.Name, "Update from $($Module.CurrentVersion) to $($Module.LatestVersion)")) {
            try {
                Update-Module -Name $Module.Name -AllowPrerelease:$AllowPrerelease -Force -ErrorAction Stop
                Write-Host ("Updated {0} from version {1} to {2}" -f $Module.Name, $Module.CurrentVersion, $Module.LatestVersion) -ForegroundColor Yellow

                $allVersions = @(Get-InstalledModule -Name $Module.Name -AllVersions |
                    Sort-Object -Property @(
                        @{ Expression = { (ConvertTo-VersionInfo -Version $_.Version).Major }; Descending = $true }
                        @{ Expression = { (ConvertTo-VersionInfo -Version $_.Version).Minor }; Descending = $true }
                        @{ Expression = { (ConvertTo-VersionInfo -Version $_.Version).Patch }; Descending = $true }
                        @{ Expression = { (ConvertTo-VersionInfo -Version $_.Version).Revision }; Descending = $true }
                        @{ Expression = { (ConvertTo-VersionInfo -Version $_.Version).IsStable }; Descending = $true }
                        @{ Expression = { (ConvertTo-VersionInfo -Version $_.Version).PrereleaseSortKey }; Descending = $true }
                    ))
                foreach ($version in $allVersions | Select-Object -Skip 1) {
                    try {
                        Uninstall-Module -Name $Module.Name -RequiredVersion $version.Version -Force -ErrorAction Stop
                        Write-Host ("Uninstalled older version {0} of {1}" -f $version.Version, $Module.Name) -ForegroundColor Gray
                    } catch {
                        Write-Warning ("Failed to uninstall version {0} of {1}: {2}" -f $version.Version, $Module.Name, $_.Exception.Message)
                    }
                }
            } catch {
                Write-Warning ("{0}: {1}" -f $Module.Name, $_.Exception.Message)
            }
        }
    }

    Write-Host "`nSummary:" -ForegroundColor Green
    foreach ($Module in $ModulesToUpdate) {
        Write-Host ("- {0}: {1} -> {2}" -f $Module.Name, $Module.CurrentVersion, $Module.LatestVersion) -ForegroundColor Green
    }
}

# PSReadLine Configuration
if ($script:IsWindowsPlatform) {
    try { Import-Module PSReadLine }
    catch {
        Write-Warning "$_"
    }
}

if (Get-Command Set-PSReadLineOption -ErrorAction SilentlyContinue) {

    # options common to PSReadLine v1+ (PowerShell 5 and Core)
    $commonOpts = @{
        EditMode                      = 'Windows'
        HistoryNoDuplicates           = $true
        HistorySearchCursorMovesToEnd = $true
        Colors                        = @{
            Command   = '#87CEEB'  # SkyBlue
            Parameter = '#98FB98'  # PaleGreen
            Operator  = '#FFB6C1'  # LightPink
            Variable  = '#DDA0DD'  # Plum
            String    = '#FFDAB9'  # PeachPuff
            Number    = '#B0E0E6'  # PowderBlue
            Type      = '#F0E68C'  # Khaki
            Comment   = '#D3D3D3'  # LightGray
            Keyword   = '#8367c7'  # Violet
            Error     = '#FF6347'  # Tomato
        }
        BellStyle                     = 'Visual'
    }

    Set-PSReadLineOption @commonOpts

    $keyHandlers = @{
        UpArrow           = 'HistorySearchBackward'
        DownArrow         = 'HistorySearchForward'
        Tab               = 'MenuComplete'
        'Ctrl+d'          = 'DeleteChar'
        'Ctrl+w'          = 'BackwardDeleteWord'
        'Alt+d'           = 'DeleteWord'
        'Ctrl+LeftArrow'  = 'BackwardWord'
        'Ctrl+RightArrow' = 'ForwardWord'
        'Ctrl+z'          = 'Undo'
        'Ctrl+y'          = 'Redo'
    }

    foreach ($key in $keyHandlers.GetEnumerator()) {
        Set-PSReadLineKeyHandler -Key $key.Name -Function $key.Value
    }

    Set-PSReadLineOption -AddToHistoryHandler {
        param($line)
        $sensitive = @('password', 'secret', 'token', 'apikey', 'connectionstring')
        $hasSensitive = $sensitive | Where-Object { $line -match $_ }
        return ($null -eq $hasSensitive)
    }

    if ((Get-Command Set-PSReadLineOption).Parameters.ContainsKey('PredictionSource')) {
        try {
            if (-not [Console]::IsOutputRedirected) {
                $psrl = (Get-Module PSReadLine).Version
                $source = if ($psrl -ge [Version]'2.1') { 'HistoryAndPlugin' } else { 'History' }
                $predictionOptions = @{ PredictionSource = $source }
                if ([Console]::WindowWidth -ge 50 -and [Console]::WindowHeight -ge 5) {
                    $predictionOptions.PredictionViewStyle = 'ListView'
                }
                Set-PSReadLineOption @predictionOptions
            }
        } catch {
            Write-Verbose "Skipping PSReadLine prediction options in non-interactive console: $($_.Exception.Message)"
        }
    }

    Set-PSReadLineOption -MaximumHistoryCount 10000
}

$commonNativeCompletions = {
    param($wordToComplete, $commandAst, $cursorPosition)
    $null = $cursorPosition

    $customCompletions = @{
        git  = @('status', 'add', 'commit', 'push', 'pull', 'clone', 'checkout')
        npm  = @('install', 'start', 'run', 'test', 'build')
        deno = @('run', 'compile', 'bundle', 'test', 'lint', 'fmt', 'cache', 'info', 'doc', 'upgrade')
    }

    $command = $commandAst.CommandElements[0].Value
    if ($customCompletions.ContainsKey($command)) {
        $customCompletions[$command] |
        Where-Object { $_ -like "$wordToComplete*" } |
        ForEach-Object {
            [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
        }
    }
}
Register-ArgumentCompleter -Native -CommandName git, npm, deno -ScriptBlock $commonNativeCompletions

if (Get-Command dotnet -ErrorAction SilentlyContinue) {
    $scriptblock = {
        param($wordToComplete, $commandAst, $cursorPosition)
        $null = $wordToComplete

        dotnet complete --position $cursorPosition $commandAst.ToString() |
        ForEach-Object {
            [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
        }
    }
    Register-ArgumentCompleter -Native -CommandName dotnet -ScriptBlock $scriptblock
}

function Get-Theme {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingInvokeExpression', '', Justification = 'Oh My Posh init outputs a PowerShell script intended for Invoke-Expression')]
    [CmdletBinding()]
    param()

    $ohMyPosh = Get-Command -Name "oh-my-posh" -ErrorAction SilentlyContinue
    if (-not $ohMyPosh) {
        Write-Warning "Oh My Posh not found. Skipping theme initialization."
        return
    }

    $initScript = & $ohMyPosh.Source init pwsh --config $OhMyPoshTheme | Out-String
    if ($LASTEXITCODE -eq 0 -and -not [string]::IsNullOrWhiteSpace($initScript)) {
        Invoke-Expression $initScript
    }
}

if (-not $script:LightMode) {
    Get-Theme
}
