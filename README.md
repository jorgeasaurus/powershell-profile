# PowerShell Profile

Cross-platform PowerShell profile for Windows and macOS. Startup stays focused on prompt setup, Terminal-Icons, PSReadLine preferences, update checks, native completions, and a small set of shell helpers.

## Install

Recommended (clone, inspect, and run locally from an elevated PowerShell session on Windows):

```powershell
git clone https://github.com/jorgeasaurus/powershell-profile.git
cd powershell-profile
.\setup.ps1
```

The installer sets up PowerShell 7 when needed, Oh My Posh, the local `starbase.omp.json` theme, CaskaydiaCove Nerd Font, Terminal-Icons, the profile file, and Windows Terminal defaults on Windows.

## Configuration

Edit these values in `Microsoft.PowerShell_profile.ps1`:

```powershell
$updateInterval = 7
$OhMyPoshTheme = [IO.Path]::Combine($HOME, ".config", "oh-my-posh", "starbase.omp.json")
```

Set light mode for scripts or constrained shells:

```powershell
$env:PROFILE_LIGHT = "1"
```

Light mode skips startup update checks, module imports, and Oh My Posh theme initialization.

Automatic startup update checks are opt-in to avoid silently overwriting `$PROFILE` on startup. To enable periodic startup checks, set:

```powershell
$env:PROFILE_AUTO_UPDATE = "1"
```

You can always run `Update-Profile` or `Update-PowerShell` manually at any time.

## Claude Code status line

`claude.omp.json` renders a Claude Code status line in the starbase palette: path, git status, model, context usage, and session cost.

Copy the theme next to the prompt theme:

```powershell
Copy-Item ./claude.omp.json (Join-Path $HOME ".config/oh-my-posh/claude.omp.json")
```

Add the status line to `~/.claude/settings.json`:

```json
{
  "statusLine": {
    "type": "command",
    "command": "oh-my-posh claude --config ~/.config/oh-my-posh/claude.omp.json"
  }
}
```

## Commands

Profile management:

```powershell
Update-Profile
Update-PowerShell
reload-profile
ep
```

Module maintenance:

```powershell
Update-Modules
Update-Modules -Name Pester
Update-Modules -AllowPrerelease -WhatIf
```

`Update-Modules` checks installed modules, reports current/latest versions, supports prerelease checks, and removes older side-by-side versions after successful updates.

Shell helpers:

```powershell
ll
uptime
Get-PubIP
Test-PSGalleryReachable
cpy "text"
pst
agyrc
```

Stock lookup:

```powershell
Get-StockPrice
Get-StockPrice -Symbol MSFT
```

`Get-StockPrice` defaults to `SPCX` and only calls the finance API when you run it.

Git shortcuts:

```powershell
gs
ga
gc "message"
gp
gcl https://github.com/user/repo
gcom "message"
lazyg "message"
```

Windows-only helpers:

```powershell
admin
sys
winutil
Search-RegistryUninstallKey -SearchFor "PowerShell"
```

Interactive shell behavior:

- PSReadLine colors, history de-duplication, key handlers, prediction source, and secret filtering stay enabled when PSReadLine is available.
- Native argument completions are registered for `git`, `npm`, `deno`, and `dotnet` when applicable.

## Development

Parse scripts without loading the profile:

```powershell
pwsh -NoProfile -Command '$files = "Microsoft.PowerShell_profile.ps1","setup.ps1"; foreach ($file in $files) { $tokens = $null; $errors = $null; [System.Management.Automation.Language.Parser]::ParseFile((Resolve-Path $file), [ref]$tokens, [ref]$errors) | Out-Null; if ($errors) { $errors; exit 1 } }'
```

Run PSScriptAnalyzer when available:

```powershell
pwsh -NoProfile -Command "Invoke-ScriptAnalyzer -Path . -Recurse"
```

## Notes

- `Microsoft.PowerShell_profile.ps1` is the source profile copied to `$PROFILE`.
- Personal aliases and machine-specific functions belong in a separate local profile.
- Startup should stay free of optional app installers, automatic finance API calls, screenshots, and workstation bootstrap logic.
