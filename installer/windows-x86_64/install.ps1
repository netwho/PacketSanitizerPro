# =============================================================================
# PacketSanitizer Installer for Windows (x86_64)
# =============================================================================
#
# Supports:
#   - Installing v.0.1.2 (latest) for Wireshark 4.6.x or 5.0.x
#   - Detecting an already-installed version
#   - Upgrading and uninstalling
#
# Plugin directory:
#   Personal:  %APPDATA%\Wireshark\plugins\<version>\<type>\
#   System:    C:\Program Files\Wireshark\plugins\<version>\<type>\
#   <type> is "epan" on Wireshark 4.x and "ui" on Wireshark 5.x (UI plugin).
#
# Usage:
#   Right-click -> "Run with PowerShell"
#   or: .\install.bat
# =============================================================================

$ErrorActionPreference = "Stop"

$ScriptDir  = Split-Path -Parent $MyInvocation.MyCommand.Path
$PluginName = "packetsanitizer.dll"

Write-Host ""
Write-Host "===========================================================" -ForegroundColor Cyan
Write-Host "      PacketSanitizer Installer for Windows                " -ForegroundColor Cyan
Write-Host "      x86_64 (64-bit Intel/AMD)                            " -ForegroundColor Cyan
Write-Host "      Available: v.0.1.2 (WS 4.6/5.0)                      " -ForegroundColor Cyan
Write-Host "===========================================================" -ForegroundColor Cyan
Write-Host ""

# --- Warn if launched directly (e.g. double-click) instead of from a Command Prompt ---
$parentProcess = (Get-CimInstance Win32_Process -Filter "ProcessId=$PID" -ErrorAction SilentlyContinue).ParentProcessId
$parentName    = (Get-Process -Id $parentProcess -ErrorAction SilentlyContinue).ProcessName
if ($parentName -notmatch '^(cmd|powershell|pwsh|WindowsTerminal)$') {
    Write-Host "  !! IMPORTANT: Run this installer from a Command Prompt window !!" -ForegroundColor Red
    Write-Host "     If you double-clicked this file you may miss interactive"      -ForegroundColor Yellow
    Write-Host "     prompts and the window may close before you can read them."    -ForegroundColor Yellow
    Write-Host ""
    Write-Host "     How to run correctly:"                                          -ForegroundColor White
    Write-Host "       1. Open Command Prompt  (search: cmd)"                       -ForegroundColor White
    Write-Host "       2. cd /d `"$ScriptDir`""                                     -ForegroundColor White
    Write-Host "       3. install.bat"                                               -ForegroundColor White
    Write-Host ""
    Write-Host "     Continuing anyway in 5 seconds..." -ForegroundColor Yellow
    Start-Sleep -Seconds 5
    Write-Host ""
}

# =============================================================================
# PREREQUISITES CHECK
# =============================================================================
Write-Host "Checking prerequisites..." -ForegroundColor White
Write-Host ""

# --- OS Detection ---
$osBuild   = [System.Environment]::OSVersion.Version.Build
$osName    = if ($osBuild -ge 22000) { "Windows 11" } elseif ($osBuild -ge 10240) { "Windows 10" } else { "Windows (older)" }
$osArch    = if ([System.Environment]::Is64BitOperatingSystem) { "x86_64 (64-bit)" } else { "x86 (32-bit)" }
Write-Host "  OS              : " -NoNewline; Write-Host "$osName  build $osBuild  $osArch" -ForegroundColor Cyan
if (-not [System.Environment]::Is64BitOperatingSystem) {
    Write-Host "  [WARN] This installer is for 64-bit Windows only." -ForegroundColor Red
}

# --- VC++ Runtime ---
$vcFound   = $false
$vcVersion = $null
foreach ($kp in @(
    "HKLM:\SOFTWARE\Microsoft\VisualStudio\14.0\VC\Runtimes\X64",
    "HKLM:\SOFTWARE\WOW6432Node\Microsoft\VisualStudio\14.0\VC\Runtimes\X64"
)) {
    if (Test-Path $kp) {
        try {
            $vcVersion = (Get-ItemProperty $kp -ErrorAction SilentlyContinue).Version
            if ($vcVersion) { $vcFound = $true; break }
        } catch {}
    }
}
if ($vcFound) {
    Write-Host "  VC++ 2022 x64   : " -NoNewline; Write-Host "[FOUND] $vcVersion" -ForegroundColor Green
} else {
    Write-Host "  VC++ 2022 x64   : " -NoNewline; Write-Host "[NOT FOUND] Required for PacketSanitizer to load" -ForegroundColor Red
    Write-Host "                    Install from: https://aka.ms/vs/17/release/vc_redist.x64.exe" -ForegroundColor Yellow
}

# --- Verify plugin binary in this installer ---
Write-Host ""
Write-Host "  Plugin binary in this installer:"
$binFolder = Join-Path $ScriptDir "v.0.1.2"
$anyBinary = $false
foreach ($b in @($PluginName, "packetsanitizer-ws50.dll")) {
    $f = Join-Path $binFolder $b
    if (Test-Path $f) {
        $sz = [math]::Round((Get-Item $f).Length / 1KB)
        Write-Host "    v.0.1.2\$b : " -NoNewline; Write-Host "[FOUND]  ($sz KB)" -ForegroundColor Green
        $anyBinary = $true
    } else {
        Write-Host "    v.0.1.2\$b : " -NoNewline; Write-Host "[MISSING]" -ForegroundColor Yellow
    }
}
if (-not $anyBinary) {
    Write-Host ""
    Write-Host "  Error: Plugin binaries are missing from this installer package." -ForegroundColor Red
    Read-Host "  Press Enter to exit"; exit 1
}

# --- Detect Wireshark ---
Write-Host ""
Write-Host "  Searching for Wireshark:"
$WsVersion     = $null
$WiresharkPath = $null

$wsSearchPaths = @(
    "$env:ProgramFiles\Wireshark",
    "${env:ProgramFiles(x86)}\Wireshark",
    "$env:LOCALAPPDATA\Programs\Wireshark"
)
foreach ($path in $wsSearchPaths) {
    $exe = "$path\Wireshark.exe"
    if (Test-Path $exe) {
        Write-Host "    $exe : " -NoNewline; Write-Host "[FOUND]" -ForegroundColor Green
        $WiresharkPath = $path
        break
    } else {
        Write-Host "    $exe : " -NoNewline; Write-Host "[not found]" -ForegroundColor DarkGray
    }
}

if ($WiresharkPath) {
    try {
        $vi = (Get-Item "$WiresharkPath\Wireshark.exe").VersionInfo
        $WsVersion = "$($vi.FileMajorPart).$($vi.FileMinorPart).$($vi.FileBuildPart)"
        Write-Host "    Version from EXE metadata: " -NoNewline; Write-Host $WsVersion -ForegroundColor Cyan
    } catch {
        Write-Host "    Could not read EXE version metadata." -ForegroundColor Yellow
    }
}

if (-not $WsVersion) {
    $tshark = Get-Command "tshark" -ErrorAction SilentlyContinue
    if ($tshark) {
        try {
            $out = & tshark --version 2>&1 | Select-Object -First 1
            if ($out -match '(\d+\.\d+\.\d+)') {
                $WsVersion = $Matches[1]
                Write-Host "    Version from tshark: " -NoNewline; Write-Host $WsVersion -ForegroundColor Cyan
            }
        } catch {}
    }
}

if (-not $WsVersion) {
    Write-Host ""
    Write-Host "  [WARN] Could not detect Wireshark version automatically." -ForegroundColor Yellow
    $inp = Read-Host "  Enter Wireshark major.minor version (e.g., 4.6)"
    $WsVersion = "$inp.0"
}

$WsMajor      = $WsVersion.Split('.')[0]
$WsMinor      = $WsVersion.Split('.')[1]
$PluginPathId = "$WsMajor.$WsMinor"

# Wireshark 5.x loads menu plugins as UI plugins from <version>\ui; 4.x from <version>\epan.
if ([int]$WsMajor -ge 5) { $PluginKind = "ui";   $OtherKind = "epan"; $BinName = "packetsanitizer-ws50.dll" }
else                     { $PluginKind = "epan"; $OtherKind = "ui";   $BinName = $PluginName }
if ("$WsMajor.$WsMinor" -ne "4.6" -and "$WsMajor.$WsMinor" -ne "5.0") {
    Write-Host ""
    Write-Host "  [WARN] The binaries are built against Wireshark 4.6.x and 5.0.x." -ForegroundColor Yellow
    Write-Host "         Your version: $WsVersion -- the plugin may fail to load." -ForegroundColor Yellow
    $force = Read-Host "  Install anyway? [y/N]"
    if ($force -ne "y" -and $force -ne "Y") {
        Write-Host "Installation cancelled."
        Read-Host "Press Enter to exit"; exit 1
    }
}

# --- Determine plugin directory ---
Write-Host ""
Write-Host "  Searching for plugin directory (version folder name):"
$foundPathId = $null

$searchBases = @(
    $(if ($WiresharkPath) { "$WiresharkPath\plugins" } else { $null }),
    "$env:APPDATA\Wireshark\plugins",
    "$env:LOCALAPPDATA\Wireshark\plugins"
) | Where-Object { $_ }

foreach ($base in $searchBases) {
    if (Test-Path $base) {
        $dirs = Get-ChildItem $base -Directory -ErrorAction SilentlyContinue
        if ($dirs) {
            foreach ($d in $dirs) {
                $match = $d.Name -match "^$WsMajor[\.\-]$WsMinor$"
                $label = if ($match) { "[MATCH]" } else { "       " }
                $color = if ($match) { "Green"   } else { "DarkGray" }
                Write-Host "    $base\$($d.Name)  $label" -ForegroundColor $color
                if ($match -and -not $foundPathId) { $foundPathId = $d.Name }
            }
        } else {
            Write-Host "    $base  (empty)" -ForegroundColor DarkGray
        }
    } else {
        Write-Host "    $base  (does not exist)" -ForegroundColor DarkGray
    }
}

if ($foundPathId) {
    $PluginPathId = $foundPathId
    Write-Host "    => Using plugin path ID: " -NoNewline; Write-Host $PluginPathId -ForegroundColor Cyan
} else {
    Write-Host "    => No existing version directory found; will use default: " -NoNewline
    Write-Host $PluginPathId -ForegroundColor Yellow
    Write-Host "       If the plugin does not load, check: Help > About Wireshark > Folders > Personal Plugins" -ForegroundColor Yellow
}

$PersonalPluginDir = "$env:APPDATA\Wireshark\plugins\$PluginPathId\$PluginKind"
$SystemPluginDir   = if ($WiresharkPath) { "$WiresharkPath\plugins\$PluginPathId\$PluginKind" } else { $null }

# --- Detect currently installed version ---
Write-Host ""
Write-Host "  Checking for existing PacketSanitizer installation:"
$InstalledVersion = $null
$InstalledPath    = $null

$allCheckDirs = @(
    $PersonalPluginDir,
    "$env:LOCALAPPDATA\Wireshark\plugins\$PluginPathId\$PluginKind",
    $SystemPluginDir
) | Where-Object { $_ }

foreach ($dir in $allCheckDirs) {
    $candidate = "$dir\$PluginName"
    if (Test-Path $candidate) {
        Write-Host "    $candidate : " -NoNewline; Write-Host "[FOUND]" -ForegroundColor Green
        $InstalledPath = $candidate
        try {
            $bytes = [System.IO.File]::ReadAllBytes($InstalledPath)
            $text  = [System.Text.Encoding]::ASCII.GetString($bytes)
            if ($text -match 'PacketSanitizer Pro v\.(\d+\.\d+\.\d+)') {
                $InstalledVersion = $Matches[1]
                Write-Host "    Embedded version string: " -NoNewline; Write-Host "v.$InstalledVersion" -ForegroundColor Cyan
            } else {
                Write-Host "    (no version string found in binary)" -ForegroundColor Yellow
            }
        } catch {
            Write-Host "    (could not read binary for version check)" -ForegroundColor Yellow
        }
        break
    } else {
        Write-Host "    $candidate : " -NoNewline; Write-Host "[not found]" -ForegroundColor DarkGray
    }
}
if (-not $InstalledPath) {
    Write-Host "    No existing installation found." -ForegroundColor DarkGray
}

# --- Prerequisites summary ---
Write-Host ""
Write-Host "-----------------------------------------------------------" -ForegroundColor DarkGray
Write-Host "  Prerequisites Summary" -ForegroundColor White
Write-Host "-----------------------------------------------------------" -ForegroundColor DarkGray
Write-Host "  OS              : $osName  build $osBuild  $osArch"
Write-Host "  VC++ 2022 x64   : " -NoNewline
if ($vcFound) { Write-Host "OK ($vcVersion)" -ForegroundColor Green } else { Write-Host "NOT FOUND  (required)" -ForegroundColor Red }
Write-Host "  Wireshark       : " -NoNewline
if ($WiresharkPath) { Write-Host "Found at $WiresharkPath" -ForegroundColor Green } else { Write-Host "Not found in standard locations" -ForegroundColor Yellow }
Write-Host "  Wireshark ver   : " -NoNewline; Write-Host "$WsVersion  (plugin API: $PluginPathId)" -ForegroundColor Cyan
Write-Host "  Plugin binary   : v.0.1.2\$BinName"
Write-Host "  Installed now   : " -NoNewline
if ($InstalledVersion) { Write-Host "v.$InstalledVersion  at $InstalledPath" -ForegroundColor Cyan } else { Write-Host "None" -ForegroundColor DarkGray }
Write-Host "-----------------------------------------------------------" -ForegroundColor DarkGray

# --- Main menu ---
Write-Host ""
Write-Host "What would you like to do?"
Write-Host ""
Write-Host "  i) Install / upgrade" -ForegroundColor Green
Write-Host "  u) Uninstall"          -ForegroundColor Red
Write-Host "  q) Quit"               -ForegroundColor Yellow
Write-Host ""
$action = Read-Host "Choice [i]"
if (-not $action) { $action = "i" }

switch ($action.ToLower()) {
    "u" {
        if (-not $InstalledPath) {
            Write-Host "`nPacketSanitizer is not currently installed." -ForegroundColor Yellow
            Read-Host "Press Enter to exit"; exit 0
        }
        Write-Host "`nRemove: $InstalledPath" -ForegroundColor Cyan
        $confirm = Read-Host "Confirm uninstall? [y/N]"
        if ($confirm -eq "y" -or $confirm -eq "Y") {
            Remove-Item $InstalledPath -Force
            Write-Host "`nPacketSanitizer v.$InstalledVersion uninstalled successfully." -ForegroundColor Green
        } else {
            Write-Host "Uninstall cancelled."
        }
        Read-Host "Press Enter to exit"; exit 0
    }
    "q" { Write-Host "Bye."; Read-Host "Press Enter to exit"; exit 0 }
    { $_ -eq "i" -or $_ -eq "" } { }
    default {
        Write-Host "Invalid choice." -ForegroundColor Red
        Read-Host "Press Enter to exit"; exit 1
    }
}

# --- Locate binary ---
$PluginFile = Join-Path $ScriptDir "v.0.1.2\$BinName"
if (-not (Test-Path $PluginFile)) {
    Write-Host "Error: Binary not found: $PluginFile" -ForegroundColor Red
    Read-Host "Press Enter to exit"; exit 1
}

$fileInfo = Get-Item $PluginFile
Write-Host ""
Write-Host "[OK] " -ForegroundColor Green -NoNewline
Write-Host "Selected: PacketSanitizer v.0.1.2 $BinName ($([math]::Round($fileInfo.Length / 1KB)) KB)"

# --- Choose install location ---
Write-Host ""
Write-Host "Where would you like to install?"
Write-Host ""
Write-Host "  1) Personal directory (recommended)" -ForegroundColor White
Write-Host "     $PersonalPluginDir"               -ForegroundColor Gray
if ($SystemPluginDir) {
    Write-Host ""
    Write-Host "  2) System directory (may require admin)" -ForegroundColor White
    Write-Host "     $SystemPluginDir"                    -ForegroundColor Gray
}
Write-Host ""
$locChoice = Read-Host "Choice [1]"
if (-not $locChoice) { $locChoice = "1" }

$InstallDir = if ($locChoice -eq "2" -and $SystemPluginDir) { $SystemPluginDir } else { $PersonalPluginDir }

# --- Install ---
Write-Host ""
Write-Host "Installing to: $InstallDir" -ForegroundColor Cyan

if (-not (Test-Path $InstallDir)) {
    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
}
Copy-Item $PluginFile "$InstallDir\$PluginName" -Force

# Unblock if downloaded from internet
try { Unblock-File "$InstallDir\$PluginName" -ErrorAction SilentlyContinue } catch {}

# --- Remove a copy in the wrong type folder (e.g. epan left over after upgrading to WS 5) ---
foreach ($base in @("$env:APPDATA\Wireshark\plugins", "$env:LOCALAPPDATA\Wireshark\plugins")) {
    $stray = "$base\$PluginPathId\$OtherKind\$PluginName"
    if (Test-Path $stray) {
        Write-Host ""
        Write-Host "Found a copy in the wrong folder for Wireshark $($WsMajor).$($WsMinor):" -ForegroundColor Yellow
        Write-Host "  $stray"
        $rm = Read-Host "Remove it? [Y/n]"
        if ($rm -ne "n" -and $rm -ne "N") { Remove-Item $stray -Force; Write-Host "  [OK] Removed" -ForegroundColor Green }
    }
}

# --- Verify ---
if (Test-Path "$InstallDir\$PluginName") {
    Write-Host ""
    Write-Host "===========================================================" -ForegroundColor Green
    Write-Host "      Installation successful!" -ForegroundColor Green
    Write-Host "===========================================================" -ForegroundColor Green
    Write-Host ""
    Write-Host "  Installed:  PacketSanitizer v.0.1.2" -ForegroundColor Cyan
    Write-Host "  Location:   $InstallDir\$PluginName"
    Write-Host ""
    Write-Host "  Next steps:"
    Write-Host "  1. Restart Wireshark (if running)"
    Write-Host "  2. Open a PCAP/PCAPNG capture file"
    Write-Host "  3. Look for PacketSanitizer in the Tools menu"
    Write-Host ""

    if (-not $vcFound) {
        Write-Host ""
        Write-Host "  [WARN] VC++ 2022 Redistributable (x64) was not detected." -ForegroundColor Red
        Write-Host "         If PacketSanitizer fails to load, install it from:" -ForegroundColor Yellow
        Write-Host "         https://aka.ms/vs/17/release/vc_redist.x64.exe"    -ForegroundColor Yellow
        Write-Host ""
    }

    Write-Host "  To uninstall, run this script again and choose 'u'."
    Write-Host ""
} else {
    Write-Host "Error: Installation failed." -ForegroundColor Red
    Read-Host "Press Enter to exit"; exit 1
}

Read-Host "Press Enter to exit"
