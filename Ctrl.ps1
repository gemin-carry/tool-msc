Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing

Add-Type @"
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;

public class WinApiHelper {
    public delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);

    [DllImport("user32.dll")]
    public static extern bool SetProcessDPIAware();

    [DllImport("user32.dll")]
    public static extern bool RegisterHotKey(IntPtr hWnd, int id, uint fsModifiers, uint vk);

    [DllImport("user32.dll")]
    public static extern bool UnregisterHotKey(IntPtr hWnd, int id);

    [DllImport("user32.dll")]
    public static extern bool EnumWindows(EnumWindowsProc lpEnumFunc, IntPtr lParam);

    [DllImport("user32.dll")]
    public static extern bool IsWindowVisible(IntPtr hWnd);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    public static extern int GetWindowText(IntPtr hWnd, StringBuilder lpString, int nMaxCount);

    [DllImport("user32.dll")]
    public static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);

    [DllImport("user32.dll")]
    public static extern IntPtr GetWindow(IntPtr hWnd, uint uCmd);

    [DllImport("user32.dll")]
    public static extern IntPtr GetWindowLongPtr(IntPtr hWnd, int nIndex);

    [DllImport("user32.dll")]
    public static extern bool SetWindowDisplayAffinity(IntPtr hWnd, uint dwAffinity);

    [DllImport("user32.dll")]
    public static extern bool PostMessage(IntPtr hWnd, uint Msg, IntPtr wParam, IntPtr lParam);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Ansi)]
    public static extern IntPtr CreateFileMappingA(IntPtr hFile, IntPtr lpFileMappingAttributes, uint flProtect, uint dwMaximumSizeHigh, uint dwMaximumSizeLow, string lpName);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern IntPtr MapViewOfFile(IntPtr hFileMappingObject, uint dwDesiredAccess, uint dwFileOffsetHigh, uint dwFileOffsetLow, UIntPtr dwNumberOfBytesToMap);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool UnmapViewOfFile(IntPtr lpBaseAddress);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern IntPtr OpenProcess(uint dwDesiredAccess, bool bInheritHandle, uint dwProcessId);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool IsWow64Process(IntPtr hProcess, out bool Wow64Process);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern IntPtr VirtualAllocEx(IntPtr hProcess, IntPtr lpAddress, UIntPtr dwSize, uint flAllocationType, uint flProtect);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool WriteProcessMemory(IntPtr hProcess, IntPtr lpBaseAddress, byte[] lpBuffer, UIntPtr nSize, out UIntPtr lpNumberOfBytesWritten);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern IntPtr CreateRemoteThread(IntPtr hProcess, IntPtr lpThreadAttributes, UIntPtr dwStackSize, IntPtr lpStartAddress, IntPtr lpParameter, uint dwCreationFlags, out uint lpThreadId);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern uint WaitForSingleObject(IntPtr hHandle, uint dwMilliseconds);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool GetExitCodeThread(IntPtr hThread, out uint lpExitCode);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool VirtualFreeEx(IntPtr hProcess, IntPtr lpAddress, UIntPtr dwSize, uint dwFreeType);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool CloseHandle(IntPtr hObject);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern IntPtr GetModuleHandle(string lpModuleName);

    [DllImport("kernel32.dll", CharSet = CharSet.Ansi, SetLastError = true)]
    public static extern IntPtr GetProcAddress(IntPtr hModule, string lpProcName);

    public const uint WM_CLOSE = 0x0010;
    public const uint WDA_NONE = 0x00000000;
    public const uint WDA_EXCLUDEFROMCAPTURE = 0x00000011;

    public const int GWL_STYLE = -16;
    public const int GWL_EXSTYLE = -20;
    public const long WS_VISIBLE = 0x10000000L;
    public const long WS_CHILD = 0x40000000L;
    public const long WS_EX_TOOLWINDOW = 0x00000080L;
    public const uint GW_OWNER = 4;

    public const uint PAGE_READWRITE = 0x04;
    public const uint FILE_MAP_WRITE = 0x0002;
    public const uint PROCESS_CREATE_THREAD = 0x0002;
    public const uint PROCESS_QUERY_INFORMATION = 0x0400;
    public const uint PROCESS_VM_OPERATION = 0x0008;
    public const uint PROCESS_VM_WRITE = 0x0020;
    public const uint PROCESS_VM_READ = 0x0010;
    public const uint MEM_COMMIT = 0x1000;
    public const uint MEM_RESERVE = 0x2000;
    public const uint MEM_RELEASE = 0x8000;
    public const uint WAIT_OBJECT_0 = 0x00000000;

    public static string GenerateEvanescoMappingName(uint processId) {
        string input = "evanesco" + processId.ToString();
        byte[] data = Encoding.UTF8.GetBytes(input);
        uint hash = 2166136261u;
        const uint prime = 16777619u;
        for (int i = 0; i < data.Length; i++) {
            hash ^= data[i];
            hash *= prime;
        }
        return hash.ToString("X8");
    }

    public static List<Tuple<IntPtr, uint, string>> GetTaskbarLikeWindows(uint ownProcessId) {
        var result = new List<Tuple<IntPtr, uint, string>>();
        EnumWindows((hWnd, lParam) => {
            if (!IsWindowVisible(hWnd)) return true;

            StringBuilder sb = new StringBuilder(256);
            if (GetWindowText(hWnd, sb, sb.Capacity) <= 0) return true;
            string title = sb.ToString().Trim();
            if (string.IsNullOrEmpty(title)) return true;

            if (GetWindow(hWnd, GW_OWNER) != IntPtr.Zero) return true;

            long style = GetWindowLongPtr(hWnd, GWL_STYLE).ToInt64();
            long exStyle = GetWindowLongPtr(hWnd, GWL_EXSTYLE).ToInt64();
            if ((style & WS_VISIBLE) == 0 || (style & WS_CHILD) != 0 || (exStyle & WS_EX_TOOLWINDOW) != 0) {
                return true;
            }

            uint winProcessId = 0;
            GetWindowThreadProcessId(hWnd, out winProcessId);
            if (winProcessId <= 4 || winProcessId == ownProcessId) return true;

            result.Add(Tuple.Create(hWnd, winProcessId, title));
            return true;
        }, IntPtr.Zero);
        return result;
    }
}
"@
[void][WinApiHelper]::SetProcessDPIAware()

# --- Admin-Pruefung ---
$istAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

if (-not $istAdmin) {
    $scriptPath = if ($PSCommandPath) { $PSCommandPath } else { [System.Environment]::GetCommandLineArgs()[0] }
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = if ($scriptPath -like "*.ps1") { "powershell.exe" } else { $scriptPath }
    if ($scriptPath -like "*.ps1") {
        $psi.Arguments = "-NoProfile -ExecutionPolicy Bypass -File `"$scriptPath`""
    }
    $psi.Verb = "RunAs"
    try {
        [System.Diagnostics.Process]::Start($psi) | Out-Null
    } catch {
        [System.Windows.Forms.MessageBox]::Show(
            "Administratorrechte werden benoetigt, um den Dienst zu verwalten.",
            "Hinweis",
            [System.Windows.Forms.MessageBoxButtons]::OK,
            [System.Windows.Forms.MessageBoxIcon]::Warning
        ) | Out-Null
    }
    exit
}

$ServiceName = "VeyonService"
$TargetPort = 11100
$RulePortName = "Service_Rule_Port_11100"
$RuleSubnetPrefix = "Service_Rule_Subnet"

# Systemprozesse, die aus der Liste ausgeblendet bleiben
$AusgeschlosseneProzesse = @("explorer")
$AusgeschlosseneTitel = @("*Datei-Explorer*", "*Explorer*")

# Standardmaessig nicht vorangehaekte Programme
$StandardAusnahmeProzesse = @("onenote", "ms-teams", "teams")
$StandardAusnahmeTitel = @("*OneNote*", "*Microsoft Teams*", "*Teams*")
$script:AktivMaskierteProzessIds = @{}
$script:GespeicherteAuswahlPids = @{}

# Farbpalette (Dunkles Design + Konsolenansicht)
$bgMain      = [System.Drawing.Color]::FromArgb(24, 27, 32)
$bgPanel     = [System.Drawing.Color]::FromArgb(34, 38, 46)
$bgConsole   = [System.Drawing.Color]::FromArgb(12, 12, 12)
$fgText      = [System.Drawing.Color]::FromArgb(235, 238, 245)
$fgMuted     = [System.Drawing.Color]::FromArgb(155, 163, 178)
$fgConsole   = [System.Drawing.Color]::FromArgb(230, 230, 230)
$accentGreen = [System.Drawing.Color]::FromArgb(35, 134, 54)
$accentRed   = [System.Drawing.Color]::FromArgb(185, 45, 45)
$accentBlue  = [System.Drawing.Color]::FromArgb(37, 99, 235)
$accentSlate = [System.Drawing.Color]::FromArgb(55, 62, 75)

function Hole-EigeneProcessId {
    return [uint32]([System.Diagnostics.Process]::GetCurrentProcess().Id)
}

function Hole-DienstStatusText {
    try {
        $svc = Get-Service -Name $ServiceName -ErrorAction Stop
        $startTyp = (Get-CimInstance -ClassName Win32_Service -Filter "Name='$ServiceName'" -ErrorAction Stop).StartMode
        $anzahlAktiv = $script:AktivMaskierteProzessIds.Count
        $maskText = if ($anzahlAktiv -gt 0) { "AKTIV ($anzahlAktiv ausgeblendet)" } else { "NUR EIGENES FENSTER VERBORGEN" }
        return "Dienst: $($svc.Status) ($startTyp)  |  Port $TargetPort + Subnetz  |  Capture: $maskText"
    } catch {
        return "Dienst: Nicht gefunden  |  Capture: NUR EIGENES FENSTER VERBORGEN"
    }
}

function Schreibe-Log([string]$Text) {
    $txtAusgabe.AppendText($Text)
    $txtAusgabe.SelectionStart = $txtAusgabe.Text.Length
    $txtAusgabe.ScrollToCaret()
}

function Formatiere-VerstaendlichenNamen([string]$ProcName, [string]$Titel) {
    $p = if ($ProcName) { $ProcName.ToLower() } else { "" }
    $t = if ($Titel) { $Titel.Trim() } else { "" }

    if ($p -eq "systemsettings" -or $t -eq "Einstellungen") { return "Einstellungen" }
    if ($p -eq "applicationframehost" -and $t -eq "Einstellungen") { return "Einstellungen" }
    if ($p -eq "textinputhost" -or $t -like "*Eingabeerfahrung*") { return "Windows-Eingabeerfahrung" }
    if ($p -eq "windowsterminal" -or $t -like "*Windows PowerShell*") { return "Windows PowerShell" }
    if ($p -eq "powershell" -or $t -like "*PowerShell*") { return "PowerShell" }
    if ($p -eq "brave" -or $t -like "*- Brave*") { return "Brave Browser" }
    if ($p -eq "chrome" -or $t -like "*- Google Chrome*") { return "Google Chrome" }
    if ($p -eq "msedge" -or $t -like "*- Microsoft Edge*") { return "Microsoft Edge" }
    if ($p -eq "powerpnt" -or $t -like "*PowerPoint*") { return "PowerPoint" }
    if ($p -eq "winword" -or $t -like "*Word*") { return "Word" }
    if ($p -eq "excel" -or $t -like "*Excel*") { return "Excel" }
    if ($p -eq "onenote" -or $t -like "*OneNote*") { return "OneNote" }
    if ($p -in @("ms-teams", "teams") -or $t -like "*Teams*") { return "Microsoft Teams" }

    if ($t -like "*- *") {
        $teile = $t.Split("-")
        $letzter = $teile[$teile.Count - 1].Trim()
        if ($letzter.Length -ge 2) { return $letzter }
    }

    if (-not [string]::IsNullOrWhiteSpace($t)) { return $t }
    return $ProcName
}

function Ist-KomplettAusgeschlossen([string]$ProcName, [string]$Titel) {
    $p = if ($ProcName) { $ProcName.ToLower() } else { "" }
    if ($AusgeschlosseneProzesse -contains $p) { return $true }
    foreach ($muster in $AusgeschlosseneTitel) {
        if ($Titel -like $muster) { return $true }
    }
    return $false
}

function Ist-StandardAusnahme([uint32]$TargetProcessId, [string]$Titel) {
    foreach ($muster in $StandardAusnahmeTitel) {
        if ($Titel -like $muster) { return $true }
    }
    try {
        $proc = Get-Process -Id $TargetProcessId -ErrorAction SilentlyContinue
        if ($proc) {
            $name = $proc.ProcessName.ToLower()
            if ($StandardAusnahmeProzesse -contains $name) { return $true }
        }
    } catch {}
    return $false
}

function Hole-LaufendeFensterEintraege {
    $liste = New-Object System.Collections.ArrayList
    $eigeneProzessId = Hole-EigeneProcessId
    $windows = [WinApiHelper]::GetTaskbarLikeWindows($eigeneProzessId)
    $geseheneNamen = @{}

    foreach ($w in $windows) {
        $hWnd = $w.Item1
        $zielProzessId = [uint32]$w.Item2
        $titel = $w.Item3

        $procName = "Unbekannt"
        try {
            $p = Get-Process -Id $zielProzessId -ErrorAction SilentlyContinue
            if ($p) { $procName = $p.ProcessName }
        } catch {}

        if (Ist-KomplettAusgeschlossen -ProcName $procName -Titel $titel) { continue }

        $klarerName = Formatiere-VerstaendlichenNamen -ProcName $procName -Titel $titel
        if ($geseheneNamen.ContainsKey($klarerName)) { continue }
        $geseheneNamen[$klarerName] = $true

        $istBereitsMaskiert = $script:AktivMaskierteProzessIds.ContainsKey($zielProzessId)
        $hatGespeicherteAuswahl = $script:GespeicherteAuswahlPids.ContainsKey($zielProzessId)

        $sollAngehaktSein = if ($istBereitsMaskiert) {
            $true
        } elseif ($hatGespeicherteAuswahl) {
            [bool]$script:GespeicherteAuswahlPids[$zielProzessId]
        } else {
            -not (Ist-StandardAusnahme -TargetProcessId $zielProzessId -Titel $titel)
        }

        [void]$liste.Add([PSCustomObject]@{
            Handle        = $hWnd
            ProcessId     = $zielProzessId
            ProcessName   = $procName
            Title         = $titel
            Checked       = $sollAngehaktSein
            Display       = $klarerName
        })
    }

    return $liste
}

function Suche-InvisibilisDll([bool]$Is64Bit) {
    $dllName = if ($Is64Bit) { "Invisibilis64.dll" } else { "Invisibilis32.dll" }
    $unterOrdner = "resources"

    $exeDir = ""
    try {
        $mainModule = [System.Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
        if ($mainModule) { $exeDir = Split-Path -Parent $mainModule }
    } catch {}

    $basisOrdner = @(
        $exeDir,
        (Split-Path -Parent ([System.Environment]::GetCommandLineArgs()[0])),
        $PSScriptRoot,
        (Get-Location).Path
    ) | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Select-Object -Unique

    $suchPfade = @()
    foreach ($ordner in $basisOrdner) {
        $suchPfade += (Join-Path (Join-Path $ordner $unterOrdner) $dllName)
        $suchPfade += (Join-Path (Join-Path (Join-Path $ordner "ToolMCS") $unterOrdner) $dllName)
    }
    foreach ($ordner in $basisOrdner) {
        $suchPfade += (Join-Path $ordner $dllName)
    }

    foreach ($pfad in ($suchPfade | Select-Object -Unique)) {
        if (Test-Path $pfad) {
            return $pfad
        }
    }
    return $null
}

function Sende-EvanescoCaptureFlag([uint32]$TargetProcessId, [bool]$HideFromCapture) {
    $hProc = [WinApiHelper]::OpenProcess(
        ([WinApiHelper]::PROCESS_CREATE_THREAD -bor
         [WinApiHelper]::PROCESS_QUERY_INFORMATION -bor
         [WinApiHelper]::PROCESS_VM_OPERATION -bor
         [WinApiHelper]::PROCESS_VM_WRITE -bor
         [WinApiHelper]::PROCESS_VM_READ),
        $false,
        $TargetProcessId
    )
    if ($hProc -eq [IntPtr]::Zero) {
        return "OpenProcess fehlgeschlagen (Code $([System.Runtime.InteropServices.Marshal]::GetLastWin32Error()))"
    }

    try {
        $isWow64 = $false
        if (-not [WinApiHelper]::IsWow64Process($hProc, [ref]$isWow64)) {
            return "IsWow64Process fehlgeschlagen"
        }
        $is64BitTarget = [Environment]::Is64BitOperatingSystem -and (-not $isWow64)

        $dllPath = Suche-InvisibilisDll -Is64Bit $is64BitTarget
        if (-not $dllPath) {
            $fehlendeDll = if ($is64BitTarget) { "Invisibilis64.dll" } else { "Invisibilis32.dll" }
            return "$fehlendeDll nicht gefunden"
        }

        $mapName = [WinApiHelper]::GenerateEvanescoMappingName($TargetProcessId)
        [uint32]$flags = if ($HideFromCapture) { 0 } else { 1 }
        $flagBytes = [BitConverter]::GetBytes($flags)

        $hMap = [WinApiHelper]::CreateFileMappingA(
            [IntPtr](-1),
            [IntPtr]::Zero,
            [WinApiHelper]::PAGE_READWRITE,
            0,
            [uint32]$flagBytes.Length,
            $mapName
        )
        if ($hMap -eq [IntPtr]::Zero) { return "CreateFileMappingA fehlgeschlagen" }

        try {
            $pView = [WinApiHelper]::MapViewOfFile($hMap, [WinApiHelper]::FILE_MAP_WRITE, 0, 0, [UIntPtr]::Zero)
            if ($pView -eq [IntPtr]::Zero) { return "MapViewOfFile fehlgeschlagen" }

            try {
                [System.Runtime.InteropServices.Marshal]::Copy($flagBytes, 0, $pView, $flagBytes.Length)
            } finally {
                [WinApiHelper]::UnmapViewOfFile($pView) | Out-Null
            }

            $wideBytes = [System.Text.Encoding]::Unicode.GetBytes($dllPath + [char]0)
            $remoteMem = [WinApiHelper]::VirtualAllocEx(
                $hProc,
                [IntPtr]::Zero,
                [UIntPtr]::new([uint64]$wideBytes.Length),
                ([WinApiHelper]::MEM_COMMIT -bor [WinApiHelper]::MEM_RESERVE),
                [WinApiHelper]::PAGE_READWRITE
            )
            if ($remoteMem -eq [IntPtr]::Zero) { return "VirtualAllocEx fehlgeschlagen" }

            try {
                [UIntPtr]$written = [UIntPtr]::Zero
                if (-not [WinApiHelper]::WriteProcessMemory($hProc, $remoteMem, $wideBytes, [UIntPtr]::new([uint64]$wideBytes.Length), [ref]$written)) {
                    return "WriteProcessMemory fehlgeschlagen"
                }

                $hKernel32 = [WinApiHelper]::GetModuleHandle("kernel32.dll")
                $loadLibAddr = [WinApiHelper]::GetProcAddress($hKernel32, "LoadLibraryW")
                if ($loadLibAddr -eq [IntPtr]::Zero) { return "GetProcAddress(LoadLibraryW) fehlgeschlagen" }

                [uint32]$threadId = 0
                $hThread = [WinApiHelper]::CreateRemoteThread(
                    $hProc,
                    [IntPtr]::Zero,
                    [UIntPtr]::Zero,
                    $loadLibAddr,
                    $remoteMem,
                    0,
                    [ref]$threadId
                )
                if ($hThread -eq [IntPtr]::Zero) {
                    return "CreateRemoteThread fehlgeschlagen (Code $([System.Runtime.InteropServices.Marshal]::GetLastWin32Error()))"
                }

                try {
                    $waitRes = [WinApiHelper]::WaitForSingleObject($hThread, 10000)
                    if ($waitRes -ne [WinApiHelper]::WAIT_OBJECT_0) { return "WaitForSingleObject Timeout ($waitRes)" }

                    [uint32]$exitCode = 0
                    if (-not [WinApiHelper]::GetExitCodeThread($hThread, [ref]$exitCode)) { return "GetExitCodeThread fehlgeschlagen" }
                    if ($exitCode -eq 0) { return "LoadLibraryW gab 0 zurueck" }
                    return "OK"
                } finally {
                    [WinApiHelper]::CloseHandle($hThread) | Out-Null
                }
            } finally {
                [WinApiHelper]::VirtualFreeEx($hProc, $remoteMem, [UIntPtr]::Zero, [WinApiHelper]::MEM_RELEASE) | Out-Null
            }
        } finally {
            [WinApiHelper]::CloseHandle($hMap) | Out-Null
        }
    } finally {
        [WinApiHelper]::CloseHandle($hProc) | Out-Null
    }
}

function Wende-AuswahlAufCaptureAn($AusgewaehlteEintraege) {
    if (-not $btnAktiv.Enabled) { return }

    try {
        [void][WinApiHelper]::SetWindowDisplayAffinity($form.Handle, [WinApiHelper]::WDA_EXCLUDEFROMCAPTURE)

        $ausgewaehltePids = @{}
        foreach ($item in $AusgewaehlteEintraege) {
            $ausgewaehltePids[[uint32]$item.ProcessId] = $true
        }

        Schreibe-Log "`r`nC:\ToolMSC> apply-capture --selected`r`n"

        $eingeblendet = 0
        foreach ($altePid in @($script:AktivMaskierteProzessIds.Keys)) {
            if (-not $ausgewaehltePids.ContainsKey([uint32]$altePid)) {
                $resUnHide = Sende-EvanescoCaptureFlag -TargetProcessId ([uint32]$altePid) -HideFromCapture $false
                $labelAlt = $script:AktivMaskierteProzessIds[$altePid]
                if ($resUnHide -eq "OK") {
                    $eingeblendet++
                    Schreibe-Log "  [SICHTBAR]   $labelAlt`r`n"
                } else {
                    Schreibe-Log "  [FEHLER]     $labelAlt -> $resUnHide`r`n"
                }
                $script:AktivMaskierteProzessIds.Remove($altePid)
            }
        }

        $ausgeblendet = 0
        $fehlgeschlagen = 0
        foreach ($item in $AusgewaehlteEintraege) {
            $pidNum = [uint32]$item.ProcessId
            $resHide = Sende-EvanescoCaptureFlag -TargetProcessId $pidNum -HideFromCapture $true
            if ($resHide -eq "OK") {
                $script:AktivMaskierteProzessIds[$pidNum] = $item.Display
                $ausgeblendet++
                Schreibe-Log "  [VERBORGEN]  $($item.Display)`r`n"
            } else {
                $fehlgeschlagen++
                Schreibe-Log "  [FEHLER]     $($item.Display) -> $resHide`r`n"
            }
        }

        Schreibe-Log "  => Erledigt: $ausgeblendet verborgen, $eingeblendet wieder sichtbar, $fehlgeschlagen fehlgeschlagen.`r`n"
    }
    catch {
        Schreibe-Log "`r`n  [EXCEPTION] $($_.Exception.Message)`r`n"
    }
    finally {
        $lblStatus.Text = Hole-DienstStatusText
    }
}

function Schliesse-AusgewaehlteFenster($AusgewaehlteEintraege) {
    if (-not $AusgewaehlteEintraege -or $AusgewaehlteEintraege.Count -eq 0) { return }
    Schreibe-Log "`r`nC:\ToolMSC> close-selected`r`n"
    foreach ($item in $AusgewaehlteEintraege) {
        $pidNum = [uint32]$item.ProcessId
        if ($script:AktivMaskierteProzessIds.ContainsKey($pidNum)) {
            [void](Sende-EvanescoCaptureFlag -TargetProcessId $pidNum -HideFromCapture $false)
            $script:AktivMaskierteProzessIds.Remove($pidNum)
        }
        $sent = [WinApiHelper]::PostMessage([IntPtr]$item.Handle, [WinApiHelper]::WM_CLOSE, [IntPtr]::Zero, [IntPtr]::Zero)
        if ($sent) {
            Schreibe-Log "  [GESCHLOSSEN] $($item.Display)`r`n"
        } else {
            Schreibe-Log "  [FEHLER]      Konnte Fenster nicht schliessen: $($item.Display)`r`n"
        }
    }
    $lblStatus.Text = Hole-DienstStatusText
}

function Oeffne-AuswahlFenster {
    $dlg = New-Object System.Windows.Forms.Form
    $dlg.Text = "Fenster & Programme auswaehlen"
    $dlg.Size = New-Object System.Drawing.Size(760, 500)
    $dlg.MinimumSize = New-Object System.Drawing.Size(700, 380)
    $dlg.StartPosition = "CenterParent"
    $dlg.BackColor = $bgMain
    $dlg.ForeColor = $fgText
    $dlg.ShowInTaskbar = $false

    $dlg.Add_Shown({
        [void][WinApiHelper]::SetWindowDisplayAffinity($dlg.Handle, [WinApiHelper]::WDA_EXCLUDEFROMCAPTURE)
    })

    $headerPanel = New-Object System.Windows.Forms.Panel
    $headerPanel.Dock = [System.Windows.Forms.DockStyle]::Top
    $headerPanel.Height = 96
    $headerPanel.Padding = New-Object System.Windows.Forms.Padding(14, 10, 14, 6)

    $lblHinweis = New-Object System.Windows.Forms.Label
    $lblHinweis.Dock = [System.Windows.Forms.DockStyle]::Top
    $lblHinweis.Height = 46
    $lblHinweis.Text = "Auswaehlen, welche laufenden Programme von der Bildschirmaufnahme ausgenommen werden sollen:"
    $lblHinweis.ForeColor = $fgText
    $lblHinweis.Font = New-Object System.Drawing.Font("Segoe UI", 9.5, [System.Drawing.FontStyle]::Bold)

    $txtFilter = New-Object System.Windows.Forms.TextBox
    $txtFilter.Dock = [System.Windows.Forms.DockStyle]::Bottom
    $txtFilter.Height = 28
    $txtFilter.BackColor = $bgConsole
    $txtFilter.ForeColor = $fgConsole
    $txtFilter.Font = New-Object System.Drawing.Font("Consolas", 9.5)
    $txtFilter.BorderStyle = [System.Windows.Forms.BorderStyle]::FixedSingle

    $headerPanel.Controls.Add($txtFilter)
    $headerPanel.Controls.Add($lblHinweis)

    $chkList = New-Object System.Windows.Forms.CheckedListBox
    $chkList.Dock = [System.Windows.Forms.DockStyle]::Fill
    $chkList.CheckOnClick = $true
    $chkList.DrawMode = [System.Windows.Forms.DrawMode]::OwnerDrawFixed
    $chkList.ItemHeight = 36
    $chkList.BackColor = $bgPanel
    $chkList.ForeColor = $fgText
    $chkList.Font = New-Object System.Drawing.Font("Segoe UI", 10.5)
    $chkList.BorderStyle = [System.Windows.Forms.BorderStyle]::FixedSingle

    $chkList.Add_DrawItem({
        param($sender, $e)
        if ($e.Index -lt 0) { return }
        $item = $chkList.Items[$e.Index]
        $isChecked = $chkList.GetItemChecked($e.Index)
        $isSelected = (($e.State -band [System.Windows.Forms.DrawItemState]::Selected) -eq [System.Windows.Forms.DrawItemState]::Selected)

        $backColor = if ($isSelected) { [System.Drawing.Color]::FromArgb(52, 64, 86) } else { $bgPanel }
        $brushBg = New-Object System.Drawing.SolidBrush($backColor)
        $e.Graphics.FillRectangle($brushBg, $e.Bounds)
        $brushBg.Dispose()

        $boxSize = 20
        $boxX = $e.Bounds.X + 12
        $boxY = $e.Bounds.Y + [int](($e.Bounds.Height - $boxSize) / 2)
        $boxRect = New-Object System.Drawing.Rectangle($boxX, $boxY, $boxSize, $boxSize)

        $boxBrush = New-Object System.Drawing.SolidBrush($(if ($isChecked) { $accentBlue } else { $bgConsole }))
        $penBorder = New-Object System.Drawing.Pen([System.Drawing.Color]::FromArgb(140, 155, 180), 1.5)
        $e.Graphics.FillRectangle($boxBrush, $boxRect)
        $e.Graphics.DrawRectangle($penBorder, $boxRect)

        if ($isChecked) {
            $penCheck = New-Object System.Drawing.Pen([System.Drawing.Color]::White, 2.4)
            $e.Graphics.DrawLine($penCheck, $boxX + 4, $boxY + 10, $boxX + 8, $boxY + 15)
            $e.Graphics.DrawLine($penCheck, $boxX + 8, $boxY + 15, $boxX + 16, $boxY + 5)
            $penCheck.Dispose()
        }

        $textRect = New-Object System.Drawing.Rectangle($boxX + $boxSize + 14, $e.Bounds.Y, $e.Bounds.Width - ($boxX + $boxSize + 20), $e.Bounds.Height)
        [System.Windows.Forms.TextRenderer]::DrawText(
            $e.Graphics,
            $item.Display,
            $chkList.Font,
            $textRect,
            $fgText,
            ([System.Windows.Forms.TextFormatFlags]::Left -bor [System.Windows.Forms.TextFormatFlags]::VerticalCenter)
        )

        $boxBrush.Dispose()
        $penBorder.Dispose()
    })

    $alleEintraege = Hole-LaufendeFensterEintraege

    $fuelleListe = {
        param([string]$FilterText)
        $chkList.BeginUpdate()
        $chkList.Items.Clear()
        foreach ($e in $alleEintraege) {
            if ([string]::IsNullOrWhiteSpace($FilterText) -or ($e.Display -like "*$FilterText*")) {
                $idx = $chkList.Items.Add($e)
                $chkList.DisplayMember = "Display"
                $chkList.SetItemChecked($idx, [bool]$e.Checked)
            }
        }
        $chkList.EndUpdate()
    }

    $chkList.Add_ItemCheck({
        param($sender, $e)
        $item = $chkList.Items[$e.Index]
        $checkedState = ($e.NewValue -eq [System.Windows.Forms.CheckState]::Checked)
        $item.Checked = $checkedState
        $script:GespeicherteAuswahlPids[[uint32]$item.ProcessId] = $checkedState
        $chkList.Invalidate($chkList.GetItemRectangle($e.Index))
    })

    $txtFilter.Add_TextChanged({
        & $fuelleListe $txtFilter.Text
    })

    $btnPanel = New-Object System.Windows.Forms.FlowLayoutPanel
    $btnPanel.Dock = [System.Windows.Forms.DockStyle]::Bottom
    $btnPanel.Height = 56
    $btnPanel.Padding = New-Object System.Windows.Forms.Padding(14, 10, 14, 10)
    $btnPanel.BackColor = $bgMain
    $btnPanel.FlowDirection = [System.Windows.Forms.FlowDirection]::LeftToRight
    $btnPanel.WrapContents = $false

    function Erstelle-DlgButton([string]$Text, [System.Drawing.Color]$Farbe, [int]$Breite) {
        $b = New-Object System.Windows.Forms.Button
        $b.Text = $Text
        $b.Size = New-Object System.Drawing.Size($Breite, 36)
        $b.Margin = New-Object System.Windows.Forms.Padding(0, 0, 8, 0)
        $b.FlatStyle = [System.Windows.Forms.FlatStyle]::Flat
        $b.FlatAppearance.BorderSize = 0
        $b.BackColor = $Farbe
        $b.ForeColor = [System.Drawing.Color]::White
        $b.Font = New-Object System.Drawing.Font("Segoe UI", 8.5, [System.Drawing.FontStyle]::Bold)
        $b.TextAlign = [System.Drawing.ContentAlignment]::MiddleCenter
        $b.UseMnemonic = $false
        $b.Cursor = [System.Windows.Forms.Cursors]::Hand
        return $b
    }

    $btnAlleAn    = Erstelle-DlgButton "Alle an" $accentSlate 92
    $btnAlleAus   = Erstelle-DlgButton "Alle aus" $accentSlate 96
    $btnAnwenden  = Erstelle-DlgButton "Anwenden" $accentBlue 165
    $btnAbbrechen = Erstelle-DlgButton "Fertig..." $accentSlate 105

    $btnAlleAn.Add_Click({
        for ($i = 0; $i -lt $chkList.Items.Count; $i++) {
            $chkList.SetItemChecked($i, $true)
        }
    })

    $btnAlleAus.Add_Click({
        for ($i = 0; $i -lt $chkList.Items.Count; $i++) {
            $chkList.SetItemChecked($i, $false)
        }
    })

    $holeAngehakte = {
        $res = @()
        foreach ($e in $alleEintraege) {
            if ($e.Checked) { $res += $e }
        }
        return $res
    }

    $btnAnwenden.Add_Click({
        $wahl = & $holeAngehakte
        Wende-AuswahlAufCaptureAn $wahl
        $dlg.Close()
    })

    $btnAbbrechen.Add_Click({
        $dlg.Close()
    })

    $btnPanel.Controls.AddRange(@($btnAlleAn, $btnAlleAus, $btnAnwenden, $btnAbbrechen))

    $listWrapper = New-Object System.Windows.Forms.Panel
    $listWrapper.Dock = [System.Windows.Forms.DockStyle]::Fill
    $listWrapper.Padding = New-Object System.Windows.Forms.Padding(14, 4, 14, 4)
    $listWrapper.Controls.Add($chkList)

    $dlg.Controls.Add($listWrapper)
    $dlg.Controls.Add($headerPanel)
    $dlg.Controls.Add($btnPanel)

    & $fuelleListe ""
    [void]$dlg.ShowDialog($form)
}

function Umschalte-SchnellSchutz {
    if ($script:AktivMaskierteProzessIds.Count -gt 0) {
        Wende-AuswahlAufCaptureAn @()
    } else {
        $eintraege = Hole-LaufendeFensterEintraege
        $angehakte = @($eintraege | Where-Object { $_.Checked })
        Wende-AuswahlAufCaptureAn $angehakte
    }
}

function Loesche-FirewallRegeln {
    $existing = & netsh.exe advfirewall firewall show rule name=all 2>$null
    if ($existing) {
        $namen = $existing | Where-Object { $_ -match "^Regelname:\s*(.+)$|^Rule Name:\s*(.+)$" } | ForEach-Object {
            if ($_ -match "^Regelname:\s*(.+)$") { $matches[1].Trim() }
            elseif ($_ -match "^Rule Name:\s*(.+)$") { $matches[1].Trim() }
        } | Where-Object { $_ -eq $RulePortName -or $_ -like "$RuleSubnetPrefix*" } | Select-Object -Unique

        foreach ($n in $namen) {
            & netsh.exe advfirewall firewall delete rule name="$n" | Out-Null
        }
    }
    & netsh.exe advfirewall firewall delete rule name="$RulePortName" | Out-Null
    & netsh.exe advfirewall firewall delete rule name="$RuleSubnetPrefix" | Out-Null
}

function Hole-SubnetzBereicheOhneGateway {
    $adapterConfigs = @(Get-NetIPConfiguration | Where-Object {
        $_.NetAdapter.Status -eq "Up" -and
        $_.IPv4Address -ne $null
    })

    $config = $adapterConfigs | Where-Object { $_.IPv4DefaultGateway -ne $null } | Select-Object -First 1
    if (-not $config) {
        $config = $adapterConfigs | Select-Object -First 1
    }
    if (-not $config) { return @() }

    $ipObj = $config.IPv4Address | Select-Object -First 1
    $eigeneIp = [string]$ipObj.IPAddress
    $prefix = [int]$ipObj.PrefixLength
    $gwObj = $config.IPv4DefaultGateway | Select-Object -First 1
    $gwIp = if ($gwObj) { [string]$gwObj.NextHop } else { "" }

    $oktette = $eigeneIp.Split(".")
    if ($oktette.Count -ne 4) { return @() }

    $o0 = [int]$oktette[0]
    $o1 = [int]$oktette[1]
    $o2 = [int]$oktette[2]

    $ausnahmen = @($eigeneIp, $gwIp) | Where-Object { $_ -and $_ -ne "" } | Select-Object -Unique
    $bereiche = @()

    if ($prefix -eq 24) {
        $basis = "$o0.$o1.$o2"
        $ips = for ($i = 1; $i -le 254; $i++) {
            $k = "$basis.$i"
            if ($ausnahmen -notcontains $k) { $k }
        }
        $start = $null; $vorher = $null; $vorherNr = -1
        foreach ($ip in $ips) {
            $nr = [int]($ip.Split(".")[3])
            if ($null -eq $start) { $start = $ip; $vorher = $ip; $vorherNr = $nr }
            elseif ($nr -eq ($vorherNr + 1)) { $vorher = $ip; $vorherNr = $nr }
            else {
                if ($start -eq $vorher) { $bereiche += $start } else { $bereiche += "$start-$vorher" }
                $start = $ip; $vorher = $ip; $vorherNr = $nr
            }
        }
        if ($null -ne $start) {
            if ($start -eq $vorher) { $bereiche += $start } else { $bereiche += "$start-$vorher" }
        }
    }
    elseif ($prefix -in @(21, 22, 23)) {
        $blockGroesse = switch ($prefix) {
            21 { 8 }
            22 { 4 }
            23 { 2 }
        }
        $maske = -bnot ($blockGroesse - 1)
        $blockStart = $o2 -band $maske
        $blockEnd = $blockStart + $blockGroesse - 1

        for ($b = $blockStart; $b -le $blockEnd; $b++) {
            $basis = "$o0.$o1.$b"
            $ips = for ($i = 1; $i -le 254; $i++) {
                $k = "$basis.$i"
                if ($ausnahmen -notcontains $k) { $k }
            }
            $start = $null; $vorher = $null; $vorherNr = -1
            foreach ($ip in $ips) {
                $nr = [int]($ip.Split(".")[3])
                if ($null -eq $start) { $start = $ip; $vorher = $ip; $vorherNr = $nr }
                elseif ($nr -eq ($vorherNr + 1)) { $vorher = $ip; $vorherNr = $nr }
                else {
                    if ($start -eq $vorher) { $bereiche += $start } else { $bereiche += "$start-$vorher" }
                    $start = $ip; $vorher = $ip; $vorherNr = $nr
                }
            }
            if ($null -ne $start) {
                if ($start -eq $vorher) { $bereiche += $start } else { $bereiche += "$start-$vorher" }
            }
        }
    }
    elseif ($prefix -in @(16, 20)) {
        $blockStart = if ($prefix -eq 16) { 0 } else { $o2 -band 240 }
        $blockEnd = if ($prefix -eq 16) { 255 } else { $blockStart + 15 }

        $exList = @()
        foreach ($ex in $ausnahmen) {
            $p = $ex.Split(".")
            if ($p.Count -eq 4 -and [int]$p[0] -eq $o0 -and [int]$p[1] -eq $o1) {
                $exList += [PSCustomObject]@{ O2 = [int]$p[2]; O3 = [int]$p[3] }
            }
        }

        for ($b = $blockStart; $b -le $blockEnd; $b++) {
            $exImBlock = @($exList | Where-Object { $_.O2 -eq $b } | Select-Object -ExpandProperty O3)
            if ($exImBlock.Count -eq 0) {
                $bereiche += "$o0.$o1.$b.1-$o0.$o1.$b.254"
            } else {
                $ips = for ($i = 1; $i -le 254; $i++) {
                    if ($exImBlock -notcontains $i) { "$o0.$o1.$b.$i" }
                }
                $start = $null; $vorher = $null; $vorherNr = -1
                foreach ($ip in $ips) {
                    $nr = [int]($ip.Split(".")[3])
                    if ($null -eq $start) { $start = $ip; $vorher = $ip; $vorherNr = $nr }
                    elseif ($nr -eq ($vorherNr + 1)) { $vorher = $ip; $vorherNr = $nr }
                    else {
                        if ($start -eq $vorher) { $bereiche += $start } else { $bereiche += "$start-$vorher" }
                        $start = $ip; $vorher = $ip; $vorherNr = $nr
                    }
                }
                if ($null -ne $start) {
                    if ($start -eq $vorher) { $bereiche += $start } else { $bereiche += "$start-$vorher" }
                }
            }
        }
    }

    return $bereiche
}

function Setze-FirewallRegeln([bool]$Blockieren) {
    Loesche-FirewallRegeln

    if ($Blockieren) {
        $pIn = & netsh.exe advfirewall firewall add rule name="$RulePortName" dir=in action=block protocol=TCP localport=$TargetPort 2>&1 | Out-String
        $pOut = & netsh.exe advfirewall firewall add rule name="$RulePortName" dir=out action=block protocol=TCP remoteport=$TargetPort 2>&1 | Out-String
        Schreibe-Log "  Firewall Port ${TargetPort}: $($pIn.Trim()) / $($pOut.Trim())`r`n"

        $ranges = @(Hole-SubnetzBereicheOhneGateway)
        if ($ranges.Count -gt 0) {
            $chunkSize = 80
            $paketNr = 1
            for ($idx = 0; $idx -lt $ranges.Count; $idx += $chunkSize) {
                $ende = [Math]::Min($idx + $chunkSize - 1, $ranges.Count - 1)
                $teil = $ranges[$idx..$ende] -join ","
                $regelName = if ($ranges.Count -le $chunkSize) { $RuleSubnetPrefix } else { "${RuleSubnetPrefix}_$paketNr" }

                $sIn = & netsh.exe advfirewall firewall add rule name="$regelName" dir=in action=block remoteip="$teil" 2>&1 | Out-String
                $sOut = & netsh.exe advfirewall firewall add rule name="$regelName" dir=out action=block remoteip="$teil" 2>&1 | Out-String
                Schreibe-Log "  Firewall Subnetz [$regelName]: $($sIn.Trim()) / $($sOut.Trim())`r`n"
                $paketNr++
            }
        } else {
            Schreibe-Log "  Firewall Subnetz: Kein passendes Praefix ermittelt.`r`n"
        }
    }
    else {
        Schreibe-Log "  Firewall: Regeln entfernt.`r`n"
    }
}

function Fuehre-DienstAktion([string]$Modus) {
    if (-not $btnAktiv.Enabled) { return }
    $txtAusgabe.Clear()
    $btnAktiv.Enabled = $false
    $btnDeaktiv.Enabled = $false
    $btnSchnell.Enabled = $false
    $btnAuswahl.Enabled = $false
    $form.Cursor = [System.Windows.Forms.Cursors]::WaitCursor

    try {
        if ($Modus -eq "Aktivieren") {
            Schreibe-Log "C:\ToolMSCl> service --enable`r`n"
            $out1 = & sc.exe config $ServiceName start= auto 2>&1 | Out-String
            Schreibe-Log "  $($out1.Trim())`r`n"

            $out2 = & sc.exe start $ServiceName 2>&1 | Out-String
            Schreibe-Log "  $($out2.Trim())`r`n"

            Setze-FirewallRegeln -Blockieren $false
            Schreibe-Log "  => Dienst aktiv & Firewall-Regeln entfernt.`r`n"
        }
        elseif ($Modus -eq "Deaktivieren") {
            Schreibe-Log "C:\ToolMSC> service --disable`r`n"
            Setze-FirewallRegeln -Blockieren $true

            $out1 = & sc.exe config $ServiceName start= demand 2>&1 | Out-String
            Schreibe-Log "  $($out1.Trim())`r`n"

            $out2 = & sc.exe stop $ServiceName 2>&1 | Out-String
            Schreibe-Log "  $($out2.Trim())`r`n"

            Schreibe-Log "  => Port $TargetPort + Subnetz blockiert & Dienst gestoppt.`r`n"
        }
    }
    catch {
        Schreibe-Log "  [FEHLER] $($_.Exception.Message)`r`n"
    }
    finally {
        $lblStatus.Text = Hole-DienstStatusText
        $btnAktiv.Enabled = $true
        $btnDeaktiv.Enabled = $true
        $btnSchnell.Enabled = $true
        $btnAuswahl.Enabled = $true
        $form.Cursor = [System.Windows.Forms.Cursors]::Default
    }
}

Add-Type -ReferencedAssemblies System.Windows.Forms, System.Drawing @"
using System;
using System.Windows.Forms;

public class HotkeyForm : Form {
    public event Action<int> HotkeyPressed;
    protected override void WndProc(ref Message m) {
        if (m.Msg == 0x0312) {
            if (HotkeyPressed != null) HotkeyPressed(m.WParam.ToInt32());
        }
        base.WndProc(ref m);
    }
}
"@

$form = New-Object HotkeyForm
$form.Text = "ToolMSC"
$form.Size = New-Object System.Drawing.Size(980, 460)
$form.MinimumSize = New-Object System.Drawing.Size(920, 360)
$form.StartPosition = "CenterScreen"
$form.BackColor = $bgMain
$form.ForeColor = $fgText

$grid = New-Object System.Windows.Forms.TableLayoutPanel
$grid.Dock = [System.Windows.Forms.DockStyle]::Fill
$grid.Padding = New-Object System.Windows.Forms.Padding(12)
$grid.BackColor = $bgMain
$grid.ColumnCount = 4
$grid.RowCount = 3
for ($c = 0; $c -lt 4; $c++) {
    $grid.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle([System.Windows.Forms.SizeType]::Percent, 25))) | Out-Null
}
$grid.RowStyles.Add((New-Object System.Windows.Forms.RowStyle([System.Windows.Forms.SizeType]::Absolute, 48))) | Out-Null
$grid.RowStyles.Add((New-Object System.Windows.Forms.RowStyle([System.Windows.Forms.SizeType]::Percent, 100))) | Out-Null
$grid.RowStyles.Add((New-Object System.Windows.Forms.RowStyle([System.Windows.Forms.SizeType]::Absolute, 26))) | Out-Null

function Erstelle-HauptButton([string]$Text, [System.Drawing.Color]$Farbe, [System.Windows.Forms.Padding]$Rand) {
    $btn = New-Object System.Windows.Forms.Button
    $btn.Text = $Text
    $btn.Dock = [System.Windows.Forms.DockStyle]::Fill
    $btn.Margin = $Rand
    $btn.Padding = New-Object System.Windows.Forms.Padding(6, 2, 6, 2)
    $btn.FlatStyle = [System.Windows.Forms.FlatStyle]::Flat
    $btn.FlatAppearance.BorderSize = 0
    $btn.BackColor = $Farbe
    $btn.ForeColor = [System.Drawing.Color]::White
    $btn.Font = New-Object System.Drawing.Font("Segoe UI", 8.5, [System.Drawing.FontStyle]::Bold)
    $btn.TextAlign = [System.Drawing.ContentAlignment]::MiddleCenter
    $btn.UseMnemonic = $false
    $btn.Cursor = [System.Windows.Forms.Cursors]::Hand
    return $btn
}

$btnAktiv   = Erstelle-HauptButton "Dienst starten" $accentGreen (New-Object System.Windows.Forms.Padding(0, 0, 5, 8))
$btnDeaktiv = Erstelle-HauptButton "Dienst stoppen" $accentRed (New-Object System.Windows.Forms.Padding(5, 0, 5, 8))
$btnSchnell = Erstelle-HauptButton "Schutz AN/AUS" $accentSlate (New-Object System.Windows.Forms.Padding(5, 0, 5, 8))
$btnAuswahl = Erstelle-HauptButton "Fenster waehlen..." $accentBlue (New-Object System.Windows.Forms.Padding(5, 0, 0, 8))

$btnAktiv.Add_Click({ Fuehre-DienstAktion "Aktivieren" })
$btnDeaktiv.Add_Click({ Fuehre-DienstAktion "Deaktivieren" })
$btnSchnell.Add_Click({ Umschalte-SchnellSchutz })
$btnAuswahl.Add_Click({ Oeffne-AuswahlFenster })

$txtAusgabe = New-Object System.Windows.Forms.TextBox
$txtAusgabe.Multiline = $true
$txtAusgabe.ReadOnly = $true
$txtAusgabe.ScrollBars = "Vertical"
$txtAusgabe.Dock = [System.Windows.Forms.DockStyle]::Fill
$txtAusgabe.Margin = New-Object System.Windows.Forms.Padding(0, 2, 0, 6)
$txtAusgabe.BackColor = $bgConsole
$txtAusgabe.ForeColor = $fgConsole
$txtAusgabe.Font = New-Object System.Drawing.Font("Consolas", 9.5)
$txtAusgabe.BorderStyle = [System.Windows.Forms.BorderStyle]::FixedSingle
$txtAusgabe.Text = "Microsoft Windows [ToolMSC console]`r`nBereit. Klicke auf 'Fenster waehlen...', um Programme fuer Capture-Ausnahmen auszuwaehlen.`r`n"

$lblStatus = New-Object System.Windows.Forms.Label
$lblStatus.Text = Hole-DienstStatusText
$lblStatus.Dock = [System.Windows.Forms.DockStyle]::Fill
$lblStatus.TextAlign = [System.Drawing.ContentAlignment]::MiddleLeft
$lblStatus.ForeColor = $fgMuted
$lblStatus.Font = New-Object System.Drawing.Font("Segoe UI", 8.5)

$grid.Controls.Add($btnAktiv, 0, 0)
$grid.Controls.Add($btnDeaktiv, 1, 0)
$grid.Controls.Add($btnSchnell, 2, 0)
$grid.Controls.Add($btnAuswahl, 3, 0)
$grid.Controls.Add($txtAusgabe, 0, 1)
$grid.SetColumnSpan($txtAusgabe, 4)
$grid.Controls.Add($lblStatus, 0, 2)
$grid.SetColumnSpan($lblStatus, 4)

$form.Controls.Add($grid)

$form.Add_Shown({
    [void][WinApiHelper]::SetWindowDisplayAffinity($form.Handle, [WinApiHelper]::WDA_EXCLUDEFROMCAPTURE)
    $lblStatus.Text = Hole-DienstStatusText
    [void][WinApiHelper]::RegisterHotKey($form.Handle, 1, 0x0003, 0x41) # Strg + Alt + A
    [void][WinApiHelper]::RegisterHotKey($form.Handle, 2, 0x0003, 0x44) # Strg + Alt + D
    [void][WinApiHelper]::RegisterHotKey($form.Handle, 3, 0x0003, 0x46) # Strg + Alt + F
})

$form.add_HotkeyPressed({
    param($id)
    if ($id -eq 1) { Fuehre-DienstAktion "Aktivieren" }
    elseif ($id -eq 2) { Fuehre-DienstAktion "Deaktivieren" }
    elseif ($id -eq 3) { Umschalte-SchnellSchutz }
})

$form.Add_FormClosing({
    foreach ($aktivePid in @($script:AktivMaskierteProzessIds.Keys)) {
        [void](Sende-EvanescoCaptureFlag -TargetProcessId ([uint32]$aktivePid) -HideFromCapture $false)
    }
    [void][WinApiHelper]::SetWindowDisplayAffinity($form.Handle, [WinApiHelper]::WDA_NONE)
    [void][WinApiHelper]::UnregisterHotKey($form.Handle, 1)
    [void][WinApiHelper]::UnregisterHotKey($form.Handle, 2)
    [void][WinApiHelper]::UnregisterHotKey($form.Handle, 3)
})

[void]$form.ShowDialog()