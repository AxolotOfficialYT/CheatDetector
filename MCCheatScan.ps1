#Requires -Version 5.1
<#
    Minecraft Integrity Scanner - WPF front end.

    Run with:  powershell -STA -File MCCheatScan.ps1
    or just double-click Run.bat / launch CheatDetector.exe
#>
[CmdletBinding()]
param(
    [switch]$SelfTest
)

$ErrorActionPreference = 'Stop'
$script:Root = if ($PSScriptRoot) { $PSScriptRoot } elseif ($env:CHEATDETECTOR_DIR) { $env:CHEATDETECTOR_DIR } else { (Get-Location).Path }

# ---------------------------------------------------------------- STA guard
if ([System.Threading.Thread]::CurrentThread.GetApartmentState() -ne 'STA') {
    Write-Error 'MCCheatScan.ps1 must run in an STA thread. Launch CheatDetector.exe or use Run.bat.'
    return
}

Add-Type -AssemblyName PresentationFramework
Add-Type -AssemblyName PresentationCore
Add-Type -AssemblyName WindowsBase
Add-Type -AssemblyName System.Xaml
Add-Type -AssemblyName System.Windows.Forms

$ErrorActionPreference = 'Continue'

foreach ($libFile in (Get-ChildItem (Join-Path $script:Root 'lib') -Filter '*.ps1' | Sort-Object Name)) {
    . ([scriptblock]::Create([System.IO.File]::ReadAllText($libFile.FullName)))
}

# ---------------------------------------------------------------- state
$script:Job = $null
$script:Bus = $null
$script:BusRoot = Join-Path $env:TEMP 'mc-integrity-scanner'
$script:Findings = New-Object System.Collections.ArrayList
$script:LogSeen = 0
$script:FindSeen = 0
$script:Suppress = $false
$script:CustomPath = ''
$script:LastGoodLauncher = ''

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
$script:IsAdmin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$global:McState.Admin = $script:IsAdmin
# ---------------------------------------------------------------- i18n
$script:Lang = 'en'
$script:Strings = @{
    en = @{
        subtitle = 'Local artefact, process and memory review'
        author = 'by Frisky (Discord: axolotl_officialyt) & Opencode'
        admin_elevated = 'Elevated - NTFS enabled'
        admin_limited = 'Not elevated - NTFS off'
        export_csv = 'Export CSV'
        results_folder = 'Results folder'
        sec_target = 'TARGET'
        lbl_launcher = 'Launcher'
        lbl_instance = 'Instance / version'
        lbl_gamedir = 'Game directory'
        lbl_process = 'Running process'
        refresh = 'Refresh'
        sec_checks = 'CHECKS'
        chk_instance = 'Game directory, logs, mods, version JSON'
        chk_process = 'Process command line and loaded modules'
        chk_memory = 'Memory signature scan'
        chk_deep = 'Deep memory strings (slow, noisy)'
        chk_histogram = 'Class histogram (slow)'
        chk_ntfs = 'Deleted-file recovery (NTFS, admin)'
        chk_full_mft = 'Full $MFT scan (slow)'
        chk_prefetch = 'Prefetch execution history'
        chk_loose = 'Downloads, Temp, Desktop, archives'
        scan = 'Scan'
        cancel = 'Cancel'
        footer_note = 'Everything runs locally. Findings are advisory - review before acting.'
        risk_title = 'RISK'
        filter = @('All severities', 'Medium and worse', 'High and worse', 'Critical only', 'Info only')
        tab_findings = 'Findings'
        tab_activity = 'Activity'
        cols = @('SEV', 'W', 'CATEGORY', 'FINDING', 'EVIDENCE', 'SOURCE')
        sev = @{ Critical = 'Critical'; High = 'High'; Medium = 'Medium'; Info = 'Info' }
        cat = @{}
        risk = @{ Critical = 'Critical'; High = 'High'; Medium = 'Medium'; Clean = 'Clean'; Unknown = 'Unknown'; Running = 'scanning' }
        launcher_custom = 'Custom folder...'
        dialog_pick_title = 'Select the Minecraft game directory - the folder that contains logs\ and mods\'
        dialog_nothing_title = 'Nothing to scan'
        dialog_nothing_text = 'Pick a game directory or a running Minecraft process first.'
        export_title = 'Export'
        export_empty = 'Nothing to export yet.'
        export_failed = 'Export failed'
        count_none = 'Ready - no scan yet'
        count_scanning = 'Scanning...'
        count_summary = '{0} findings - {1} critical - {2} high - {3} medium - {4}s'
        count_plain = '{0} finding(s)'
        status_ready_elevated = 'Ready (elevated)'
        status_ready_limited = 'Ready (limited - run as administrator for NTFS recovery)'
        status_custom = 'Custom game directory: {0}'
        status_custom_hint = 'Custom: press Browse to pick the folder that contains logs\ and mods\'
        status_game_dir = 'Game directory: {0}'
        status_procs = 'Found {0} java process(es)'
        status_target = 'Targeting PID {0}'
        status_failed = 'Scan job failed - see Activity tab'
        status_starting = 'Starting scan...'
        status_start_error = 'Could not start job: {0}'
        status_cancelled = 'Scan cancelled'
        status_complete = 'Scan complete'
    }
    pl = @{
        subtitle = 'Lokalny przegląd plików, procesów i pamięci'
        author = 'od Frisky (Discord: axolotl_officialyt) & Opencode'
        admin_elevated = 'Administrator - NTFS włączony'
        admin_limited = 'Brak administratora - NTFS wyłączony'
        export_csv = 'Eksportuj CSV'
        results_folder = 'Folder wyników'
        sec_target = 'CEL'
        lbl_launcher = 'Launcher'
        lbl_instance = 'Instancja / wersja'
        lbl_gamedir = 'Katalog gry'
        lbl_process = 'Działający proces'
        refresh = 'Odśwież'
        sec_checks = 'SPRAWDZANIE'
        chk_instance = 'Katalog gry, logi, mody, JSON wersji'
        chk_process = 'Linia poleceń procesu i moduły'
        chk_memory = 'Skanowanie pamięci (sygnatury)'
        chk_deep = 'Głębokie skanowanie pamięci (wolne)'
        chk_histogram = 'Histogram klas (wolny)'
        chk_ntfs = 'Odzyskiwanie usuniętych plików (NTFS)'
        chk_full_mft = 'Pełny skan $MFT (wolny)'
        chk_prefetch = 'Historia wykonywania z Prefetch'
        chk_loose = 'Pobrane, Temp, Pulpit, archiwa'
        scan = 'Skanuj'
        cancel = 'Anuluj'
        footer_note = 'Wszystko działa lokalnie. Ustalenia mają charakter pomocniczy - zweryfikuj je przed podjęciem działań.'
        risk_title = 'RYZYKO'
        filter = @('Wszystkie poziomy', 'Średnie i wyższe', 'Wysokie i wyższe', 'Tylko krytyczne', 'Tylko informacyjne')
        tab_findings = 'Ustalenia'
        tab_activity = 'Aktywność'
        cols = @('POZIOM', 'WAGA', 'KATEGORIA', 'USTALENIE', 'DOWÓD', 'ŹRÓDŁO')
        sev = @{ Critical = 'Krytyczny'; High = 'Wysoki'; Medium = 'Średni'; Info = 'Informacja' }
        cat = @{
            Mod = 'Mod'; Agent = 'Agent'; Injection = 'Wstrzyknięcie'; Memory = 'Pamięć'
            Config = 'Konfiguracja'; ResourcePack = 'Paczka zasobów'; Log = 'Dziennik'; Crash = 'Awaria'
            Module = 'Moduł'; Info = 'Info'; DeletedFile = 'Usunięty plik'; Execution = 'Historia'
            File = 'Plik'; Archive = 'Archiwum'; Process = 'Proces'; Executable = 'Plik wykonywalny'
        }
        risk = @{ Critical = 'Krytyczne'; High = 'Wysokie'; Medium = 'Średnie'; Clean = 'Czyste'; Unknown = 'Nieznane'; Running = 'skanowanie' }
        launcher_custom = 'Własny folder...'
        dialog_pick_title = 'Wybierz katalog gry w Minecraft - folder zawierający logs\ i mods\'
        dialog_nothing_title = 'Brak celu skanowania'
        dialog_nothing_text = 'Najpierw wybierz katalog gry lub działający proces Minecraft.'
        export_title = 'Eksport'
        export_empty = 'Nie ma jeszcze czego wyeksportować.'
        export_failed = 'Eksport nie powiódł się'
        count_none = 'Gotowe - brak skanowania'
        count_scanning = 'Skanowanie...'
        count_summary = 'Ustalenia: {0} (krytyczne: {1}, wysokie: {2}, średnie: {3}) - {4}s'
        count_plain = 'Liczba ustaleń: {0}'
        status_ready_elevated = 'Gotowe (administrator)'
        status_ready_limited = 'Gotowe (ograniczone - uruchom jako administrator, aby odzyskiwać pliki NTFS)'
        status_custom = 'Niestandardowy katalog gry: {0}'
        status_custom_hint = 'Niestandardowy: kliknij ..., aby wybrać folder zawierający logs\ i mods\'
        status_game_dir = 'Katalog gry: {0}'
        status_procs = 'Znalezione procesy Java: {0}'
        status_target = 'Wybrany proces PID: {0}'
        status_failed = 'Zadanie skanowania nie powiodło się - zobacz zakładkę Aktywność'
        status_starting = 'Uruchamianie skanowania...'
        status_start_error = 'Nie udało się uruchomić zadania: {0}'
        status_cancelled = 'Skanowanie anulowane'
        status_complete = 'Skanowanie zakończone'
    }
}

$script:RiskState = @{ Risk = 'None'; Score = 0 }
$script:CountState = @{ Type = 'none'; Summary = $null; N = 0 }
$script:StatusState = @{ Type = 'ready'; Value = '' }


function Brush([string]$hex) {
    $c = [Windows.Media.Color]::FromRgb(
        [Convert]::ToByte($hex.Substring(1, 2), 16),
        [Convert]::ToByte($hex.Substring(3, 2), 16),
        [Convert]::ToByte($hex.Substring(5, 2), 16))
    return New-Object Windows.Media.SolidColorBrush($c)
}

$script:BrushCritical = Brush '#FBEAE7'
$script:BrushHigh     = Brush '#FDF4E3'
$script:BrushMedium   = Brush '#F8F6EC'

function Get-T([string]$Key) {
    return $script:Strings[$script:Lang][$Key]
}

function Get-DisplaySev([string]$sev) {
    $m = $script:Strings[$script:Lang]['sev']
    if ($sev -and $m.ContainsKey($sev)) { return $m[$sev] }
    return $sev
}

function Get-DisplayCat([string]$cat) {
    if ($script:Lang -eq 'en' -or -not $cat) { return $cat }
    $m = $script:Strings['pl']['cat']
    if ($m.ContainsKey($cat)) { return $m[$cat] }
    return $cat
}

function Get-DisplayRisk([string]$risk) {
    $m = $script:Strings[$script:Lang]['risk']
    if ($risk -and $m.ContainsKey($risk)) { return $m[$risk] }
    return $risk
}

function Update-AdminBadge {
    $t = $script:Strings[$script:Lang]
    if ($script:IsAdmin) {
        $AdminText.Text = $t['admin_elevated']
        $AdminBadge.Background = Brush '#EAF4EC'
        $AdminBadge.BorderBrush = Brush '#BFDCC6'
        $AdminText.Foreground = Brush '#24603A'
    } else {
        $AdminText.Text = $t['admin_limited']
        $AdminBadge.Background = Brush '#FFF4E5'
        $AdminBadge.BorderBrush = Brush '#F2C88B'
        $AdminText.Foreground = Brush '#8A5A00'
    }
}

function Update-RiskDisplay {
    $risk = [string]$script:RiskState.Risk
    $score = [int]$script:RiskState.Score
    $bg = '#F2F4F7'; $fg = '#101828'
    switch ($risk) {
        'Critical' { $bg = '#FBEAE7'; $fg = '#9B2C1F' }
        'High'     { $bg = '#FDF4E3'; $fg = '#8A4B08' }
        'Medium'   { $bg = '#F4F1DE'; $fg = '#6B5B1E' }
        'Clean'    { $bg = '#EAF4EC'; $fg = '#24603A' }
    }
    $RiskBadge.Background = Brush $bg
    $RiskText.Foreground = Brush $fg
    if ($risk -eq 'None') {
        $RiskText.Text = '-'
    } elseif ($risk -eq 'Running') {
        $RiskText.Text = Get-DisplayRisk $risk
    } else {
        $RiskText.Text = "{0} ({1})" -f (Get-DisplayRisk $risk), $score
    }
}

function Update-CountText {
    $t = $script:Strings[$script:Lang]
    $c = $script:CountState
    switch ([string]$c.Type) {
        'none'     { $CountText.Text = $t['count_none'] }
        'scanning' { $CountText.Text = $t['count_scanning'] }
        'summary'  {
            $s = $c.Summary
            $CountText.Text = ($t['count_summary'] -f [int]$s.Total, [int]$s.Critical, [int]$s.High, [int]$s.Medium, [int]$s.Seconds)
        }
        'plain'    { $CountText.Text = ($t['count_plain'] -f [int]$c.N) }
    }
}

function Update-StatusText {
    $t = $script:Strings[$script:Lang]
    $st = $script:StatusState
    switch ([string]$st.Type) {
        'ready' {
            if ($script:IsAdmin) { $StatusText.Text = $t['status_ready_elevated'] }
            else { $StatusText.Text = $t['status_ready_limited'] }
        }
        'custom'        { $StatusText.Text = ($t['status_custom'] -f $st.Value) }
        'custom_hint'   { $StatusText.Text = $t['status_custom_hint'] }
        'game_dir'      { $StatusText.Text = ($t['status_game_dir'] -f $st.Value) }
        'procs'         { $StatusText.Text = ($t['status_procs'] -f $st.Value) }
        'target'        { $StatusText.Text = ($t['status_target'] -f $st.Value) }
        'failed'        { $StatusText.Text = $t['status_failed'] }
        'starting'      { $StatusText.Text = $t['status_starting'] }
        'start_error'   { $StatusText.Text = ($t['status_start_error'] -f $st.Value) }
        'cancelled'     { $StatusText.Text = $t['status_cancelled'] }
        'complete'      { $StatusText.Text = $t['status_complete'] }
        'raw'           { $StatusText.Text = [string]$st.Value }
    }
}

function Set-Risk {
    param([string]$risk, [int]$score)
    $script:RiskState = @{ Risk = $risk; Score = $score }
    Update-RiskDisplay
}

function Set-Count {
    param([string]$Type, $Summary = $null, [int]$N = 0)
    $script:CountState = @{ Type = $Type; Summary = $Summary; N = $N }
    Update-CountText
}

function Set-Status {
    param([string]$Type, [string]$Value = '')
    $script:StatusState = @{ Type = $Type; Value = $Value }
    Update-StatusText
}

function New-DisplayRow {
    param($f)
    return [pscustomobject]@{
        Time        = $f.Time
        Severity    = Get-DisplaySev ([string]$f.Severity)
        SeverityKey = [string]$f.Severity
        Weight      = $f.Weight
        Category    = Get-DisplayCat ([string]$f.Category)
        Title       = $f.Title
        Evidence    = $f.Evidence
        Path        = $f.Path
        Source      = $f.Source
    }
}


# ---------------------------------------------------------------- window
$xamlPath = Join-Path $script:Root 'ui\MainWindow.xaml'
$xml = [xml](Get-Content -LiteralPath $xamlPath -Raw)
$reader = New-Object System.Xml.XmlNodeReader $xml
$window = [Windows.Markup.XamlReader]::Load($reader)

function Get-Ctl([string]$name) {
    $c = $window.FindName($name)
    if (-not $c) { throw "Control '$name' not found in XAML" }
    return $c
}

$LauncherBox   = Get-Ctl 'LauncherBox'
$InstanceBox   = Get-Ctl 'InstanceBox'
$PathBox       = Get-Ctl 'PathBox'
$BrowseBtn     = Get-Ctl 'BrowseBtn'
$ProcessBox    = Get-Ctl 'ProcessBox'
$RefreshProc   = Get-Ctl 'RefreshProcBtn'
$ChkInstance   = Get-Ctl 'ChkInstance'
$ChkProcess    = Get-Ctl 'ChkProcess'
$ChkMemory     = Get-Ctl 'ChkMemory'
$ChkDeep       = Get-Ctl 'ChkDeep'
$ChkHistogram  = Get-Ctl 'ChkHistogram'
$ChkNtfs       = Get-Ctl 'ChkNtfs'
$ChkFullMft    = Get-Ctl 'ChkFullMft'
$ChkPrefetch   = Get-Ctl 'ChkPrefetch'
$ChkLoose      = Get-Ctl 'ChkLoose'
$ScanBtn       = Get-Ctl 'ScanBtn'
$CancelBtn     = Get-Ctl 'CancelBtn'
$OpenFolderBtn = Get-Ctl 'OpenFolderBtn'
$ExportBtn     = Get-Ctl 'ExportBtn'
$RiskBadge     = Get-Ctl 'RiskBadge'
$RiskText      = Get-Ctl 'RiskText'
$CountText     = Get-Ctl 'CountText'
$FilterBox     = Get-Ctl 'FilterBox'
$FindingsGrid  = Get-Ctl 'FindingsGrid'
$ActivityBox   = Get-Ctl 'ActivityBox'
$StatusText    = Get-Ctl 'StatusText'
$BusyBar       = Get-Ctl 'BusyBar'
$AdminBadge    = Get-Ctl 'AdminBadge'
$AdminText     = Get-Ctl 'AdminText'
$LangBox       = Get-Ctl 'LangBox'
$SubtitleText  = Get-Ctl 'SubtitleText'
$AuthorText    = Get-Ctl 'AuthorText'
$SecTarget     = Get-Ctl 'SecTarget'
$LblLauncher   = Get-Ctl 'LblLauncher'
$LblInstance   = Get-Ctl 'LblInstance'
$LblGameDir    = Get-Ctl 'LblGameDir'
$LblProcess    = Get-Ctl 'LblProcess'
$SecChecks     = Get-Ctl 'SecChecks'
$FooterNote    = Get-Ctl 'FooterNote'
$RiskTitle     = Get-Ctl 'RiskTitle'
$FilterItem0   = Get-Ctl 'FilterItem0'
$FilterItem1   = Get-Ctl 'FilterItem1'
$FilterItem2   = Get-Ctl 'FilterItem2'
$FilterItem3   = Get-Ctl 'FilterItem3'
$FilterItem4   = Get-Ctl 'FilterItem4'
$TabFindings   = Get-Ctl 'TabFindings'
$TabActivity   = Get-Ctl 'TabActivity'

# ---------------------------------------------------------------- chrome
Update-AdminBadge
if (-not $script:IsAdmin) {
    $ChkNtfs.IsChecked = $false
    $ChkNtfs.IsEnabled = $false
    $ChkFullMft.IsEnabled = $false
}

$FindingsGrid.add_LoadingRow({
    param($sender, $e)
    $item = $e.Row.Item
    if (-not $item) { return }
    try {
        switch ([string]$item.SeverityKey) {
            'Critical' { $e.Row.Background = $script:BrushCritical }
            'High'     { $e.Row.Background = $script:BrushHigh }
            'Medium'   { $e.Row.Background = $script:BrushMedium }
            'Low'      { $e.Row.Background = [Windows.Media.Brushes]::White }
            default    { $e.Row.Background = [Windows.Media.Brushes]::White }
        }
        if ($item.Path) { $e.Row.ToolTip = [string]$item.Path }
    } catch { }
})

# ---------------------------------------------------------------- launchers
try {
    foreach ($l in (Get-McLaunchers)) { [void]$LauncherBox.Items.Add($l) }
    $LauncherBox.DisplayMemberPath = 'Label'
} catch { }

$InstanceBox.DisplayMemberPath = 'Name'
$ProcessBox.DisplayMemberPath = 'Title'

function Select-McFolder {
    param([string]$Initial)
    $dlg = New-Object System.Windows.Forms.FolderBrowserDialog
    $dlg.Description = Get-T 'dialog_pick_title'
    $dlg.ShowNewFolderButton = $false
    if ($Initial -and (Test-Path -LiteralPath $Initial)) { $dlg.SelectedPath = $Initial }
    if ($dlg.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) { return $dlg.SelectedPath }
    return $null
}

function Update-Instances {
    if ($script:Suppress) { return }
    $script:Suppress = $true
    try {
        $InstanceBox.Items.Clear()
        $sel = $LauncherBox.SelectedItem
        if ($sel -and $sel.Id -eq 'custom') {
            if ($script:CustomPath -and (Test-Path -LiteralPath $script:CustomPath)) {
                [void]$InstanceBox.Items.Add([pscustomobject]@{
                    Name     = (Split-Path $script:CustomPath -Leaf)
                    Path     = $script:CustomPath
                    Launcher = 'custom'
                })
                $InstanceBox.SelectedIndex = 0
            }
        } elseif ($sel) {
            foreach ($i in (Get-McInstances -LauncherId $sel.Id)) { [void]$InstanceBox.Items.Add($i) }
            if ($InstanceBox.Items.Count -gt 0) {
                $InstanceBox.SelectedIndex = 0
                $script:LastGoodLauncher = $sel.Id
            }
        }
    } finally { $script:Suppress = $false }
    $picked = $InstanceBox.SelectedItem
    if ($picked -and $picked.Path) { $PathBox.Text = $picked.Path }
}

function Update-Processes {
    $script:Suppress = $true
    try {
        $ProcessBox.Items.Clear()
        foreach ($p in (Get-McProcesses)) { [void]$ProcessBox.Items.Add($p) }
    } finally { $script:Suppress = $false }
}

$LauncherBox.add_SelectionChanged({
    $sel = $LauncherBox.SelectedItem
    if ($sel -and $sel.Id -eq 'custom') {
        # show the picker after the dropdown has closed, otherwise it fights the popup
        $window.Dispatcher.BeginInvoke([Action]{
            $folder = Select-McFolder -Initial $script:CustomPath
            if ($folder) {
                $script:CustomPath = $folder
                Update-Instances
                Set-Status -Type 'custom' -Value $folder
            } elseif ($script:CustomPath) {
                Update-Instances
                Set-Status -Type 'custom' -Value $script:CustomPath
            } else {
                $InstanceBox.Items.Clear()
                $PathBox.Text = ''
                $prev = $script:LastGoodLauncher
                if ($prev) {
                    for ($i = 0; $i -lt $LauncherBox.Items.Count; $i++) {
                        if ($LauncherBox.Items[$i].Id -eq $prev) { $LauncherBox.SelectedIndex = $i; break }
                    }
                }
                Set-Status -Type 'custom_hint'
            }
        }) | Out-Null
        return
    }
    Update-Instances
})

$InstanceBox.add_SelectionChanged({
    if ($script:Suppress) { return }
    $sel = $InstanceBox.SelectedItem
    if ($sel -and $sel.Path) { $PathBox.Text = $sel.Path }
})

$InstanceBox.Add_DropDownClosed({
    if ($script:Suppress) { return }
    $sel = $InstanceBox.SelectedItem
    if ($sel -and $sel.Path) { $PathBox.Text = $sel.Path }
})

$InstanceBox.Add_LostFocus({
    if ($script:Suppress) { return }
    $sel = $InstanceBox.SelectedItem
    if ($sel -and $sel.Path) { $PathBox.Text = $sel.Path; return }
    $t = [string]$InstanceBox.Text
    if (-not $t) { return }
    $t = $t.Trim()
    if (Test-Path -LiteralPath $t) { $PathBox.Text = (Resolve-Path -LiteralPath $t).Path; return }
    $l = $LauncherBox.SelectedItem
    if ($l -and $l.Root) {
        $cand = Join-Path $l.Root $t
        if (Test-Path -LiteralPath $cand) { $PathBox.Text = (Resolve-Path -LiteralPath $cand).Path }
    }
})

$BrowseBtn.add_Click({
    $folder = Select-McFolder -Initial $PathBox.Text
    if ($folder) {
        $script:CustomPath = $folder
        $PathBox.Text = $folder
        if ($LauncherBox.SelectedItem -and $LauncherBox.SelectedItem.Id -eq 'custom') { Update-Instances }
        Set-Status -Type 'game_dir' -Value $folder
    }
})

$RefreshProc.add_Click({
    Update-Processes
    Set-Status -Type 'procs' -Value ([string]$ProcessBox.Items.Count)
})

$ProcessBox.add_SelectionChanged({
    if ($script:Suppress) { return }
    $p = $ProcessBox.SelectedItem
    if ($p -and $p.GameDir) {
        if (Test-Path -LiteralPath $p.GameDir) { $PathBox.Text = $p.GameDir }
        Set-Status -Type 'target' -Value ([string]$p.Pid)
    }
})

$OpenFolderBtn.add_Click({
    if (-not (Test-Path $script:BusRoot)) { New-Item -ItemType Directory -Path $script:BusRoot -Force | Out-Null }
    Start-Process explorer.exe $script:BusRoot
})

$ExportBtn.add_Click({
    if ($script:Findings.Count -eq 0) {
        [System.Windows.MessageBox]::Show((Get-T 'export_empty'), (Get-T 'export_title'), 'OK', 'Information') | Out-Null
        return
    }
    try {
        if (-not (Test-Path $script:BusRoot)) { New-Item -ItemType Directory -Path $script:BusRoot -Force | Out-Null }
        $out = Join-Path $script:BusRoot ("report-{0}.csv" -f (Get-Date -Format 'yyyyMMdd-HHmmss'))
        $script:Findings | Select-Object Time, Severity, Weight, Category, Title, Evidence, Path, Source |
            Export-Csv -LiteralPath $out -NoTypeInformation -Encoding UTF8
        Start-Process notepad.exe $out
    } catch {
        [System.Windows.MessageBox]::Show($_.Exception.Message, (Get-T 'export_failed'), 'OK', 'Warning') | Out-Null
    }
})

# ---------------------------------------------------------------- results
function Test-FilterPass {
    param($f)
    $rank = @{ 'Critical' = 3; 'High' = 2; 'Medium' = 1; 'Info' = 0 }
    $sev = [string]$f.Severity
    $r = 0
    if ($rank.ContainsKey($sev)) { $r = $rank[$sev] }
    switch ($FilterBox.SelectedIndex) {
        1 { return ($r -ge 1) }   # medium and worse
        2 { return ($r -ge 2) }   # high and worse
        3 { return ($r -ge 3) }   # critical only
        4 { return ($r -eq 0) }   # info only
        default { return $true }
    }
}

function Rebuild-Grid {
    $FindingsGrid.Items.Clear()
    $sorted = $script:Findings | Sort-Object -Property @{ Expression = { [int]$_.Weight }; Descending = $true }
    foreach ($f in $sorted) {
        if (Test-FilterPass $f) { [void]$FindingsGrid.Items.Add((New-DisplayRow $f)) }
    }
}

function Add-UiFinding {
    param($f)
    [void]$script:Findings.Add($f)
    if (Test-FilterPass $f) {
        $row = New-DisplayRow $f
        [void]$FindingsGrid.Items.Add($row)
        $FindingsGrid.ScrollIntoView($row)
    }
}

$FilterBox.add_SelectionChanged({ Rebuild-Grid })

# ---------------------------------------------------------------- bus I/O
function Read-NewLog {
    if (-not $script:Bus) { return }
    $p = Join-Path $script:Bus 'run.log'
    if (-not (Test-Path -LiteralPath $p)) { return }
    try { $lines = @([System.IO.File]::ReadAllLines($p)) } catch { return }
    if ($lines.Count -le $script:LogSeen) { return }
    $new = @($lines[$script:LogSeen..($lines.Count - 1)])
    $script:LogSeen = $lines.Count
    foreach ($line in $new) {
        if ($line.Trim()) { $ActivityBox.AppendText($line + "`r`n") }
    }
    $ActivityBox.ScrollToEnd()
    if ($new.Count -gt 0) {
        $last = $new[$new.Count - 1]
        if ($last) { Set-Status -Type 'raw' -Value $last }
    }
}

function Read-NewFindings {
    if (-not $script:Bus) { return }
    $p = Join-Path $script:Bus 'findings.jsonl'
    if (-not (Test-Path -LiteralPath $p)) { return }
    try { $lines = @([System.IO.File]::ReadAllLines($p)) } catch { return }
    while ($script:FindSeen -lt $lines.Count) {
        $line = $lines[$script:FindSeen]
        if (-not $line.Trim()) { $script:FindSeen++; continue }
        try { $obj = $line | ConvertFrom-Json }
        catch { break }
        $script:FindSeen++
        Add-UiFinding $obj
    }
}

# ---------------------------------------------------------------- scan
function Resolve-Target {
    $t = $PathBox.Text
    if ($t -and (Test-Path -LiteralPath $t)) { return (Resolve-Path -LiteralPath $t).Path }
    return $null
}

function Complete-Scan {
    param([string]$Reason)

    $timer.Stop()
    $BusyBar.Visibility = 'Collapsed'
    $ScanBtn.IsEnabled = $true
    $CancelBtn.IsEnabled = $false

    if ($script:Job) {
        $jobState = $script:Job.State
        try { Receive-Job -Job $script:Job -ErrorAction SilentlyContinue | Out-Null } catch { }
        try { Remove-Job -Job $script:Job -Force -ErrorAction SilentlyContinue } catch { }
        $script:Job = $null
        if ($jobState -eq 'Failed') { Set-Status -Type 'failed' }
    }

    Read-NewLog
    Read-NewFindings
    Rebuild-Grid

    $summaryPath = Join-Path $script:Bus 'summary.json'
    if (Test-Path -LiteralPath $summaryPath) {
        try {
            $s = Get-Content -LiteralPath $summaryPath -Raw | ConvertFrom-Json
            Set-Risk -risk $s.Risk -score ([int]$s.Score)
            Set-Count -Type 'summary' -Summary $s
        } catch { }
    } else {
        Set-Count -Type 'plain' -N $script:Findings.Count
        Set-Risk -risk 'Unknown' -score 0
    }
    if ($Reason) { Set-Status -Type $Reason }
}

$ScanBtn.add_Click({
    $instanceDir = Resolve-Target
    $proc = $ProcessBox.SelectedItem
    $procId = 0
    if ($proc) { $procId = [int]$proc.Pid }

    if (-not $instanceDir -and $procId -eq 0) {
        [System.Windows.MessageBox]::Show((Get-T 'dialog_nothing_text'), (Get-T 'dialog_nothing_title'), 'OK', 'Information') | Out-Null
        return
    }

    $options = @{
        Instance    = [bool]$ChkInstance.IsChecked
        Process     = ([bool]$ChkProcess.IsChecked) -and ($procId -gt 0)
        Memory      = [bool]$ChkMemory.IsChecked
        DeepStrings = [bool]$ChkDeep.IsChecked
        Histogram   = [bool]$ChkHistogram.IsChecked
        Deleted     = $true
        Ntfs        = [bool]$ChkNtfs.IsChecked
        FullMft     = [bool]$ChkFullMft.IsChecked
        Prefetch    = [bool]$ChkPrefetch.IsChecked
        LooseFiles  = [bool]$ChkLoose.IsChecked
    }

    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    $script:Bus = Join-Path $script:BusRoot $stamp
    New-Item -ItemType Directory -Path $script:Bus -Force | Out-Null

    $script:Findings.Clear()
    $FindingsGrid.Items.Clear()
    $ActivityBox.Clear()
    $script:LogSeen = 0
    $script:FindSeen = 0
    Set-Count -Type 'scanning'
    Set-Risk -risk 'Running' -score 0

    $ScanBtn.IsEnabled = $false
    $CancelBtn.IsEnabled = $true
    $BusyBar.Visibility = 'Visible'
    Set-Status -Type 'starting'

    try {
        $script:Job = Start-McScanJob -Root $script:Root -InstanceDir $instanceDir -ProcessId $procId -Options $options -BusPath $script:Bus -IsAdmin $script:IsAdmin
    } catch {
        Set-Status -Type 'start_error' -Value $_.Exception.Message
        $ScanBtn.IsEnabled = $true
        $CancelBtn.IsEnabled = $false
        $BusyBar.Visibility = 'Collapsed'
        return
    }
    $timer.Start()
})

$CancelBtn.add_Click({
    if ($script:Job) { try { Stop-Job -Job $script:Job } catch { } }
    Complete-Scan -Reason 'cancelled'
})

# ---------------------------------------------------------------- timer
$timer = New-Object System.Windows.Threading.DispatcherTimer
$timer.Interval = [TimeSpan]::FromMilliseconds(400)
$timer.Add_Tick({
    Read-NewLog
    Read-NewFindings
    if ($script:Job -and $script:Job.State -ne 'Running') {
        Complete-Scan -Reason 'complete'
    }
})

$window.Add_Closing({
    if ($script:Job) { try { Stop-Job -Job $script:Job } catch { } }
})


function Apply-Language {
    if ($LangBox.SelectedIndex -eq 1) { $script:Lang = 'pl' } else { $script:Lang = 'en' }
    $t = $script:Strings[$script:Lang]
    $SubtitleText.Text = $t['subtitle']
    $AuthorText.Text = $t['author']
    $ExportBtn.Content = $t['export_csv']
    $OpenFolderBtn.Content = $t['results_folder']
    $SecTarget.Text = $t['sec_target']
    $LblLauncher.Text = $t['lbl_launcher']
    $LblInstance.Text = $t['lbl_instance']
    $LblGameDir.Text = $t['lbl_gamedir']
    $LblProcess.Text = $t['lbl_process']
    $RefreshProc.Content = $t['refresh']
    $SecChecks.Text = $t['sec_checks']
    $ChkInstance.Content = $t['chk_instance']
    $ChkProcess.Content = $t['chk_process']
    $ChkMemory.Content = $t['chk_memory']
    $ChkDeep.Content = $t['chk_deep']
    $ChkHistogram.Content = $t['chk_histogram']
    $ChkNtfs.Content = $t['chk_ntfs']
    $ChkFullMft.Content = $t['chk_full_mft']
    $ChkPrefetch.Content = $t['chk_prefetch']
    $ChkLoose.Content = $t['chk_loose']
    $ScanBtn.Content = $t['scan']
    $CancelBtn.Content = $t['cancel']
    $FooterNote.Text = $t['footer_note']
    $RiskTitle.Text = $t['risk_title']
    $f = $t['filter']
    $FilterItem0.Content = $f[0]
    $FilterItem1.Content = $f[1]
    $FilterItem2.Content = $f[2]
    $FilterItem3.Content = $f[3]
    $FilterItem4.Content = $f[4]
    $TabFindings.Header = $t['tab_findings']
    $TabActivity.Header = $t['tab_activity']
    $cols = $t['cols']
    for ($i = 0; $i -lt 6; $i++) { $FindingsGrid.Columns[$i].Header = $cols[$i] }
    foreach ($item in $LauncherBox.Items) {
        if ($item.Id -eq 'custom') { $item.Label = $t['launcher_custom'] }
    }
    try { $LauncherBox.Items.Refresh() } catch { }
    Update-AdminBadge
    Update-RiskDisplay
    Update-CountText
    Update-StatusText
    Rebuild-Grid
}

# ---------------------------------------------------------------- start
try { Update-Instances } catch { }
try { Update-Processes } catch { }

if ($LauncherBox.Items.Count -gt 0) { $LauncherBox.SelectedIndex = 0 }

Set-Status -Type 'ready'
$LangBox.add_SelectionChanged({ Apply-Language })
Apply-Language

if ($SelfTest) {
    $firstProc = ''
    if ($ProcessBox.Items.Count -gt 0) { $firstProc = $ProcessBox.Items[0].Title }
    Write-Output ("SELFTEST OK launchers={0} instances={1} processes={2} path='{3}' proc='{4}'" -f `
        $LauncherBox.Items.Count, $InstanceBox.Items.Count, $ProcessBox.Items.Count, $PathBox.Text, $firstProc)
    $window.Close()
    return
}

[void]$window.ShowDialog()
