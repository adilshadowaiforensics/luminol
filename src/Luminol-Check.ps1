<#
.SYNOPSIS
  LUMINOL Check - what AI evidence still exists on this computer, and how long before it is gone.

.DESCRIPTION
  Free tool by Shadow AI Forensics. Runs as the current Windows user. No administrator rights, no internet, no
  installation. It writes one HTML report (and the same data as JSON) to Documents\LUMINOL and opens it.

  What it reads:
    - names, sizes and dates of files in known AI app and browser folders;
    - whether visited browser URL hosts match listed AI sites, and whether AI app names appear in the Windows
      notification database, as a yes/no per site;
    - the "downloaded from" mark Windows stores with downloaded files (site name only).
  It does not read conversation text. LUMINOL does not change the contents, size, dates or attributes of any file it
  checks - except that Windows may update the last-access time of files and folders it reads.

.PARAMETER ProfileRoot
  User profile to check. Default: the current user's profile.
.PARAMETER OutDir
  Where the report is written. Default: Documents\LUMINOL.
.PARAMETER NoOpen
  Do not open the report when done.
.PARAMETER Timestamp
  Opt-in sealed snapshot: after writing the report, send ONLY its SHA-256 fingerprint (mixed with a random number)
  to public OpenTimestamps calendars and save the proof files next to the report. Without this switch, nothing
  leaves the computer.
.PARAMETER ProgressSink
  For the LUMINOL app window: a synchronized hashtable that receives the current step, a percentage and the
  report paths. Changes nothing about what is checked.
#>
[CmdletBinding(PositionalBinding = $false)]
param(
  [string]$ProfileRoot = $env:USERPROFILE,
  [string]$OutDir = '',
  [switch]$NoOpen,
  [string]$Now = '',
  [string]$TimeZoneForTest = '',
  [hashtable]$ProgressSink = $null,
  [switch]$Timestamp,
  [string[]]$TimestampCalendars = @(),
  [string[]]$BrowserProcessesForTest = $null,
  [switch]$SampleData,
  [string]$LastAccessRawForTest = ''
)

Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'
# Locked-down company PCs (AppLocker/WDAC) run unapproved scripts in Constrained Language Mode, where LUMINOL cannot
# work. Say so plainly instead of failing on the first line (stress test 2026-10-18).
if ($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') {
  Write-Host 'LUMINOL cannot run on this computer: its security settings only let approved scripts run (PowerShell "Constrained Language Mode", usually set by the IT department). Nothing was checked. Ask IT to run LUMINOL, or to allow it.' -ForegroundColor Red
  exit 3
}
# Dates in the report are always Gregorian and in English, whatever the Windows language or calendar: on Arabic
# (Saudi) or Thai Windows the default calendar would write the year as 1448 or 2569 (stress test 2026-10-18).
$Inv = [Globalization.CultureInfo]::InvariantCulture
$reportTimeZone = if ($TimeZoneForTest) { [TimeZoneInfo]::FindSystemTimeZoneById($TimeZoneForTest) } else { [TimeZoneInfo]::Local }
function Local-Date($dt) { return [TimeZoneInfo]::ConvertTimeFromUtc($dt.ToUniversalTime(), $reportTimeZone) }
$LuminolVersion = '0.1.2'
$started = Get-Date
$nowUtc = if ($Now) { [datetime]::Parse($Now).ToUniversalTime() } else { (Get-Date).ToUniversalTime() }
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$problems = New-Object System.Collections.ArrayList
$partialChecks = New-Object System.Collections.ArrayList
$partialPatterns = @{}
function Add-Partial([string]$message) {
  if (-not $partialChecks.Contains($message)) {
    [void]$partialChecks.Add($message)
    [void]$problems.Add($message)
  }
}
function Set-Progress([string]$step, [double]$percent) {
  if ($null -ne $ProgressSink) { $ProgressSink['step'] = $step; $ProgressSink['percent'] = [Math]::Round($percent) }
}
Set-Progress 'Starting' 1

# Process names are sufficient for this warning; command lines and window titles are never collected.
$browserNames = [ordered]@{ chrome = 'Chrome'; msedge = 'Edge'; firefox = 'Firefox'; brave = 'Brave'; opera = 'Opera'; vivaldi = 'Vivaldi'; arc = 'Arc' }
$runningNames = if ($null -ne $BrowserProcessesForTest) { @($BrowserProcessesForTest | ForEach-Object { $_ -split ',' }) } else { @(Get-Process -ErrorAction SilentlyContinue | ForEach-Object { $_.ProcessName }) }
$browsersOpen = @($browserNames.Keys | Where-Object { $runningNames -contains $_ } | ForEach-Object { $browserNames[$_] })
foreach ($browser in $browsersOpen) {
  Write-Host "$browser is open; its history may be changing or unreadable. Close it for a more complete check, or continue." -ForegroundColor Yellow
}

$outDirGiven = [bool]$OutDir
if (-not $OutDir) { $OutDir = Join-Path ([Environment]::GetFolderPath('MyDocuments')) 'LUMINOL' }
function Test-Writable([string]$dir) {
  try {
    if (-not (Test-Path -LiteralPath $dir)) { [void](New-Item -ItemType Directory -Path $dir -Force) }
    $probe = Join-Path $dir ('.luminol-write-test-' + [guid]::NewGuid().ToString('N'))
    [IO.File]::WriteAllText($probe, ''); Remove-Item -LiteralPath $probe -Force
    return $true
  } catch { return $false }
}
$catalogPath = Join-Path $here 'catalog.json'
$templatePath = Join-Path $here 'report-template.html'
foreach ($p in @($catalogPath, $templatePath)) {
  if (-not (Test-Path -LiteralPath $p)) { Write-Host "LUMINOL: missing $([IO.Path]::GetFileName($p)). Keep all files from the download together." -ForegroundColor Red; if ($null -ne $ProgressSink) { $ProgressSink['error'] = "Missing file: $(Split-Path -Leaf $p). Keep all files from the download together." }; exit 2 }
}
$catalog = [IO.File]::ReadAllText($catalogPath, [Text.Encoding]::UTF8) | ConvertFrom-Json
$template = [IO.File]::ReadAllText($templatePath, [Text.Encoding]::UTF8)

# ----------------------------------------------------------------------------------------------- paths
$isCurrentUser = ($ProfileRoot.TrimEnd('\') -eq $env:USERPROFILE.TrimEnd('\'))
$nonDefaultNames = New-Object System.Collections.ArrayList
foreach ($name in @('Now', 'TimeZoneForTest', 'BrowserProcessesForTest', 'LastAccessRawForTest', 'TimestampCalendars', 'SampleData')) {
  if ($PSBoundParameters.ContainsKey($name)) { [void]$nonDefaultNames.Add($name) }
}
if (-not $isCurrentUser) { [void]$nonDefaultNames.Add('ProfileRoot') }
$roots = @{
  'USERPROFILE'  = $ProfileRoot.TrimEnd('\')
  'APPDATA'      = $(if ($isCurrentUser -and $env:APPDATA) { $env:APPDATA } else { Join-Path $ProfileRoot 'AppData\Roaming' })
  'LOCALAPPDATA' = $(if ($isCurrentUser -and $env:LOCALAPPDATA) { $env:LOCALAPPDATA } else { Join-Path $ProfileRoot 'AppData\Local' })
  'PROGRAMFILES' = $(if ($isCurrentUser -and $env:ProgramFiles) { $env:ProgramFiles } else { Join-Path $ProfileRoot 'Program Files' })
  'PROGRAMFILESX86' = $(if ($isCurrentUser -and ${env:ProgramFiles(x86)}) { ${env:ProgramFiles(x86)} } else { Join-Path $ProfileRoot 'Program Files (x86)' })
}

function Expand-Token([string]$path) {
  foreach ($k in $roots.Keys) { $path = $path.Replace("%$k%", $roots[$k]) }
  return $path
}

# Paths in the report never show the user name: the profile folder is shown as %USERPROFILE%.
function Hide-Profile([string]$path) {
  $path = Remove-LongPrefix $path
  foreach ($k in @('PROGRAMFILESX86', 'PROGRAMFILES', 'LOCALAPPDATA', 'APPDATA', 'USERPROFILE')) {
    $r = $roots[$k]
    # Exception messages can quote a full path in the middle of a sentence.
    $path = [regex]::Replace($path, [regex]::Escape($r), "%$k%", [Text.RegularExpressions.RegexOptions]::IgnoreCase)
  }
  $path = [regex]::Replace($path, '(?i)[A-Za-z]:\\Users\\[^\\/\r\n]+', '%USERPROFILE%')
  # A folder outside the profile (a redirected Documents on H:\home\<account>) can still name the account (B2).
  if ($env:USERNAME) { $path = [regex]::Replace($path, '(?i)(?<=\\)' + [regex]::Escape($env:USERNAME) + '(?=\\|$)', '%USERNAME%') }
  return $path
}
function Hide-HistoryPath($bp) {
  $full = Remove-LongPrefix $bp.history
  if ($full.StartsWith($roots['USERPROFILE'] + '\', [StringComparison]::OrdinalIgnoreCase)) { return (Hide-Profile $full) }
  return "%EXTERNAL_PROFILE%\$($bp.profile)\$([IO.Path]::GetFileName($full))"
}

# Windows PowerShell 5.1 cannot open a path longer than 260 characters unless it is given in Windows' long-path form
# (\\?\C:\... or \\?\UNC\server\share\...); measured 20 Nov 2026, LongPathsEnabled = 0. File walks use that form so
# deep folders are searched (HQ defect S04); the prefix is removed again before any path reaches the report.
function Add-LongPrefix([string]$path) {
  if ($path.StartsWith('\\?\')) { return $path }
  if ($path.StartsWith('\\')) { return '\\?\UNC\' + $path.Substring(2) }
  return '\\?\' + $path
}
function Remove-LongPrefix([string]$path) {
  if (-not $path) { return $path }
  return $path.Replace('\\?\UNC\', '\\').Replace('\\?\', '')
}

function Iso($dt) { if ($null -eq $dt) { return $null } return $dt.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', $Inv) }

# Files matching a catalogue pattern. Each wildcard segment is matched in its own directory;
# "**" spans any number of directories. Reparse points are not traversed.
function Get-ReparseLocation([string]$path) {
  $full = [IO.Path]::GetFullPath($path)
  $profileFull = [IO.Path]::GetFullPath($ProfileRoot).TrimEnd('\')
  # A profile root may itself be a junction. Trust it and inspect only its children.
  $inside = $full.StartsWith($profileFull + '\', [StringComparison]::OrdinalIgnoreCase)
  $cursor = if ($inside) { $profileFull } else { [IO.Path]::GetPathRoot($full) }
  $relative = $full.Substring($cursor.Length).TrimStart('\')
  foreach ($segment in @($relative -split '\\')) {
    if (-not $segment) { continue }
    # [IO.Path]::Combine, not Join-Path: Join-Path throws for a drive letter that is not present (an unplugged USB stick,
    # an unmapped home drive), which ended the whole check (independent review 0.1.2, B1).
    $cursor = [IO.Path]::Combine($cursor, $segment)
    if (-not (Test-Path -LiteralPath $cursor)) { break }
    $entry = Get-Item -LiteralPath $cursor -Force -ErrorAction Stop
    if (($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { return $cursor }
  }
  return ''
}
function Mark-LinkedPattern([string]$pattern, [string]$location) {
  $partialPatterns[$pattern] = 'linked'
  Add-Partial "$(Hide-Profile $location): This folder is a link to another location. LUMINOL does not follow links, so it was not checked."
}
function Get-PatternFiles([string]$pattern, [int]$cap = 20000) {
  $full = Expand-Token $pattern
  if ($full -notmatch '[\*\?]') {
    $link = Get-ReparseLocation $full
    if ($link) { Mark-LinkedPattern $pattern $link; return @() }
    if (Test-Path -LiteralPath (Add-LongPrefix $full) -PathType Leaf) {
      return @(Get-Item -LiteralPath (Add-LongPrefix $full) -Force)
    }
    return @()
  }
  $parts = $full -split '\\'
  $baseParts = @()
  foreach ($seg in $parts) { if ($seg -match '[\*\?]') { break }; $baseParts += $seg }
  $base = $baseParts -join '\'
  $link = Get-ReparseLocation $base
  if ($link) { Mark-LinkedPattern $pattern $link; return @() }
  if (-not (Test-Path -LiteralPath (Add-LongPrefix $base) -PathType Container)) { return @() }
  $remaining = @($parts[$baseParts.Count..($parts.Count - 1)])
  $hits = New-Object System.Collections.ArrayList
  $linkedSkipped = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
  $pending = New-Object System.Collections.Stack
  $pending.Push(@{ dir = (Add-LongPrefix $base); index = 0 })
  try {
    while ($pending.Count -and $hits.Count -le $cap) {
      $state = $pending.Pop()
      $dir = [string]$state.dir
      $index = [int]$state.index
      $segment = [string]$remaining[$index]
      if ($segment -eq '**') {
        $pending.Push(@{ dir = $dir; index = $index + 1 })
        foreach ($child in @(Get-ChildItem -LiteralPath $dir -Directory -Force -ErrorAction Stop)) {
          if (($child.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0) {
            $pending.Push(@{ dir = $child.FullName; index = $index })
          } else {
            [void]$linkedSkipped.Add($child.FullName)
          }
        }
      } elseif ($index -eq $remaining.Count - 1) {
        foreach ($file in @(Get-ChildItem -LiteralPath $dir -File -Force -ErrorAction Stop)) {
          if ($file.Name -like $segment -and ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0) {
            [void]$hits.Add($file)
            if ($hits.Count -gt $cap) { break }
          }
        }
      } else {
        foreach ($child in @(Get-ChildItem -LiteralPath $dir -Directory -Force -ErrorAction Stop)) {
          if ($child.Name -like $segment -and ($child.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0) {
            $pending.Push(@{ dir = $child.FullName; index = $index + 1 })
          } elseif ($child.Name -like $segment) {
            Mark-LinkedPattern $pattern $child.FullName
          }
        }
      }
    }
    if ($linkedSkipped.Count) {
      if ([string]$partialPatterns[$pattern] -ne 'linked') { $partialPatterns[$pattern] = $true }
      Add-Partial "$($linkedSkipped.Count) linked folder(s) under $(Hide-Profile $base) were not followed."
    }
    if ($hits.Count -gt $cap) {
      if ([string]$partialPatterns[$pattern] -ne 'linked') { $partialPatterns[$pattern] = $true }
      Add-Partial "File scan of $(Hide-Profile $base) stopped after $cap matching files. Its count and date range are partial; more files exist."
      return @($hits.GetRange(0, $cap).ToArray())
    }
    return @($hits.ToArray())
  } catch {
    if ([string]$partialPatterns[$pattern] -ne 'linked') { $partialPatterns[$pattern] = $true }
    Add-Partial "Could not fully list $(Hide-Profile $base): $(Hide-Profile $_.Exception.Message)"
    return @($hits.ToArray())
  }
}

function Summarize-Files($files) {
  $files = @($files)
  if ($files.Count -eq 0) { return $null }
  $newest = ($files | Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 1).LastWriteTimeUtc
  $oldest = ($files | Sort-Object LastWriteTimeUtc | Select-Object -First 1).LastWriteTimeUtc
  $bytes = ($files | Measure-Object -Property Length -Sum).Sum
  return [ordered]@{ files = $files.Count; bytes = [long]$bytes; newest = (Iso $newest); oldest = (Iso $oldest) }
}

# Yes/no search for short ASCII names inside a file (e.g. "chatgpt.com"). Opens read-only and shares the file with
# the app that owns it. Returns $null when the file cannot be read (typically locked by a running browser).
function Find-Needles([string]$path, [string[]]$needles, [long]$maxBytes = 800MB) {
  $found = New-Object 'System.Collections.Generic.HashSet[string]'
  # Lower-case the text once per chunk and search ordinally: same result as a case-insensitive search for these ASCII
  # names, about 70 times faster (a 1 GB browser history took 591 s, now about 8 s - stress test 2026-10-18).
  $lower = @{}; foreach ($x in $needles) { $lower[$x] = $x.ToLowerInvariant() }
  # Windows and some apps store text as UTF-16LE: the same name then appears with a zero byte after each letter. Search
  # that form too (evidence standard, hazard C2; 23 Nov 2026). Read as Latin-1, it is the name with "`0" between letters.
  $wide = @{}; foreach ($x in $needles) { $wide[$x] = (($lower[$x].ToCharArray() | ForEach-Object { [string]$_ + [char]0 }) -join '') }
  try {
    $fs = [IO.File]::Open($path, [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
  } catch {
    return $null
  }
  try {
    $latin1 = [Text.Encoding]::GetEncoding(28591)
    $buf = New-Object byte[] (4MB)
    $longest = 2 * ($needles | Measure-Object -Property Length -Maximum).Maximum
    $tail = ''
    $total = 0L
    while (($n = $fs.Read($buf, 0, $buf.Length)) -gt 0) {
      $total += $n
      $chunk = ($tail + $latin1.GetString($buf, 0, $n)).ToLowerInvariant()
      foreach ($needle in $needles) {
        if (-not $found.Contains($needle) -and ($chunk.IndexOf($lower[$needle], [StringComparison]::Ordinal) -ge 0 -or $chunk.IndexOf($wide[$needle], [StringComparison]::Ordinal) -ge 0)) { [void]$found.Add($needle) }
      }
      if ($found.Count -eq $needles.Count) { break }
      if ($total -ge $maxBytes) {
        if ($fs.Position -lt $fs.Length) {
          $partialReads[$path] = $true
          Add-Partial "Site-name search of $(Hide-Profile $path) stopped after $total of $($fs.Length) bytes. Any match beyond that point is unknown."
        }
        break
      }
      $keep = [Math]::Min($chunk.Length, $longest)
      $tail = $chunk.Substring($chunk.Length - $keep)
    }
  } finally {
    $fs.Dispose()
  }
  return ,([string[]]@($found))
}

# ----------------------------------------------------------------------------------------------- services
$domainToService = @{}
$domainHostRules = @{}
$serviceNames = @{}
foreach ($s in $catalog.services) {
  $serviceNames[$s.id] = $s.name
  foreach ($d in $s.domains) { $domainToService[$d] = $s.id; $domainHostRules[$d] = $s.host_match }
}
$partialReads = @{}
$servicesSeen = @{}   # service id -> list of where it was seen
function Note-Service([string]$service, [string]$where) {
  if (-not $service -or $service -eq '*') { return }
  if (-not $servicesSeen.ContainsKey($service)) { $servicesSeen[$service] = New-Object System.Collections.ArrayList }
  if (-not $servicesSeen[$service].Contains($where)) { [void]$servicesSeen[$service].Add($where) }
}

# ----------------------------------------------------------------------------------------------- browsers
$chromiumRoots = [ordered]@{}
foreach ($browser in $catalog.browsers) {
  if ($browser.read -and $browser.engine -eq 'chromium') { $chromiumRoots[$browser.name] = $browser.root }
}

$historyDiscoveryIssues = New-Object System.Collections.ArrayList
function Add-HistoryDiscoveryIssue([string]$browser, [string]$reason) {
  if (-not @($historyDiscoveryIssues | Where-Object { $_.browser -eq $browser -and $_.reason -eq $reason }).Count) {
    [void]$historyDiscoveryIssues.Add([ordered]@{ browser = $browser; reason = $reason })
    Add-Partial 'Browser profile discovery could not be completed.'
  }
}
function New-HistoryProfile([string]$browser, [string]$dir, [string]$engine, $reason = $null) {
  $file = if ($engine -eq 'gecko') { 'places.sqlite' } else { 'History' }
  $dir = $dir.Replace('/', '\')
  if ($dir -notmatch '^[A-Za-z]:\\$') { $dir = $dir.TrimEnd('\') }
  return [ordered]@{ browser = $browser; profile = [IO.Path]::GetFileName($dir.TrimEnd('\')); dir = $dir; history = [IO.Path]::Combine($dir, $file); engine = $engine; reason = $reason }
}
function Get-MissingHistoryReason([string]$history) {
  if (Get-ReparseLocation $history) { return 'linked' }
  if ([IO.File]::Exists($history)) { return $null }
  foreach ($suffix in @('-wal', '-journal')) {
    if ([IO.File]::Exists($history + $suffix)) { return 'companion_without_main' }
  }
  return 'history_missing'
}
function Get-ChromiumProfiles {
  $out = New-Object System.Collections.ArrayList
  foreach ($browser in $chromiumRoots.Keys) {
    $root = Expand-Token $chromiumRoots[$browser]
    if (-not (Test-Path -LiteralPath $root -PathType Container)) { continue }
    if (Get-ReparseLocation $root) { [void]$out.Add((New-HistoryProfile $browser $root 'chromium' 'linked')); continue }
    $listed = @()
    try {
      $state = Join-Path $root 'Local State'
      if (Get-ReparseLocation $state) { throw 'Linked Local State' }
      $json = [IO.File]::ReadAllText($state) | ConvertFrom-Json -ErrorAction Stop
      if ($json -isnot [pscustomobject] -or $json.profile.info_cache -isnot [pscustomobject]) { throw 'Invalid Local State' }
      $listed = @($json.profile.info_cache.PSObject.Properties.Name)
    } catch { Add-HistoryDiscoveryIssue $browser 'local_state_unreadable' }
    $dirs = @()
    try { $dirs = @(Get-ChildItem -LiteralPath $root -Directory -Force -ErrorAction Stop) }
    catch { Add-HistoryDiscoveryIssue $browser 'locked' }
    foreach ($d in $dirs) {
      if ($d.Name -in @('System Profile', 'Guest Profile')) { continue }
      $hist = Join-Path $d.FullName 'History'
      # Keep the existing Opera layout and custom profiles that already have a History file or companion.
      if ($d.Name -notin $listed -and $d.Name -notmatch '^(Default|Profile \d+)$' -and
          -not ($browser -eq 'Opera' -and $d.Name -like 'Opera*') -and -not [IO.File]::Exists($hist) -and
          -not [IO.File]::Exists($hist + '-wal') -and -not [IO.File]::Exists($hist + '-journal')) { continue }
      $reason = $null
      if (Get-ReparseLocation $d.FullName) { $reason = 'linked' }
      else { $reason = Get-MissingHistoryReason $hist }
      [void]$out.Add((New-HistoryProfile $browser $d.FullName 'chromium' $reason))
    }
    foreach ($name in $listed) {
      if ($name -in @('System Profile', 'Guest Profile') -or $name -match '[\\/:]' -or $name -in @('.', '..')) { continue }
      $dir = Join-Path $root $name
      if (-not [IO.Directory]::Exists($dir)) { [void]$out.Add((New-HistoryProfile $browser $dir 'chromium' 'listed_profile_missing')) }
    }
  }
  foreach ($profile in @(Get-FirefoxProfiles)) { [void]$out.Add($profile) }
  return $out
}
function Get-FirefoxProfiles {
  $out = New-Object System.Collections.ArrayList
  foreach ($browser in @($catalog.browsers | Where-Object { $_.read -and $_.engine -eq 'gecko' })) {
    $ff = Expand-Token $browser.root
    $base = Split-Path $ff -Parent
    if (-not [IO.Directory]::Exists($base)) { continue }
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $paths = New-Object System.Collections.ArrayList
    $sections = [ordered]@{}
    try {
      $ini = Join-Path $base 'profiles.ini'
      if (Get-ReparseLocation $ini) { throw 'Linked profiles.ini' }
      $section = $null; $bad = $false
      foreach ($line in [IO.File]::ReadAllLines($ini)) {
        $line = $line.Trim()
        if (-not $line -or $line.StartsWith(';') -or $line.StartsWith('#')) { continue }
        if ($line -match '^\[([^\]]+)\]$') { $section = $Matches[1]; $sections[$section] = @{}; continue }
        if ($section -and $line -match '^([^=]+)=(.*)$') { $sections[$section][$Matches[1].Trim()] = $Matches[2].Trim() }
        else { $bad = $true }
      }
      if (-not $sections.Count) { $bad = $true }
      foreach ($key in $sections.Keys) {
        $values = $sections[$key]; $path = $null
        if ($key -match '^Profile\d+$') {
          if (-not $values['Path'] -or $values['IsRelative'] -notin @('0','1')) { $bad = $true; continue }
          $path = $values['Path']
          if ($values['IsRelative'] -eq '1') {
            if ([IO.Path]::IsPathRooted($path)) { $bad = $true; continue }
            $path = Join-Path $base $path
          } elseif (-not [IO.Path]::IsPathRooted($path)) { $bad = $true; continue }
        } elseif ($key -match '^Install') {
          if (-not $values['Default']) { $bad = $true; continue }
          $path = $values['Default']
          if (-not [IO.Path]::IsPathRooted($path)) { $path = Join-Path $base $path }
        }
        if ($path) { [void]$paths.Add($path) }
      }
      if ($bad) { Add-HistoryDiscoveryIssue $browser.name 'profiles_ini_unreadable' }
    } catch { Add-HistoryDiscoveryIssue $browser.name 'profiles_ini_unreadable' }
    # Retain unlisted old profiles. Never enumerate a linked Profiles directory.
    if (Get-ReparseLocation $ff) { [void]$paths.Add($ff) }
    elseif ([IO.Directory]::Exists($ff)) {
      try { foreach ($dir in @(Get-ChildItem -LiteralPath $ff -Directory -Force -ErrorAction Stop)) { [void]$paths.Add($dir.FullName) } }
      catch { Add-HistoryDiscoveryIssue $browser.name 'locked' }
    }
    foreach ($path in $paths) {
      $reason = $null
      $path = $path.Replace('/', '\')
      # Classify UNC and device paths before any filesystem operation; stay offline.
      if ($path -match '^[\\/]{2}') { $path = $path.TrimEnd('\'); $reason = 'network_path' }
      else {
        # IsPathRooted also accepts drive-relative C:folder and root-relative \folder.
        # profiles.ini IsRelative=0 requires an absolute drive path.
        if ($path -notmatch '^[A-Za-z]:\\') { Add-HistoryDiscoveryIssue $browser.name 'profiles_ini_unreadable'; continue }
        try {
          $path = [IO.Path]::GetFullPath($path)
          if ($path -notmatch '^[A-Za-z]:\\$') { $path = $path.TrimEnd('\') }
        }
        catch { Add-HistoryDiscoveryIssue $browser.name 'profiles_ini_unreadable'; continue }
      }
      if (-not $seen.Add($path)) { continue }
      if (-not $reason) {
        # One listed path must never end the run (B1): a drive that is not present is a missing profile; any other
        # failure while classifying it is a discovery issue, reported as could not check.
        try {
          if (-not [IO.Directory]::Exists([IO.Path]::GetPathRoot($path))) { $reason = 'listed_profile_missing' }
          elseif (Get-ReparseLocation $path) { $reason = 'linked' }
          elseif (-not [IO.Directory]::Exists($path)) { $reason = 'listed_profile_missing' }
          else { $reason = Get-MissingHistoryReason ([IO.Path]::Combine($path, 'places.sqlite')) }
        } catch { Add-HistoryDiscoveryIssue $browser.name 'profiles_ini_unreadable'; continue }
      }
      [void]$out.Add((New-HistoryProfile $browser.name $path 'gecko' $reason))
    }
  }
  return $out
}
$browserProfiles = Get-ChromiumProfiles

# The inbox Windows SQLite library is used only on a private copy, never on the browser's files.
# No native binary is distributed. If policy blocks the interop helper, the profile is partial.
function Initialize-HistorySqlite {
  if ('Luminol.HistorySqlite' -as [type]) { return }
  Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
namespace Luminol {
public sealed class HistoryReadResult {
  public string[] Services;
  public bool Readable;
  public bool Partial;
  public string Reason;
  public string Source;
  public string RecordState;
  public int? FramesUnreadAfterDamage;
  public int? UrlRowWithoutVisit;
  public string Diagnostic;
}
public static class HistorySqlite {
  [UnmanagedFunctionPointer(CallingConvention.Cdecl)] delegate int Progress(IntPtr unused);
  [DllImport("winsqlite3.dll", CallingConvention=CallingConvention.Cdecl)]
  [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
  static extern int sqlite3_open_v2(byte[] path, out IntPtr db, int flags, IntPtr vfs);
  [DllImport("winsqlite3.dll", CallingConvention=CallingConvention.Cdecl)]
  [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
  static extern int sqlite3_close(IntPtr db);
  [DllImport("winsqlite3.dll", CallingConvention=CallingConvention.Cdecl)]
  [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
  static extern int sqlite3_prepare_v2(IntPtr db, byte[] sql, int length, out IntPtr stmt, IntPtr tail);
  [DllImport("winsqlite3.dll", CallingConvention=CallingConvention.Cdecl)]
  [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
  static extern int sqlite3_step(IntPtr stmt);
  [DllImport("winsqlite3.dll", CallingConvention=CallingConvention.Cdecl)]
  [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
  static extern int sqlite3_finalize(IntPtr stmt);
  [DllImport("winsqlite3.dll", CallingConvention=CallingConvention.Cdecl)]
  [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
  static extern IntPtr sqlite3_column_text(IntPtr stmt, int column);
  [DllImport("winsqlite3.dll", CallingConvention=CallingConvention.Cdecl)]
  [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
  static extern int sqlite3_column_bytes(IntPtr stmt, int column);
  [DllImport("winsqlite3.dll", CallingConvention=CallingConvention.Cdecl)]
  [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
  static extern void sqlite3_progress_handler(IntPtr db, int instructions, Progress progress, IntPtr arg);

  const int MaxRows = 1000000;
  const int MaxRecordPayload = 2 * 1024 * 1024;
  const int MaxBtreeDepth = 64;
  const int MaxOverflowPages = 512;
  const double MaxSeconds = 15.0;

  static byte[] Utf8(string s) { return Encoding.UTF8.GetBytes(s + "\0"); }
  static string Text(IntPtr stmt) {
    int n=sqlite3_column_bytes(stmt,0);
    if(n>1048576) throw new InvalidOperationException("URL record limit");
    byte[] bytes=new byte[n];
    if(n>0) Marshal.Copy(sqlite3_column_text(stmt,0),bytes,0,n);
    return Encoding.UTF8.GetString(bytes);
  }
  static ushort U16BE(byte[] b, int i) { return (ushort)((b[i]<<8)|b[i+1]); }
  static uint Word(byte[] b, int i, bool little) {
    return little ? (uint)(b[i]|b[i+1]<<8|b[i+2]<<16|b[i+3]<<24) : (uint)(b[i]<<24|b[i+1]<<16|b[i+2]<<8|b[i+3]);
  }
  static void Sum(byte[] b, int start, int n, bool little, ref uint a, ref uint c) {
    unchecked { for(int i=start;i<start+n;i+=8) { a+=Word(b,i,little)+c; c+=Word(b,i+4,little)+a; } }
  }
  static void ReadExact(Stream stream, byte[] b) {
    int pos=0,n;
    while(pos<b.Length && (n=stream.Read(b,pos,b.Length-pos))>0) pos+=n;
    if(pos!=b.Length) throw new InvalidOperationException("Truncated companion");
  }
  static bool IsValidPageSize(uint size) {
    return size>=512 && size<=65536 && (size&(size-1))==0;
  }
  static bool HasSqliteHeader(byte[] header) {
    if(header==null || header.Length<100) return false;
    string magic="SQLite format 3\0";
    for(int i=0;i<16;i++) if(header[i]!=(byte)magic[i]) return false;
    return true;
  }
  static int ReadMainPageSize(string path) {
    byte[] header=new byte[100];
    using(var s=File.OpenRead(path)) {
      if(s.Length<100) return -1;
      ReadExact(s,header);
    }
    if(!HasSqliteHeader(header)) return -1;
    uint raw=U16BE(header,16);
    uint size=(raw==1)?65536u:raw;
    return IsValidPageSize(size) ? (int)size : -1;
  }
  static void MatchUrl(string rawUrl, string[] ids, string[] domains, string[] rules, HashSet<string> found) {
    if(string.IsNullOrEmpty(rawUrl) || rawUrl.Length>1048576) return;
    Uri uri;
    if(!Uri.TryCreate(rawUrl,UriKind.Absolute,out uri) || (uri.Scheme!="https" && uri.Scheme!="http")) return;
    string host;
    try { host=uri.IdnHost.TrimEnd('.').ToLowerInvariant(); } catch(UriFormatException) { return; }
    for(int i=0;i<domains.Length;i++) {
      if(host==domains[i] || (rules[i]=="include_subdomains" && host.EndsWith("."+domains[i],StringComparison.Ordinal))) found.Add(ids[i]);
    }
  }
  static string[] SortedSet(HashSet<string> found) {
    var values=new string[found.Count]; found.CopyTo(values); Array.Sort(values,StringComparer.Ordinal); return values;
  }

  sealed class WalScanResult {
    public bool HasWal;
    public bool HeaderValid;
    public long FileLength;
    public int PageSize;
    public int FullFrames;
    public bool HasTrailingBytes;
    public int LastValidCurrentFrame;
    public int LastValidCommitFrame;
    public uint FinalDbSize;
    public bool Damaged;
    public int FirstBadFrame;
    public int FramesUnreadAfterDamage;
    public Dictionary<uint, long> CommittedPageOffsets;
  }

  static WalScanResult ScanWal(string walPath, bool collectOffsets, Stopwatch timer) {
    var res=new WalScanResult();
    if(!File.Exists(walPath)) return res;
    using(var stream=File.OpenRead(walPath)) {
      if(stream.Length==0) return res;
      res.HasWal=true;
      res.FileLength=stream.Length;
      if(stream.Length<32) return res;
      byte[] header=new byte[32];
      ReadExact(stream,header);
      uint magic=Word(header,0,false), version=Word(header,4,false), size=Word(header,8,false);
      if((magic!=0x377f0682 && magic!=0x377f0683) || version!=3007000 || !IsValidPageSize(size)) return res;
      bool little=(magic==0x377f0682);
      uint a=0,c=0;
      Sum(header,0,24,little,ref a,ref c);
      if(a!=Word(header,24,false) || c!=Word(header,28,false)) return res;
      res.HeaderValid=true;
      res.PageSize=(int)size;
      uint salt1=Word(header,16,false), salt2=Word(header,20,false);
      long frameSize=24L+res.PageSize;
      long bodyLen=stream.Length-32L;
      long fullFramesLong=bodyLen/frameSize;
      if(fullFramesLong>int.MaxValue-2) throw new InvalidOperationException("Database copy limit");
      int fullFrames=(int)fullFramesLong;
      bool hasTrailing=(bodyLen%frameSize)!=0;
      res.FullFrames=fullFrames;
      res.HasTrailingBytes=hasTrailing;
      byte[] frame=new byte[24], page=new byte[res.PageSize];
      var pendingTx=collectOffsets ? new List<KeyValuePair<uint, long>>() : null;
      var committed=collectOffsets ? new Dictionary<uint, long>() : null;
      bool sawOlder=false;
      int firstOlderFrame=0;
      for(int i=1;i<=fullFrames;i++) {
        if((i&255)==0 && timer.Elapsed.TotalSeconds>MaxSeconds) throw new InvalidOperationException("WAL read timeout");
        long frameOffset=32L+(long)(i-1)*frameSize;
        ReadExact(stream,frame); ReadExact(stream,page);
        bool current=(Word(frame,8,false)==salt1 && Word(frame,12,false)==salt2);
        if(sawOlder) {
          if(current) { res.Damaged=true; res.FirstBadFrame=firstOlderFrame; break; }
          continue;
        }
        if(!current) { sawOlder=true; firstOlderFrame=i; continue; }
        uint pgno=Word(frame,0,false);
        if(pgno==0) { res.Damaged=true; res.FirstBadFrame=i; break; }
        Sum(frame,0,8,little,ref a,ref c);
        Sum(page,0,res.PageSize,little,ref a,ref c);
        if(a!=Word(frame,16,false) || c!=Word(frame,20,false)) { res.Damaged=true; res.FirstBadFrame=i; break; }
        res.LastValidCurrentFrame=i;
        uint dbSize=Word(frame,4,false);
        if(collectOffsets) pendingTx.Add(new KeyValuePair<uint, long>(pgno, frameOffset+24L));
        if(dbSize>0) {
          res.LastValidCommitFrame=i;
          res.FinalDbSize=dbSize;
          if(collectOffsets) {
            for(int k=0;k<pendingTx.Count;k++) committed[pendingTx[k].Key]=pendingTx[k].Value;
            pendingTx.Clear();
          }
        }
      }
      if(!res.Damaged && hasTrailing) {
        res.Damaged=true;
        res.FirstBadFrame=sawOlder ? (res.LastValidCurrentFrame+1) : (fullFrames+1);
      }
      if(res.Damaged) {
        int totalSlots=fullFrames+(hasTrailing?1:0);
        int unread=totalSlots-(res.FirstBadFrame-1);
        res.FramesUnreadAfterDamage=unread<1 ? 1 : unread;
      }
      if(collectOffsets) {
        if(res.FinalDbSize>0) {
          var prune=new List<uint>();
          foreach(var kv in committed) if(kv.Key>res.FinalDbSize) prune.Add(kv.Key);
          for(int k=0;k<prune.Count;k++) committed.Remove(prune[k]);
        }
        res.CommittedPageOffsets=committed;
      }
      return res;
    }
  }

  static string[] QuerySqliteCopy(string path, bool immutableMainOnly, bool gecko, string[] ids, string[] domains, string[] rules, Stopwatch timer) {
    IntPtr db=IntPtr.Zero, stmt=IntPtr.Zero;
    var found=new HashSet<string>(StringComparer.Ordinal);
    Progress progress=delegate(IntPtr unused) { return timer.Elapsed.TotalSeconds>MaxSeconds ? 1 : 0; };
    try {
      int openFlags=immutableMainOnly ? (1 | 0x40) : 1; // SQLITE_OPEN_READONLY [| SQLITE_OPEN_URI]
      string target=immutableMainOnly ? (new Uri(Path.GetFullPath(path)).AbsoluteUri + "?immutable=1") : path;
      if(sqlite3_open_v2(Utf8(target),out db,openFlags,IntPtr.Zero)!=0) throw new InvalidOperationException("SQLite open");
      sqlite3_progress_handler(db,1000,progress,IntPtr.Zero);
      // quick_check validates the copied pages, including any applied WAL prefix, before any result is accepted.
      if(sqlite3_prepare_v2(db,Utf8("PRAGMA quick_check"),-1,out stmt,IntPtr.Zero)!=0 || sqlite3_step(stmt)!=100 || Text(stmt)!="ok") throw new InvalidOperationException("SQLite integrity");
      sqlite3_finalize(stmt); stmt=IntPtr.Zero;
      string sql=gecko ? "SELECT p.url FROM moz_places p JOIN moz_historyvisits v ON v.place_id=p.id WHERE v.visit_date>0" : "SELECT u.url FROM urls u JOIN visits v ON v.url=u.id WHERE v.visit_time>0";
      if(sqlite3_prepare_v2(db,Utf8(sql),-1,out stmt,IntPtr.Zero)!=0) throw new InvalidOperationException("SQLite URL schema");
      int result, rows=0;
      while((result=sqlite3_step(stmt))==100) {
        if(++rows>MaxRows) throw new InvalidOperationException("URL row limit");
        MatchUrl(Text(stmt),ids,domains,rules,found);
      }
      if(result!=101) throw new InvalidOperationException("SQLite URL read");
      return SortedSet(found);
    } finally {
      if(stmt!=IntPtr.Zero) sqlite3_finalize(stmt);
      if(db!=IntPtr.Zero) sqlite3_close(db);
      GC.KeepAlive(progress);
    }
  }

  static bool IsWalCompatibilityFailure(InvalidOperationException ex) {
    return ex.Message=="SQLite integrity" || ex.Message=="SQLite URL schema" || ex.Message=="SQLite URL read";
  }
  static HistoryReadResult QueryMainFallbackOnIncompatibleWal(string path, string walPath, bool gecko, string[] ids, string[] domains, string[] rules, Stopwatch timer, bool partialOnNormal, string normalReason, int? normalUnread) {
    try {
      string[] services=QuerySqliteCopy(path,false,gecko,ids,domains,rules,timer);
      return new HistoryReadResult { Services=services, Readable=true, Partial=partialOnNormal, Reason=normalReason, FramesUnreadAfterDamage=normalUnread };
    } catch(InvalidOperationException ex) {
      if(!IsWalCompatibilityFailure(ex)) throw;
      // Main + WAL failed integrity/schema/read: remove temp WAL/SHM copies and test main alone (immutable).
      if(File.Exists(walPath)) File.Delete(walPath);
      if(File.Exists(path+"-shm")) File.Delete(path+"-shm");
      string[] mainServices=QuerySqliteCopy(path,true,gecko,ids,domains,rules,timer);
      return new HistoryReadResult { Services=mainServices, Readable=true, Partial=true, Reason="wal_incompatible" };
    }
  }

  public static HistoryReadResult ReadDetailed(string path, bool gecko, string[] ids, string[] domains, string[] rules) {
    var timer=Stopwatch.StartNew();
    // A rollback journal may require recovery. This read-only check refuses that profile rather than ignoring it.
    if(File.Exists(path+"-journal") && new FileInfo(path+"-journal").Length>0) throw new InvalidOperationException("Rollback journal needs recovery");
    int mainPageSize=ReadMainPageSize(path);
    if(mainPageSize<0) throw new InvalidOperationException("SQLite integrity");
    string walPath=path+"-wal";
    WalScanResult wal=ScanWal(walPath,false,timer);
    if(!wal.HasWal) {
      return new HistoryReadResult { Services=QuerySqliteCopy(path,false,gecko,ids,domains,rules,timer), Readable=true, Partial=false };
    }
    if(!wal.HeaderValid) {
      // Invalid WAL header: never apply the WAL to the main copy; read main only and mark PARTIAL.
      long frameSize=24L+mainPageSize;
      long wholeSlots=(wal.FileLength>32L) ? ((wal.FileLength-32L)/frameSize) : 0L;
      int unread=(wholeSlots<1L) ? 1 : (wholeSlots>int.MaxValue ? int.MaxValue : (int)wholeSlots);
      if(File.Exists(walPath)) File.Delete(walPath);
      return new HistoryReadResult {
        Services=QuerySqliteCopy(path,true,gecko,ids,domains,rules,timer),
        Readable=true,
        Partial=true,
        Reason="wal_header_invalid",
        FramesUnreadAfterDamage=unread
      };
    }
    if(wal.PageSize!=mainPageSize) {
      // Incompatible WAL page size: never apply the WAL to the main copy; read main only and mark PARTIAL.
      if(File.Exists(walPath)) File.Delete(walPath);
      return new HistoryReadResult { Services=QuerySqliteCopy(path,true,gecko,ids,domains,rules,timer), Readable=true, Partial=true, Reason="wal_incompatible" };
    }
    if(!wal.Damaged) {
      return QueryMainFallbackOnIncompatibleWal(path,walPath,gecko,ids,domains,rules,timer,false,null,null);
    }
    // F2 damaged current WAL: apply only frames up to the last valid commit frame before the first bad frame.
    bool mainOnly=(wal.LastValidCommitFrame==0);
    if(mainOnly) {
      if(File.Exists(walPath)) File.Delete(walPath);
    } else {
      long prefixBytes=32L+(long)wal.LastValidCommitFrame*(24L+wal.PageSize);
      using(var fs=new FileStream(walPath,FileMode.Open,FileAccess.Write,FileShare.None)) fs.SetLength(prefixBytes);
    }
    string damagedReason="wal_damaged_after_frame_"+(wal.FirstBadFrame-1);
    if(mainOnly) {
      return new HistoryReadResult {
        Services=QuerySqliteCopy(path,true,gecko,ids,domains,rules,timer),
        Readable=true,
        Partial=true,
        Reason=damagedReason,
        FramesUnreadAfterDamage=wal.FramesUnreadAfterDamage
      };
    }
    return QueryMainFallbackOnIncompatibleWal(path,walPath,gecko,ids,domains,rules,timer,true,damagedReason,wal.FramesUnreadAfterDamage);
  }

  public static string[] Read(string path, bool gecko, string[] ids, string[] domains, string[] rules) {
    return ReadDetailed(path,gecko,ids,domains,rules).Services;
  }

  // ------------------------------------------------------------------ F1 WAL-only B-tree & record parser
  static bool TryReadVarint(byte[] b, int limit, ref int pos, out long value) {
    value=0;
    ulong u=0;
    for(int i=0;i<9;i++) {
      if(pos>=limit) return false;
      byte x=b[pos++];
      if(i==8) { u=(u<<8)|x; value=unchecked((long)u); return true; }
      u=(u<<7)|(uint)(x&0x7f);
      if((x&0x80)==0) { value=unchecked((long)u); return true; }
    }
    return false;
  }

  static long ReadSignedBE(byte[] b, int pos, int count) {
    long v=(sbyte)b[pos];
    for(int i=1;i<count;i++) v=(v<<8)|b[pos+i];
    return v;
  }

  static double ReadDoubleBE(byte[] b, int pos) {
    byte[] rev=new byte[8];
    for(int i=0;i<8;i++) rev[i]=b[pos+7-i];
    return BitConverter.ToDouble(rev,0);
  }

  static bool TryDecodeRecord(byte[] payload, uint textEncoding, out List<object> values) {
    values=new List<object>();
    if(payload==null || payload.Length==0) return false;
    int pos=0;
    long headerLen;
    if(!TryReadVarint(payload,payload.Length,ref pos,out headerLen)) return false;
    if(headerLen<pos || headerLen>payload.Length) return false;
    var serials=new List<long>();
    int headerEnd=(int)headerLen;
    while(pos<headerEnd) {
      long st;
      if(!TryReadVarint(payload,headerEnd,ref pos,out st) || st<0) return false;
      serials.Add(st);
    }
    if(pos!=headerEnd) return false;
    int bodyPos=headerEnd;
    Encoding enc=(textEncoding==2) ? Encoding.Unicode : ((textEncoding==3) ? Encoding.BigEndianUnicode : Encoding.UTF8);
    for(int i=0;i<serials.Count;i++) {
      long st=serials[i];
      if(st==0) { values.Add(null); }
      else if(st==1) { if(bodyPos+1>payload.Length) return false; values.Add(ReadSignedBE(payload,bodyPos,1)); bodyPos+=1; }
      else if(st==2) { if(bodyPos+2>payload.Length) return false; values.Add(ReadSignedBE(payload,bodyPos,2)); bodyPos+=2; }
      else if(st==3) { if(bodyPos+3>payload.Length) return false; values.Add(ReadSignedBE(payload,bodyPos,3)); bodyPos+=3; }
      else if(st==4) { if(bodyPos+4>payload.Length) return false; values.Add(ReadSignedBE(payload,bodyPos,4)); bodyPos+=4; }
      else if(st==5) { if(bodyPos+6>payload.Length) return false; values.Add(ReadSignedBE(payload,bodyPos,6)); bodyPos+=6; }
      else if(st==6) { if(bodyPos+8>payload.Length) return false; values.Add(ReadSignedBE(payload,bodyPos,8)); bodyPos+=8; }
      else if(st==7) { if(bodyPos+8>payload.Length) return false; values.Add(ReadDoubleBE(payload,bodyPos)); bodyPos+=8; }
      else if(st==8) { values.Add(0L); }
      else if(st==9) { values.Add(1L); }
      else if(st==10 || st==11) { return false; }
      else {
        long lenLong=(st-12)/2;
        if(lenLong<0 || lenLong>payload.Length-bodyPos) return false;
        int len=(int)lenLong;
        if((st&1)==0) {
          values.Add(null); // BLOB not needed for schema/urls/visits
        } else {
          values.Add(enc.GetString(payload,bodyPos,len));
        }
        bodyPos+=len;
      }
    }
    return true;
  }

  sealed class WalPageStore {
    public Stream Stream;
    public Dictionary<uint, long> Offsets;
    public int PageSize;
    public int UsableSize;
    public uint TextEncoding;
    public Stopwatch Timer;
    public bool MissingPages;
    public int TotalRows;

    public byte[] ReadPage(uint pgno) {
      long offset;
      if(!Offsets.TryGetValue(pgno,out offset)) { MissingPages=true; return null; }
      byte[] buf=new byte[PageSize];
      Stream.Position=offset;
      int pos=0,n;
      while(pos<PageSize && (n=Stream.Read(buf,pos,PageSize-pos))>0) pos+=n;
      if(pos!=PageSize) { MissingPages=true; return null; }
      return buf;
    }

    public void WalkTableBtree(uint rootPage, Action<long, List<object>> onRow) {
      var visited=new HashSet<uint>();
      var stack=new Stack<KeyValuePair<uint, int>>();
      stack.Push(new KeyValuePair<uint, int>(rootPage, 0));
      while(stack.Count>0) {
        if(Timer.Elapsed.TotalSeconds>MaxSeconds) throw new InvalidOperationException("WAL read timeout");
        var cur=stack.Pop();
        uint pgno=cur.Key;
        int depth=cur.Value;
        if(pgno==0 || depth>MaxBtreeDepth || !visited.Add(pgno)) { MissingPages=true; continue; }
        byte[] page=ReadPage(pgno);
        if(page==null) continue;
        int hdr=(pgno==1)?100:0;
        if(hdr+8>UsableSize) { MissingPages=true; continue; }
        byte ptype=page[hdr];
        int cellCount=U16BE(page,hdr+3);
        if(ptype==0x05) {
          if(hdr+12>UsableSize) { MissingPages=true; continue; }
          int ptrStart=hdr+12;
          if(ptrStart+cellCount*2>UsableSize) { MissingPages=true; continue; }
          uint rightChild=Word(page,hdr+8,false);
          // Push right child first, then left children in reverse order so traversal stays left-to-right.
          stack.Push(new KeyValuePair<uint, int>(rightChild, depth+1));
          for(int i=cellCount-1;i>=0;i--) {
            int off=U16BE(page,ptrStart+i*2);
            if(off<ptrStart || off+4>UsableSize) { MissingPages=true; continue; }
            uint leftChild=Word(page,off,false);
            stack.Push(new KeyValuePair<uint, int>(leftChild, depth+1));
          }
        } else if(ptype==0x0d) {
          int ptrStart=hdr+8;
          if(ptrStart+cellCount*2>UsableSize) { MissingPages=true; continue; }
          int U=UsableSize;
          int X=U-35;
          int M=((U-12)*32/255)-23;
          for(int i=0;i<cellCount;i++) {
            if(++TotalRows>MaxRows) throw new InvalidOperationException("URL row limit");
            if((TotalRows&1023)==0 && Timer.Elapsed.TotalSeconds>MaxSeconds) throw new InvalidOperationException("WAL read timeout");
            int off=U16BE(page,ptrStart+i*2);
            if(off<ptrStart || off>=U) { MissingPages=true; continue; }
            int pos=off;
            long payloadSize, rowId;
            if(!TryReadVarint(page,U,ref pos,out payloadSize) || !TryReadVarint(page,U,ref pos,out rowId)) { MissingPages=true; continue; }
            if(payloadSize<0 || payloadSize>MaxRecordPayload) { MissingPages=true; continue; }
            int P=(int)payloadSize;
            int localSize;
            bool hasOverflow;
            if(P<=X) { localSize=P; hasOverflow=false; }
            else {
              int K=M+((P-M)%(U-4));
              localSize=(K<=X)?K:M;
              hasOverflow=true;
            }
            if(localSize<0 || pos+localSize+(hasOverflow?4:0)>U) { MissingPages=true; continue; }
            byte[] payload=new byte[P];
            Buffer.BlockCopy(page,pos,payload,0,localSize);
            int copied=localSize;
            bool complete=true;
            if(hasOverflow) {
              uint ovPg=Word(page,pos+localSize,false);
              var ovVisited=new HashSet<uint>();
              int hops=0;
              while(copied<P) {
                if(ovPg==0 || ++hops>MaxOverflowPages || !ovVisited.Add(ovPg)) { complete=false; MissingPages=true; break; }
                byte[] ovPage=ReadPage(ovPg);
                if(ovPage==null) { complete=false; break; }
                uint nextOv=Word(ovPage,0,false);
                int take=Math.Min(U-4, P-copied);
                if(take<=0 || 4+take>U) { complete=false; MissingPages=true; break; }
                Buffer.BlockCopy(ovPage,4,payload,copied,take);
                copied+=take;
                ovPg=nextOv;
              }
            }
            if(!complete) continue;
            List<object> row;
            if(TryDecodeRecord(payload,TextEncoding,out row)) onRow(rowId,row);
          }
        } else {
          MissingPages=true;
        }
      }
    }
  }

  sealed class TableDef {
    public uint RootPage;
    public Dictionary<string, int> Columns;
    public string IntPkColumn;
  }

  static string UnquoteSqlIdent(string token) {
    if(string.IsNullOrEmpty(token)) return "";
    char first=token[0], last=token[token.Length-1];
    if(token.Length>=2 && ((first=='"' && last=='"') || (first=='`' && last=='`') || (first=='\'' && last=='\'') || (first=='[' && last==']'))) {
      string inner=token.Substring(1,token.Length-2);
      if(first=='"') return inner.Replace("\"\"","\"");
      if(first=='`') return inner.Replace("``","`");
      if(first=='\'') return inner.Replace("''","'");
      return inner;
    }
    return token;
  }

  static bool TryParseTableColumns(string sql, out Dictionary<string, int> cols, out string intPkCol) {
    cols=new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
    intPkCol=null;
    if(string.IsNullOrEmpty(sql)) return false;
    // Strip SQL comments and find top-level (...) column definition list.
    int len=sql.Length, start=-1, end=-1, depth=0;
    for(int i=0;i<len;i++) {
      char ch=sql[i];
      if(ch=='-' && i+1<len && sql[i+1]=='-') { while(i<len && sql[i]!='\n') i++; continue; }
      if(ch=='/' && i+1<len && sql[i+1]=='*') { i+=2; while(i+1<len && !(sql[i]=='*' && sql[i+1]=='/')) i++; i++; continue; }
      if(ch=='\'' || ch=='"' || ch=='`') {
        char q=ch; i++;
        while(i<len) { if(sql[i]==q) { if(i+1<len && sql[i+1]==q) { i+=2; continue; } break; } i++; }
        continue;
      }
      if(ch=='[') { i++; while(i<len && sql[i]!=']') i++; continue; }
      if(ch=='(') { if(depth==0 && start<0) start=i+1; depth++; }
      else if(ch==')') { depth--; if(depth==0 && start>=0) { end=i; break; } }
    }
    if(start<0 || end<=start) return false;
    var items=new List<string>();
    int itemStart=start; depth=0;
    for(int i=start;i<end;i++) {
      char ch=sql[i];
      if(ch=='-' && i+1<end && sql[i+1]=='-') { while(i<end && sql[i]!='\n') i++; continue; }
      if(ch=='/' && i+1<end && sql[i+1]=='*') { i+=2; while(i+1<end && !(sql[i]=='*' && sql[i+1]=='/')) i++; i++; continue; }
      if(ch=='\'' || ch=='"' || ch=='`') {
        char q=ch; i++;
        while(i<end) { if(sql[i]==q) { if(i+1<end && sql[i+1]==q) { i+=2; continue; } break; } i++; }
        continue;
      }
      if(ch=='[') { i++; while(i<end && sql[i]!=']') i++; continue; }
      if(ch=='(') depth++;
      else if(ch==')') depth--;
      else if(ch==',' && depth==0) { items.Add(sql.Substring(itemStart,i-itemStart)); itemStart=i+1; }
    }
    items.Add(sql.Substring(itemStart,end-itemStart));
    var colTypes=new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
    string tablePkSingle=null;
    int colIndex=0;
    for(int k=0;k<items.Count;k++) {
      string raw=items[k];
      var tokens=new List<string>();
      int t=0;
      while(t<raw.Length) {
        char ch=raw[t];
        if(char.IsWhiteSpace(ch)) { t++; continue; }
        if(ch=='-' && t+1<raw.Length && raw[t+1]=='-') { while(t<raw.Length && raw[t]!='\n') t++; continue; }
        if(ch=='/' && t+1<raw.Length && raw[t+1]=='*') { t+=2; while(t+1<raw.Length && !(raw[t]=='*' && raw[t+1]=='/')) t++; t+=2; continue; }
        if(ch=='\'' || ch=='"' || ch=='`') {
          int s=t; char q=ch; t++;
          while(t<raw.Length) { if(raw[t]==q) { if(t+1<raw.Length && raw[t+1]==q) { t+=2; continue; } t++; break; } t++; }
          tokens.Add(raw.Substring(s,t-s)); continue;
        }
        if(ch=='[') { int s=t; t++; while(t<raw.Length && raw[t]!=']') t++; if(t<raw.Length) t++; tokens.Add(raw.Substring(s,t-s)); continue; }
        if(ch=='(' || ch==')' || ch==',') { tokens.Add(ch.ToString()); t++; continue; }
        int ws=t;
        while(t<raw.Length && !char.IsWhiteSpace(raw[t]) && raw[t]!='(' && raw[t]!=')' && raw[t]!=',' && raw[t]!='"') t++;
        tokens.Add(raw.Substring(ws,t-ws));
      }
      if(tokens.Count==0) continue;
      string first=tokens[0];
      bool quoted=(first[0]=='"' || first[0]=='`' || first[0]=='[' || first[0]=='\'');
      if(!quoted) {
        string up=first.ToUpperInvariant();
        if(up=="CONSTRAINT" || up=="PRIMARY" || up=="UNIQUE" || up=="CHECK" || up=="FOREIGN") {
          for(int j=0;j+4<tokens.Count;j++) {
            if(tokens[j].Equals("PRIMARY",StringComparison.OrdinalIgnoreCase) && tokens[j+1].Equals("KEY",StringComparison.OrdinalIgnoreCase) && tokens[j+2]=="(" && tokens[j+4]==")") {
              tablePkSingle=UnquoteSqlIdent(tokens[j+3]);
            }
          }
          continue;
        }
      }
      string name=UnquoteSqlIdent(first);
      if(string.IsNullOrEmpty(name)) continue;
      cols[name]=colIndex++;
      string typeTok=(tokens.Count>=2) ? tokens[1].ToUpperInvariant() : "";
      colTypes[name]=typeTok;
      for(int j=1;j+1<tokens.Count;j++) {
        if(tokens[j].Equals("PRIMARY",StringComparison.OrdinalIgnoreCase) && tokens[j+1].Equals("KEY",StringComparison.OrdinalIgnoreCase)) {
          if(typeTok=="INTEGER") intPkCol=name;
        }
      }
    }
    if(intPkCol==null && tablePkSingle!=null && colTypes.ContainsKey(tablePkSingle) && colTypes[tablePkSingle]=="INTEGER") intPkCol=tablePkSingle;
    return cols.Count>0;
  }

  public static HistoryReadResult ReadWalOnly(string walPath, bool gecko, string[] ids, string[] domains, string[] rules) {
    var timer=Stopwatch.StartNew();
    WalScanResult wal=ScanWal(walPath,true,timer);
    if(!wal.HasWal || !wal.HeaderValid || wal.LastValidCommitFrame==0 || wal.CommittedPageOffsets==null) {
      return new HistoryReadResult { Services=new string[0], Readable=false, Partial=true, Reason="companion_without_main" };
    }
    if(!wal.CommittedPageOffsets.ContainsKey(1)) {
      return new HistoryReadResult { Services=new string[0], Readable=false, Partial=true, Reason="companion_without_main", Diagnostic="schema page not in WAL" };
    }
    using(var stream=File.OpenRead(walPath)) {
      var store=new WalPageStore { Stream=stream, Offsets=wal.CommittedPageOffsets, PageSize=wal.PageSize, Timer=timer };
      byte[] p1=store.ReadPage(1);
      if(p1==null || !HasSqliteHeader(p1)) {
        return new HistoryReadResult { Services=new string[0], Readable=false, Partial=true, Reason="companion_without_main" };
      }
      uint rawPs=U16BE(p1,16);
      uint dbPageSize=(rawPs==1)?65536u:rawPs;
      int reserved=p1[20];
      int usable=wal.PageSize-reserved;
      uint textEnc=Word(p1,56,false);
      if(dbPageSize!=(uint)wal.PageSize || usable<480 || textEnc<1 || textEnc>3) {
        return new HistoryReadResult { Services=new string[0], Readable=false, Partial=true, Reason="companion_without_main" };
      }
      store.UsableSize=usable;
      store.TextEncoding=textEnc;

      string urlTableName=gecko ? "moz_places" : "urls";
      string visitTableName=gecko ? "moz_historyvisits" : "visits";
      TableDef urlDef=null, visitDef=null;
      store.WalkTableBtree(1, delegate(long rowId, List<object> row) {
        if(row.Count<5) return;
        string objType=row[0] as string;
        string name=row[1] as string;
        if(!string.Equals(objType,"table",StringComparison.OrdinalIgnoreCase) || string.IsNullOrEmpty(name)) return;
        if(!(row[3] is long)) return;
        long rp=(long)row[3];
        string ddl=row[4] as string;
        if(rp<2 || rp>uint.MaxValue || string.IsNullOrEmpty(ddl)) return;
        if(name.Equals(urlTableName,StringComparison.OrdinalIgnoreCase)) {
          Dictionary<string, int> cols; string pk;
          if(TryParseTableColumns(ddl,out cols,out pk)) urlDef=new TableDef { RootPage=(uint)rp, Columns=cols, IntPkColumn=pk };
        } else if(name.Equals(visitTableName,StringComparison.OrdinalIgnoreCase)) {
          Dictionary<string, int> cols; string pk;
          if(TryParseTableColumns(ddl,out cols,out pk)) visitDef=new TableDef { RootPage=(uint)rp, Columns=cols, IntPkColumn=pk };
        }
      });

      if(urlDef==null || !urlDef.Columns.ContainsKey("id") || !urlDef.Columns.ContainsKey("url")) {
        return new HistoryReadResult { Services=new string[0], Readable=false, Partial=true, Reason="companion_without_main" };
      }
      int urlIdCol=urlDef.Columns["id"];
      int urlTextCol=urlDef.Columns["url"];
      bool urlIdIsRowId=string.Equals(urlDef.IntPkColumn,"id",StringComparison.OrdinalIgnoreCase);

      var urlsById=new Dictionary<long, string>();
      store.WalkTableBtree(urlDef.RootPage, delegate(long rowId, List<object> row) {
        if(urlTextCol>=row.Count) return;
        long id;
        if(urlIdCol<row.Count && row[urlIdCol] is long) id=(long)row[urlIdCol];
        else if((urlIdCol>=row.Count || row[urlIdCol]==null) && urlIdIsRowId) id=rowId;
        else return;
        string u=row[urlTextCol] as string;
        if(u!=null) urlsById[id]=u;
      });

      var visitedUrlIds=new HashSet<long>();
      string fkColName=gecko ? "place_id" : "url";
      string timeColName=gecko ? "visit_date" : "visit_time";
      if(visitDef!=null && visitDef.Columns.ContainsKey(fkColName) && visitDef.Columns.ContainsKey(timeColName)) {
        int fkCol=visitDef.Columns[fkColName];
        int timeCol=visitDef.Columns[timeColName];
        store.WalkTableBtree(visitDef.RootPage, delegate(long rowId, List<object> row) {
          if(fkCol>=row.Count || timeCol>=row.Count) return;
          if(!(row[fkCol] is long)) return;
          bool validTime=false;
          if(row[timeCol] is long) validTime=((long)row[timeCol])>0;
          else if(row[timeCol] is double) { double tv=(double)row[timeCol]; validTime=!double.IsNaN(tv) && !double.IsInfinity(tv) && tv>0; }
          if(validTime) visitedUrlIds.Add((long)row[fkCol]);
        });
      }

      var found=new HashSet<string>(StringComparer.Ordinal);
      int urlWithoutVisit=0;
      foreach(var kv in urlsById) {
        if(visitedUrlIds.Contains(kv.Key)) MatchUrl(kv.Value,ids,domains,rules,found);
        else urlWithoutVisit++;
      }
      return new HistoryReadResult {
        Services=SortedSet(found),
        Readable=true,
        Partial=true,
        Reason=wal.Damaged ? ("wal_damaged_after_frame_"+(wal.FirstBadFrame-1)) : "wal_only",
        Source="wal_only",
        RecordState="reconstructed",
        FramesUnreadAfterDamage=wal.Damaged ? (int?)wal.FramesUnreadAfterDamage : null,
        UrlRowWithoutVisit=urlWithoutVisit
      };
    }
  }
}}
'@ -ErrorAction Stop
}

function Get-HistoryCopyHash([IO.Stream]$stream, [long]$length, $hash) {
  if ($stream.Length -ne $length) { throw 'Database size changed' }
  $stream.Position = 0
  $hash.Initialize()
  $buffer = New-Object byte[] (1MB)
  $left = $length
  while ($left -gt 0) {
    $n = $stream.Read($buffer, 0, [int][Math]::Min($left, $buffer.Length))
    if ($n -eq 0) { throw 'Database truncated during hashing' }
    [void]$hash.TransformBlock($buffer, 0, $n, $buffer, 0)
    $left -= $n
  }
  [void]$hash.TransformFinalBlock((New-Object byte[] 0), 0, 0)
  if ($stream.Length -ne $length) { throw 'Database grew during hashing' }
  return [Convert]::ToBase64String($hash.Hash)
}

function Get-HistoryFailureReason($exception) {
  $message = $exception.ToString()
  if ($message -match 'Missing database') { return 'history_missing' }
  if ($message -match 'Linked database') { return 'linked' }
  if ($message -match 'Cloud-only database') { return 'cloud_only' }
  if ($message -match 'Database copy limit|URL (row|record) limit') { return 'too_large' }
  if ($message -match 'Database (changed|truncated|grew|size changed)|Companion set changed') { return 'changed_during_copy' }
  for ($cause = $exception; $null -ne $cause; $cause = $cause.InnerException) {
    if ($cause -is [UnauthorizedAccessException] -or ($cause.HResult -band 0xffff) -in @(5, 32, 33)) { return 'locked' }
  }
  return 'damaged'
}
# A run that was force-ended (power cut, Task Manager, a security product) cannot delete its private browser-history
# copy. At start, remove such leftovers in this user's own TEMP: a copy whose owner process is gone, or, for a copy
# without an owner marker (written before this fix), one untouched for an hour. A live run's copy is never removed
# (independent review 0.1.2, M1). Only a plain folder of plain files is removed, file by file: a linked folder, a linked
# file or a sub-folder means it is not a LUMINOL copy, and it is left alone, so the delete can never reach another folder.
function Remove-StaleHistoryCopies {
  $removed = 0
  $tempRoot = [IO.Path]::GetTempPath()
  try { $dirs = @([IO.Directory]::GetDirectories($tempRoot, 'LuminolHistory-*')) } catch { return }
  foreach ($dir in $dirs) {
    try {
      $link = [IO.FileAttributes]::ReparsePoint
      if ([IO.File]::GetAttributes($dir) -band $link) { continue }
      if (@([IO.Directory]::GetDirectories($dir)).Count) { continue }
      $files = @([IO.Directory]::GetFiles($dir))
      if (@($files | Where-Object { [IO.File]::GetAttributes($_) -band $link }).Count) { continue }
      $marker = Join-Path $dir 'owner.txt'
      $stale = $false
      if ([IO.File]::Exists($marker)) {
        $parts = ([IO.File]::ReadAllText($marker)).Trim() -split ' '
        $alive = $false
        if ($parts.Count -eq 2) {
          $proc = Get-Process -Id ([int]$parts[0]) -ErrorAction SilentlyContinue
          if ($proc) {
            try { $alive = ($proc.StartTime.ToUniversalTime().Ticks -eq [long]$parts[1]) } catch { $alive = $true }
          }
        }
        $stale = -not $alive
      } else {
        $stale = ([IO.Directory]::GetLastWriteTimeUtc($dir) -lt (Get-Date).ToUniversalTime().AddHours(-1))
      }
      if ($stale) {
        foreach ($file in $files) { [IO.File]::Delete($file) }
        [IO.Directory]::Delete($dir, $false); $removed++
      }
    } catch { Add-Partial 'A private browser-history temporary copy could not be deleted. Close LUMINOL and remove its LuminolHistory temporary folder.' }
  }
  if ($removed -gt 0) { [void]$problems.Add('An earlier LUMINOL run was stopped before it finished. The temporary copy of browser history it left behind was deleted.') }
}
Remove-StaleHistoryCopies
function Read-VisitedServices($bp, [bool]$walOnly = $false) {
  $copyDir = Join-Path ([IO.Path]::GetTempPath()) ('LuminolHistory-' + [guid]::NewGuid().ToString('N'))
  $sources = New-Object System.Collections.ArrayList
  $hash = [Security.Cryptography.SHA256]::Create()
  try {
    Initialize-HistorySqlite
    [void][IO.Directory]::CreateDirectory($copyDir)
    # Remove inherited access before placing browser bytes in this unpredictable TEMP directory.
    $acl = Get-Acl -LiteralPath $copyDir
    $acl.SetAccessRuleProtection($true, $false)
    $owner = [Security.Principal.WindowsIdentity]::GetCurrent().User
    $rule = New-Object Security.AccessControl.FileSystemAccessRule($owner, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
    $acl.AddAccessRule($rule)
    Set-Acl -LiteralPath $copyDir -AclObject $acl -ErrorAction Stop
    # Owner marker: a later run removes this copy only if this process is gone (independent review 0.1.2, M1).
    [IO.File]::WriteAllText((Join-Path $copyDir 'owner.txt'), "$PID $((Get-Process -Id $PID).StartTime.ToUniversalTime().Ticks)")
    $total = 0L
    $suffixes = if ($walOnly) { @('-wal') } else { @('', '-wal', '-journal') }
    foreach ($suffix in $suffixes) {
      $path = $bp.history + $suffix
      if (-not [IO.File]::Exists($path)) { if ($suffix -eq '' -or ($walOnly -and $suffix -eq '-wal')) { throw 'Missing database' }; continue }
      if (Get-ReparseLocation $path) { throw 'Linked database' }
      $info = Get-Item -LiteralPath $path -Force -ErrorAction Stop
      if (($info.Attributes -band [IO.FileAttributes]::Offline) -ne 0 -or ([long]$info.Attributes -band 0x00440000) -ne 0) { throw 'Cloud-only database' }
      $total += $info.Length
      if ($total -gt 800MB) { throw 'Database copy limit' }
      $stream = [IO.File]::Open($path, 'Open', 'Read', ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
      [void]$sources.Add(@{ path = $path; stream = $stream; modified = $info.LastWriteTimeUtc; length = $info.Length; copy = (Join-Path $copyDir ('History' + $suffix)) })
      $dest = [IO.File]::Open($sources[-1].copy, 'CreateNew', 'Write', 'None')
      try {
        $buffer = New-Object byte[] (1MB)
        $remaining = $info.Length
        while ($remaining -gt 0) {
          $n = $stream.Read($buffer, 0, [int][Math]::Min($remaining, $buffer.Length))
          if ($n -eq 0) { throw 'Database truncated during copy' }
          $dest.Write($buffer, 0, $n); $remaining -= $n
        }
        if ($stream.Length -ne $info.Length) { throw 'Database grew during copy' }
      } finally { $dest.Dispose() }
    }
    # Re-read every original and compare with its copy. A changing/rotated set is unknown, never an empty history.
    foreach ($source in $sources) {
      $source.stream.Position = 0
      $currentHash = Get-HistoryCopyHash $source.stream $source.length $hash
      $copyStream = [IO.File]::OpenRead($source.copy)
      try { $copyHash = Get-HistoryCopyHash $copyStream $source.length $hash } finally { $copyStream.Dispose() }
      $current = Get-Item -LiteralPath $source.path -Force -ErrorAction Stop
      if ($currentHash -ne $copyHash -or $current.Length -ne $source.length -or $current.LastWriteTimeUtc -ne $source.modified) { throw 'Database changed during copy' }
    }
    if ($walOnly) {
      if ([IO.File]::Exists($bp.history) -or -not [IO.File]::Exists($bp.history + '-wal')) { throw 'Companion set changed' }
    } else {
      foreach ($suffix in @('-wal','-journal')) {
        if ([IO.File]::Exists($bp.history + $suffix) -ne [IO.File]::Exists((Join-Path $copyDir ('History' + $suffix)))) { throw 'Companion set changed' }
      }
    }
    $ids = @(); $domains = @(); $rules = @()
    foreach ($service in $catalog.services) {
      if ($service.host_match -notin @('exact','include_subdomains')) { throw 'Unknown host rule' }
      foreach ($domain in $service.domains) { $ids += $service.id; $domains += $domain; $rules += $service.host_match }
    }
    if ($walOnly) {
      $readResult = [Luminol.HistorySqlite]::ReadWalOnly((Join-Path $copyDir 'History-wal'), ($bp.engine -eq 'gecko'), [string[]]$ids, [string[]]$domains, [string[]]$rules)
    } else {
      $readResult = [Luminol.HistorySqlite]::ReadDetailed((Join-Path $copyDir 'History'), ($bp.engine -eq 'gecko'), [string[]]$ids, [string[]]$domains, [string[]]$rules)
    }
    $bp.reason = $readResult.Reason
    if ($readResult.Partial) {
      $safeHistory = Hide-HistoryPath $bp
      if ($readResult.Readable) {
        Add-Partial "Browser URL records in $safeHistory could not be read completely."
      } else {
        Add-Partial "Browser URL records in $safeHistory could not be read completely. This profile could not be checked."
      }
    }
    return $readResult
  } catch {
    $bp.reason = Get-HistoryFailureReason $_.Exception
    Add-Partial "Browser URL records in $(Hide-HistoryPath $bp) could not be read completely. This profile could not be checked."
    return $null
  } finally {
    foreach ($source in $sources) { $source.stream.Dispose() }
    $hash.Dispose()
    if ([IO.Directory]::Exists($copyDir)) {
      try { [IO.Directory]::Delete($copyDir, $true) } catch { Add-Partial 'A private browser-history temporary copy could not be deleted. Close LUMINOL and remove its LuminolHistory temporary folder.' }
    }
  }
}

# ----------------------------------------------------------------------------------------------- detectors
$rawFiles = @{}   # item id -> file list, kept out of the report (used for per-file clock maths only)
function Detect-Files($item) {
  $files = New-Object System.Collections.ArrayList
  $where = New-Object System.Collections.ArrayList
  $seenFiles = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
  $foundLocations = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
  foreach ($p in $item.detect.paths) {
    $hits = @(Get-PatternFiles $p)
    if ($item.detect.PSObject.Properties.Name -contains 'exclude_names') {
      $hits = @($hits | Where-Object { $candidate = $_.Name; -not @($item.detect.exclude_names | Where-Object { $candidate -like $_ }).Count })
    }
    if ($hits.Count) {
      [void]$where.Add($p)
      $patternParts = @( (Expand-Token $p) -split '\\' )
      $depth = [Array]::IndexOf($patternParts, '**')
      if ($depth -lt 0) { $depth = $patternParts.Count - 1 }
      foreach ($hit in $hits) {
        $hitName = Remove-LongPrefix $hit.FullName
        if ($seenFiles.Add($hitName)) { [void]$files.Add($hit) }
        $hitParts = @($hitName -split '\\')
        if ($depth -gt 0 -and $hitParts.Count -ge $depth) {
          [void]$foundLocations.Add((Hide-Profile ($hitParts[0..($depth - 1)] -join '\')))
        }
      }
    }
  }
  $rawFiles[$item.id] = @($files)
  $sum = Summarize-Files $files
  $partial = @($item.detect.paths | Where-Object { $partialPatterns.ContainsKey($_) }).Count -gt 0
  $linked = @($item.detect.paths | Where-Object { [string]$partialPatterns[$_] -eq 'linked' }).Count -gt 0
  if ($linked) { return [ordered]@{ present = $null; partial = $true; note = 'This folder is a link to another location. LUMINOL does not follow links, so it was not checked.' } }
  if ($null -eq $sum) {
    if ($partial) { return [ordered]@{ present = $null; partial = $true; note = 'File locations were not fully checked.' } }
    return [ordered]@{ present = $false }
  }
  return [ordered]@{ present = $true; partial = $partial; summary = $sum; locations = @($where); found_locations = @($foundLocations | Sort-Object) }
}

function Detect-BrowserHistory($item) {
  $rows = New-Object System.Collections.ArrayList
  foreach ($bp in $browserProfiles) {
    $readResult = $null; $info = $null
    $tryWalOnly = ($bp.reason -eq 'companion_without_main') -and [IO.File]::Exists($bp.history + '-wal')
    if (-not $bp.reason -or $tryWalOnly) {
      $readResult = Read-VisitedServices $bp $tryWalOnly
      if ($readResult -and $readResult.Readable) {
        $infoPath = if ($readResult.Source -eq 'wal_only') { $bp.history + '-wal' } else { $bp.history }
        $info = Get-Item -LiteralPath $infoPath -Force -ErrorAction SilentlyContinue
      }
    }
    $readable = ($null -ne $readResult) -and [bool]$readResult.Readable
    $svc = if ($readable) { @($readResult.Services) } else { @() }
    $profilePartial = if ($readResult) { [bool]$readResult.Partial } else { (-not $readable) }
    if (-not $readable) {
      [void]$problems.Add("$($bp.browser) ($($bp.profile)) history could not be read. This profile could not be checked.")
    }
    foreach ($id in @($svc)) { if ($id) { Note-Service $id "$($bp.browser) history" } }
    $row = [ordered]@{ browser = $bp.browser; profile = $bp.profile; engine = $bp.engine; visit_origin = 'unknown'; readable = $readable; partial = $profilePartial; reason = $bp.reason; services = @($svc | Where-Object { $_ } | ForEach-Object { $serviceNames[$_] }); service_ids = @($svc | Where-Object { $_ }); modified = $(if ($info) { Iso $info.LastWriteTimeUtc } else { $null }) }
    if ($readResult) {
      if ($readResult.Source) { $row['source'] = $readResult.Source }
      if ($readResult.RecordState) { $row['record_state'] = $readResult.RecordState }
      if ($null -ne $readResult.FramesUnreadAfterDamage) { $row['frames_unread_after_damage'] = [int]$readResult.FramesUnreadAfterDamage }
      if ($null -ne $readResult.UrlRowWithoutVisit) { $row['url_row_without_visit'] = [int]$readResult.UrlRowWithoutVisit }
    }
    [void]$rows.Add($row)
  }
  $any = @($rows | Where-Object { $_.services.Count -gt 0 }).Count -gt 0
  $partial = @($rows | Where-Object { $_.partial }).Count -gt 0 -or $historyDiscoveryIssues.Count -gt 0
  $notChecked = @($rows | Where-Object { -not $_.readable }).Count
  $reasons = @{}
  foreach ($unit in @($rows | Where-Object { -not $_.readable })) {
    if (-not $reasons.ContainsKey($unit.reason)) { $reasons[$unit.reason] = 0 }
    $reasons[$unit.reason]++
  }
  # Discovery failures have no known profile denominator. Keep them separately visible;
  # do not invent a profile to make the reason totals equal the profile count.
  $result = [ordered]@{ present = $(if ($any) { $true } elseif ($partial) { $null } else { $false }); records_present = $any; partial = $partial; device_local_activity = $null; profiles = @($rows); discovery_issues = @($historyDiscoveryIssues); profiles_expected = $rows.Count; profiles_read = ($rows.Count - $notChecked); profiles_not_checked = $notChecked; not_checked_reasons = $reasons }
  if ($partial -and -not $any) { $result.note = 'Browser URL records could not be read completely. This check could not check every profile.' }
  elseif (-not $any) { $result.note = 'No listed AI site in the history files that were read. History the user cleared, and private windows, leave no entry here.' }
  return $result
}

function Detect-SiteStorage($item) {
  $files = New-Object System.Collections.ArrayList
  $where = New-Object System.Collections.ArrayList
  foreach ($bp in $browserProfiles) {
    if ($bp.engine -ne 'chromium') { continue }
    if ($bp.reason -in @('linked', 'network_path', 'listed_profile_missing')) { continue }
    foreach ($origin in $item.detect.origins) {
      $dir = Join-Path $bp.dir "IndexedDB\$origin.indexeddb.leveldb"
      if (Get-ReparseLocation $dir) { continue }
      if (Test-Path -LiteralPath $dir -PathType Container) {
        $hits = @(Get-ChildItem -LiteralPath $dir -File -Force -ErrorAction SilentlyContinue)
        if ($hits.Count) { [void]$files.AddRange($hits); [void]$where.Add("$($bp.browser) ($($bp.profile))") }
      }
    }
  }
  $sum = Summarize-Files $files
  if ($null -eq $sum) { return [ordered]@{ present = $false } }
  return [ordered]@{ present = $true; summary = $sum; locations = @($where) }
}

function Detect-Needles($item) {
  $hitsAll = New-Object System.Collections.ArrayList
  $readable = $false
  $unreadableAny = $false
  $newest = $null
  foreach ($p in $item.detect.paths) {
    $full = Expand-Token $p
    if (-not (Test-Path -LiteralPath $full -PathType Leaf)) { continue }
    $r = Find-Needles $full ([string[]]$item.detect.needles)
    # A file that exists but cannot be read (for example a locked -wal) leaves the search partial: no match in the
    # other file says nothing about it (evidence standard, hazard A5; 23 Nov 2026).
    if ($null -eq $r) { $unreadableAny = $true; continue }
    $readable = $true
    $t = (Get-Item -LiteralPath $full -Force).LastWriteTimeUtc
    if ($null -eq $newest -or $t -gt $newest) { $newest = $t }
    foreach ($x in $r) { if (-not $hitsAll.Contains($x)) { [void]$hitsAll.Add($x) } }
  }
  if (-not $readable) { return [ordered]@{ present = $null; note = 'The notification database could not be read (Windows keeps it in use).' } }
  $partial = [bool]$unreadableAny -or @($item.detect.paths | Where-Object { $partialReads.ContainsKey((Expand-Token $_)) }).Count -gt 0
  if ($hitsAll.Count -eq 0 -and $partial) {
    return [ordered]@{ present = $null; partial = $true; note = 'The database was partly searched. No matching name was found in the part checked.'; names = @(); modified = (Iso $newest) }
  }
  return [ordered]@{ present = ($hitsAll.Count -gt 0); partial = $partial; names = @($hitsAll); modified = (Iso $newest) }
}

# Files in a download folder and its subfolders down to $maxDepth (same reach as Get-ChildItem -Depth). 0.1.1 used
# -Recurse -ErrorAction SilentlyContinue, which dropped any folder it could not open (path over 260 characters, no
# read right) without a trace (HQ finding S04-downloads, 20 Nov 2026). Now the walk uses the long-path form, counts
# every folder it could not open, and counts links it does not follow. Windows' hidden system compatibility junctions
# (Documents\My Music and the like) point outside the scanned folders and are skipped without a mark.
function Get-DownloadFiles([string]$dir, [int]$maxDepth, [int]$limit) {
  $files = New-Object System.Collections.ArrayList
  $unopened = 0
  $linked = 0
  $pending = New-Object System.Collections.Stack
  $pending.Push(@{ dir = (Add-LongPrefix $dir); depth = 0 })
  while ($pending.Count -and $files.Count -lt $limit) {
    $state = $pending.Pop()
    try { $children = @(Get-ChildItem -LiteralPath $state.dir -Force -ErrorAction Stop) } catch { $unopened++; continue }
    $subdirs = New-Object System.Collections.ArrayList
    foreach ($child in $children) {
      if ($child.PSIsContainer) {
        if (($child.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
          $compat = [IO.FileAttributes]::Hidden -bor [IO.FileAttributes]::System
          if (($child.Attributes -band $compat) -ne $compat) { $linked++ }
        } elseif ($state.depth -lt $maxDepth) {
          [void]$subdirs.Add($child.FullName)
        }
      } else {
        [void]$files.Add($child)
        if ($files.Count -ge $limit) { break }
      }
    }
    # Stack: push in reverse so folders are visited in listing order, as Get-ChildItem -Recurse does.
    for ($i = $subdirs.Count - 1; $i -ge 0; $i--) { $pending.Push(@{ dir = $subdirs[$i]; depth = $state.depth + 1 }) }
  }
  return @{ files = @($files); unopened = $unopened; linked = $linked }
}

function Detect-Downloads($item) {
  $perService = @{}
  $types = @{}
  $newest = $null
  $checked = 0
  $partial = $false
  foreach ($f in $item.detect.folders) {
    $dir = Expand-Token $f
    if (-not (Test-Path -LiteralPath (Add-LongPrefix $dir) -PathType Container)) { continue }
    $walk = Get-DownloadFiles $dir ([int]$item.detect.max_depth) ([int]$item.detect.max_files + 1)
    $files = @($walk.files)
    if ($walk.unopened -gt 0) {
      $partial = $true
      Add-Partial "Download scan of $(Hide-Profile $dir) could not open $($walk.unopened) folder(s); downloads in them were not checked."
    }
    if ($walk.linked -gt 0) {
      $partial = $true
      Add-Partial "$($walk.linked) linked folder(s) under $(Hide-Profile $dir) were not followed."
    }
    if ($files.Count -gt $item.detect.max_files) {
      $partial = $true
      Add-Partial "Download scan of $(Hide-Profile $dir) stopped after $($item.detect.max_files) files. Download counts are partial."
      $files = @($files[0..($item.detect.max_files - 1)])
    }
    $cloudOnly = 0
    foreach ($file in $files) {
      $checked++
      $zone = $null
      # Cloud-only (OneDrive Files On-Demand) placeholders: opening one can download it, which changes the computer
      # and uses the network. Decide from attributes alone, before any read (evidence standard, hazard A3; 23 Nov
      # 2026): FILE_ATTRIBUTE_OFFLINE 0x1000, RECALL_ON_OPEN 0x40000, RECALL_ON_DATA_ACCESS 0x400000.
      if (([int]$file.Attributes -band 0x441000) -ne 0) { $cloudOnly++; continue }
      # A real Zone.Identifier is a few hundred bytes; skip a planted oversized stream instead of reading it.
      try { if ((Get-Item -LiteralPath $file.FullName -Stream 'Zone.Identifier' -ErrorAction Stop).Length -gt 64KB) { continue }; $zone = Get-Content -LiteralPath $file.FullName -Stream 'Zone.Identifier' -ErrorAction Stop } catch { continue }
      $urls = @($zone | Where-Object { $_ -match '^(HostUrl|ReferrerUrl)=' } | ForEach-Object { ($_ -split '=', 2)[1] })
      $hit = $null
      foreach ($u in $urls) {
        try { $h = ([Uri]$u).Host.ToLowerInvariant() } catch { continue }
        foreach ($d in $domainToService.Keys) { if ($h -eq $d -or ($domainHostRules[$d] -eq 'include_subdomains' -and $h.EndsWith('.' + $d))) { $hit = $domainToService[$d]; break } }
        if ($hit) { break }
      }
      if (-not $hit) { continue }
      if (-not $perService.ContainsKey($hit)) { $perService[$hit] = 0 }
      $perService[$hit]++
      $ext = $file.Extension.ToLowerInvariant(); if (-not $ext) { $ext = '(none)' }
      if (-not $types.ContainsKey($ext)) { $types[$ext] = 0 }
      $types[$ext]++
      if ($null -eq $newest -or $file.LastWriteTimeUtc -gt $newest) { $newest = $file.LastWriteTimeUtc }
      Note-Service $hit 'downloaded files'
    }
    if ($cloudOnly -gt 0) {
      $partial = $true
      Add-Partial "Download scan of $(Hide-Profile $dir): $cloudOnly cloud-only file(s) were not read, because reading them would download them."
    }
  }
  $total = 0; foreach ($v in $perService.Values) { $total += $v }
  if ($partial -and $total -eq 0) { return [ordered]@{ present = $null; partial = $true; files = 0; files_checked = $checked; note = 'Download folders were partly searched. No matching download was found in the part checked.' } }
  return [ordered]@{
    present = ($total -gt 0); partial = $partial; files = $total; files_checked = $checked; newest = (Iso $newest)
    by_service = @($perService.Keys | Sort-Object | ForEach-Object { [ordered]@{ service = $_; name = $serviceNames[$_]; files = $perService[$_] } })
    by_type = @($types.Keys | Sort-Object | ForEach-Object { [ordered]@{ type = $_; files = $types[$_] } })
  }
}

# ----------------------------------------------------------------------------------------------- clock

# S29: versions come from app-owned resources, not artifact or directory names.
$appVersionCache = @{}
function Read-VersionText([string]$path) {
  $stream = $null
  try {
    $stream = [IO.File]::Open($path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete)
    $buffer = New-Object byte[] (1MB + 1)
    $used = 0
    while ($used -lt $buffer.Length) {
      $n = $stream.Read($buffer, $used, $buffer.Length - $used)
      if ($n -eq 0) { break }
      $used += $n
    }
    if ($used -gt 1MB) { return $null }
    return [Text.Encoding]::UTF8.GetString($buffer, 0, $used).TrimStart([char]0xFEFF)
  } finally { if ($null -ne $stream) { $stream.Dispose() } }
}
function Get-AppVersionRecords([string]$id) {
  if ($appVersionCache.ContainsKey($id)) { return @($appVersionCache[$id]) }
  $app = $catalog.apps.$id
  $detected = $false
  foreach ($pattern in $app.presence_paths) {
    if ($pattern.Contains('*')) {
      if (@(Get-PatternFiles $pattern | Select-Object -First 1).Count) { $detected = $true }
    } elseif (Test-Path -LiteralPath (Expand-Token $pattern)) { $detected = $true }
  }
  $records = New-Object System.Collections.ArrayList
  $incomplete = $false
  $seen = @{}
  foreach ($spec in $app.version_sources) {
    $files = @(Get-PatternFiles $spec.path | Select-Object -First 17)
    if ($files.Count -gt 16) { $incomplete = $true }
    foreach ($file in @($files | Select-Object -First 16)) {
      $detected = $true
      if (($file.Attributes -band (0x1000 -bor 0x40000 -bor 0x400000)) -ne 0) { $incomplete = $true; continue }
      $known = $false
      try {
        $version = $null
        if ($spec.kind -eq 'file_version') {
          $version = [Diagnostics.FileVersionInfo]::GetVersionInfo($file.FullName).FileVersion
        } else {
          $text = Read-VersionText $file.FullName
          if ($null -eq $text) { continue }
          if ($spec.kind -eq 'json') { $manifest = $text | ConvertFrom-Json; $version = $manifest.version }
          elseif ($spec.kind -eq 'appx') {
            $settings = New-Object Xml.XmlReaderSettings
            $settings.DtdProcessing = [Xml.DtdProcessing]::Prohibit
            $settings.XmlResolver = $null
            $reader = [Xml.XmlReader]::Create((New-Object IO.StringReader($text)), $settings)
            try {
              $xml = New-Object Xml.XmlDocument
              $xml.XmlResolver = $null
              $xml.Load($reader)
              $identity = $xml.SelectSingleNode('/*[local-name()="Package"]/*[local-name()="Identity"]')
              if ($null -ne $identity) { $version = $identity.GetAttribute('Version') }
            } finally { $reader.Dispose() }
          }
        }
        if ($version -isnot [string] -or $version -cnotmatch '^[0-9A-Za-z][0-9A-Za-z .,+_()/-]{0,127}$') { continue }
        $known = $true
        $source = Hide-Profile $file.FullName
        $key = $source + '|' + $version
        if (-not $seen.ContainsKey($key)) {
          $seen[$key] = $true
          [void]$records.Add([ordered]@{ app = $id; name = $app.name; version = $version; source = $source })
        }
      } catch { } finally { if (-not $known) { $incomplete = $true } }
    }
  }
  if ($detected -and ($records.Count -eq 0 -or $incomplete)) {
    [void]$records.Add([ordered]@{ app = $id; name = $app.name; version = $null; source = $null })
  }
  $appVersionCache[$id] = @($records)
  return @($records)
}
function Get-VersionChecks($item) {
  foreach ($id in $item.apps) {
    foreach ($record in @(Get-AppVersionRecords $id)) {
      $tested = @()
      $property = $item.PSObject.Properties['tested_versions']
      if ($null -ne $property -and $null -ne $property.Value) {
        $appProperty = $property.Value.PSObject.Properties[$id]
        if ($null -ne $appProperty) { $tested = @($appProperty.Value | Where-Object { $_ -is [string] -and -not [string]::IsNullOrWhiteSpace($_) }) }
      }
      $matched = $null -ne $record.version -and ($tested -ccontains $record.version)
      $message = $null
      if (-not $matched) {
        if ($tested.Count -eq 0) {
          $message = 'No version of this app is in the tested list yet. This check reads the storage locations listed at shadowaiforensics.com/coverage; records this app keeps elsewhere are not reported.'
        } elseif ($null -eq $record.version) {
          $message = 'This app does not state its version, so this check cannot say whether it was tested on it.'
        } else {
          $versions = $tested -join ', '
          $message = "This app's version ($($record.version)) is not one this check was tested on (tested: $versions). Some of its records may be stored where this check does not look."
        }
      }
      [ordered]@{ app = $record.app; name = $record.name; version = $record.version; source = $record.source
        tested_versions = $tested; status = $(if ($matched) { 'tested' } else { 'untested' }); message = $message }
    }
  }
}

function Get-RetentionSetting($clock) {
  if (-not ($clock.PSObject.Properties.Name -contains 'setting')) { return $null }
  $f = Expand-Token $clock.setting.file
  if (-not (Test-Path -LiteralPath $f -PathType Leaf)) { return $null }
  # A settings file is small; a planted huge one must not stall the check.
  if ((Get-Item -LiteralPath $f -Force).Length -gt 1MB) { return $null }
  try {
    $json = [IO.File]::ReadAllText($f) | ConvertFrom-Json
    $v = $json.($clock.setting.key)
    # The setting is a JSON number. Strings, booleans and non-finite/range-overflow values are not retention days.
    if ($v -is [int] -or $v -is [long] -or $v -is [double] -or $v -is [decimal]) {
      $days = [double]$v
      if ([double]::IsNaN($days) -or [double]::IsInfinity($days)) { return $null }
      # Validate both arithmetic directions before a clock can use this setting.
      [void]$nowUtc.AddDays(-$days)
      [void]$nowUtc.AddDays($days)
      return $days
    }
  } catch { }
  return $null
}

function Fmt-Date($dt) { return (Local-Date $dt).ToString('d MMM yyyy', $Inv) }
function Fmt-Span([double]$hours) {
  if ($hours -lt 48) { return [string]::Format($Inv, '{0:N0} hours', [Math]::Max(1, $hours)) }
  return [string]::Format($Inv, '{0:N0} days', ($hours / 24))
}

# Calendar metadata is preserved but never used for clocks outside the supported range.
function Get-TimestampAnomalies($value, [string]$prefix = 'result') {
  if ($value -is [System.Collections.IDictionary]) {
    foreach ($key in @($value.Keys)) {
      $child = $value[$key]
      if (@('oldest', 'newest', 'modified') -contains [string]$key -and $null -ne $child) {
        $date = [datetime]::Parse([string]$child, $Inv).ToUniversalTime()
        $reason = if ($date.Year -lt 1970) { 'before_supported_epoch' } elseif ($date.Year -gt 2100) { 'after_supported_epoch' } elseif ($date -gt $nowUtc) { 'after_check' } else { $null }
        if ($reason) { [ordered]@{ field = "$prefix.$key"; value = [string]$child; reason = $reason } }
      } elseif ($child -is [System.Collections.IDictionary] -or $child -is [array]) {
        Get-TimestampAnomalies $child "$prefix.$key"
      }
    }
  } elseif ($value -is [array]) {
    for ($i = 0; $i -lt $value.Count; $i++) { Get-TimestampAnomalies $value[$i] "$prefix/$i" }
  }
}

function Get-Clock($item, $result) {
  if ($result.Contains('timestamp_anomalies') -and $result.timestamp_anomalies.Count) {
    return [ordered]@{ status = 'unknown'; headline = 'Lifetime not measured yet'; detail = 'Some dates on this computer cannot be correct (before 1970, after 2100, or later than this check). No age-out date is given for those records.' }
  }
  $c = $item.clock
  $newest = $null
  if ($result.Contains('summary') -and $result.summary) { $newest = [datetime]::Parse($result.summary.newest).ToUniversalTime() }
  # A clock whose source covers only one browser engine (Chrome's 90 days) is not applied to matches found only in
  # another engine (HQ defect C19, 20 Nov 2026). Matches in both keep the clock; its note says what was not measured.
  if (($c.PSObject.Properties.Name -contains 'applies_to') -and $result.Contains('profiles')) {
    $matched = @($result.profiles | Where-Object { $_.services.Count -gt 0 } | ForEach-Object { $_.engine })
    if ($matched.Count -and -not ($matched -contains $c.applies_to)) {
      return [ordered]@{ status = 'unknown'; headline = 'Lifetime not measured yet'; detail = 'Treat as at risk until measured.' }
    }
  }
  switch ($c.type) {
    'persistent' {
      return [ordered]@{ status = 'stable'; headline = "Present after $($c.observed_days) days in the cited lab run"; detail = $c.note }
    }
    'until_deleted' {
      return [ordered]@{ status = 'stable'; headline = 'The download mark may remain while the file stays in place'; detail = $c.note }
    }
    'until_user_deletes' {
      # Kept indefinitely only while nobody deletes it in the app; one deletion removes it within hours. For a
      # legal hold that is "at risk", not "stays".
      return [ordered]@{ status = 'urgent'; headline = "At risk when the $($c.unit) is deleted in the app"; detail = $c.note }
    }
    'rolling' {
      $days = [double]$c.days
      $custom = Get-RetentionSetting $c
      $settingNote = ''
      if ($null -ne $custom) {
        if ($custom -le 0) { return [ordered]@{ status = 'stable'; headline = 'Automatic deletion switched off on this computer'; detail = "$($c.note) The retention setting here is $custom." } }
        $days = $custom; $settingNote = " This computer's setting: $custom days."
      }
      $cutoff = $nowUtc.AddDays(-$days)
      $detail = "$($c.note)$settingNote Today the limit falls on $(Fmt-Date $cutoff); it moves forward every day."
      $files = @($(if ($rawFiles.ContainsKey($item.id)) { $rawFiles[$item.id] } else { @() }))
      if ($files.Count) {
        # Files already past the window but still here: the clean-up has not removed them (yet). Report what is
        # observed, not what the rule says should have happened.
        $over = @($files | Where-Object { $_.LastWriteTimeUtc -lt $cutoff })
        if ($over.Count) {
          return [ordered]@{ status = 'urgent'; headline = "$($over.Count) item(s) are older than the $days-day limit and still here"; overdue = $over.Count
            detail = "$detail These may be removed at any time: preserve them now." }
        }
        $oldest = ($files | Sort-Object LastWriteTimeUtc | Select-Object -First 1).LastWriteTimeUtc
        $due = $oldest.AddDays($days)
        $left = ($due - $nowUtc).TotalHours
        $status = 'rolling'; if ($left -le 7 * 24) { $status = 'urgent' }
        return [ordered]@{ status = $status; headline = "Oldest item reaches the $days-day reference window in about $(Fmt-Span $left)"; deadline = (Iso $due); detail = $detail }
      }
      return [ordered]@{ status = 'rolling'; headline = "Reference window: about $days days"; detail = $detail }
    }
    'short' {
      if ($null -eq $newest) {
        return [ordered]@{ status = 'urgent'; headline = "Lasts about $($c.min_days) to $($c.max_days) days"; detail = $c.note }
      }
      $age = ($nowUtc - $newest).TotalHours
      if ($age -le [double]$c.min_days * 24) {
        $left = [double]$c.min_days * 24 - $age
        return [ordered]@{ status = 'urgent'; headline = "Recent activity may disappear within about $(Fmt-Span $left)"; deadline = (Iso $newest.AddDays([double]$c.min_days)); detail = $c.note }
      }
      if ($age -le [double]$c.max_days * 24) {
        return [ordered]@{ status = 'urgent'; headline = 'May already be disappearing'; deadline = (Iso $newest.AddDays([double]$c.max_days)); detail = $c.note }
      }
      return [ordered]@{ status = 'likely_gone'; headline = "Last activity is older than the $($c.max_days)-day lab window; check the source detail"; detail = $c.note }
    }
    'unreliable' { return [ordered]@{ status = 'unreliable'; headline = 'Not a reliable source of chat text'; detail = $c.note } }
    'cloud_deletion' { return [ordered]@{ status = 'cloud'; headline = "Vendor describes a $($c.days)-day deletion window; see stated exceptions"; detail = $c.note } }
    'cloud_autodelete' { return [ordered]@{ status = 'cloud'; headline = 'Account activity follows its auto-delete setting; see vendor exceptions'; detail = $c.note } }
    default { return [ordered]@{ status = 'unknown'; headline = 'Lifetime not measured yet'; detail = 'Treat as at risk until measured.' } }
  }
}

# ----------------------------------------------------------------------------------------------- run
Write-Host "LUMINOL Check $LuminolVersion - looking for AI evidence on this computer..." -ForegroundColor Cyan
$results = New-Object System.Collections.ArrayList
$cloudItems = @()
$itemCount = @($catalog.items).Count
$itemIndex = 0
foreach ($item in $catalog.items) {
  $itemIndex++
  if ($item.detect.kind -eq 'service_seen') { $cloudItems += $item; continue }
  Write-Host "  checking: $($item.evidence)"
  Set-Progress "Checking: $($item.evidence)" (5 + 85 * $itemIndex / $itemCount)
  try {
    switch ($item.detect.kind) {
      'files'           { $r = Detect-Files $item }
      'browser_history' { $r = Detect-BrowserHistory $item }
      'site_storage'    { $r = Detect-SiteStorage $item }
      'needles'         { $r = Detect-Needles $item }
      'downloads'       { $r = Detect-Downloads $item }
      default           { $r = [ordered]@{ present = $null; note = "unknown check type $($item.detect.kind)" } }
    }
  } catch {
    $safeMessage = Hide-Profile $_.Exception.Message
    $r = [ordered]@{ present = $null; note = "Check failed: $safeMessage" }
    [void]$problems.Add("$($item.evidence): $safeMessage")
  }
  if ($r.present -eq $true -and $item.service -and $item.service -ne '*') { Note-Service $item.service $item.tool }
  [void]$results.Add([ordered]@{ item = $item; result = $r })
}
foreach ($item in $cloudItems) {
  $seen = $servicesSeen.ContainsKey($item.detect.service)
  $r = [ordered]@{ present = $seen; seen_in = @($(if ($seen) { $servicesSeen[$item.detect.service] } else { @() })) }
  [void]$results.Add([ordered]@{ item = $item; result = $r })
}

$rank = @{ 'urgent' = 0; 'rolling' = 1; 'cloud' = 2; 'unknown' = 3; 'unreliable' = 4; 'stable' = 5; 'likely_gone' = 6 }
$evidence = New-Object System.Collections.ArrayList
foreach ($x in $results) {
  $item = $x.item; $r = $x.result
  $versions = @(Get-VersionChecks $item)
  $untested = @($versions | Where-Object { $_.status -eq 'untested' })
  # Preserve the observed-record flag and version limit when discovery made history unknown.
  if ($untested.Count -and ($r.present -eq $false -or ($item.detect.kind -eq 'browser_history' -and $r['records_present'] -eq $false))) {
    $r['records_present'] = $false
    $r.present = $null
    $r['note'] = ($untested | ForEach-Object { $_.message } | Select-Object -Unique) -join ' '
  }
  $entry = [ordered]@{
    version_checks = $versions
    version_status = $(if ($untested.Count) { 'untested' } elseif ($versions.Count) { 'tested' } else { $null })
    tested_versions = $(if ($null -ne $item.PSObject.Properties['tested_versions']) { $item.tested_versions } else { @{} })
    id = $item.id; tool = $item.tool; service = $item.service; evidence = $item.evidence; why = $item.why
    present = $r.present; result = $r; source = $item.source
    also_sources = @($(if ($item.PSObject.Properties.Name -contains 'also') { $item.also } else { @() }))
    action = $item.action; clock = $null
  }
  $anomalies = @(Get-TimestampAnomalies $r)
  if ($anomalies.Count) { $r['timestamp_anomalies'] = $anomalies }
  if ($r.present -eq $true) { $entry.clock = Get-Clock $item $r }
  [void]$evidence.Add($entry)
}
$present = @($evidence | Where-Object { $_.present -eq $true } | Sort-Object { $rank[$_.clock.status] }, { if ($_.clock.Contains('deadline')) { $_.clock.deadline } else { 'z' } })
$absent = @($evidence | Where-Object { $_.present -eq $false })
$unreadable = @($evidence | Where-Object { $null -eq $_.present })

$actions = New-Object System.Collections.ArrayList
foreach ($e in $present) {
  if (@('urgent', 'rolling', 'cloud') -contains $e.clock.status) { [void]$actions.Add([ordered]@{ status = $e.clock.status; tool = $e.tool; text = $e.action; deadline = $(if ($e.clock.Contains('deadline')) { $e.clock.deadline } else { $null }) }) }
}
if ($present.Count -gt 0) {
  [void]$actions.Add([ordered]@{ status = 'hold'; tool = 'Legal hold'; text = 'If this computer may matter in a dispute or investigation: do not delete chats, clear browser history or uninstall AI apps, and add the AI accounts and the locations in this report to the legal hold notice.'; deadline = $null })
}

# Draft preservation notice naming what was actually found (the "act" step).
$holdItems = New-Object System.Collections.ArrayList
$holdSeen = @{}
foreach ($e in $present) {
  $it = @($catalog.items | Where-Object { $_.id -eq $e.id })[0]
  if (-not ($it.PSObject.Properties.Name -contains 'hold')) { continue }
  $key = $e.tool
  if ($holdSeen.ContainsKey($key)) {
    if ($holdItems[$holdSeen[$key]].instruction -notlike "*$($it.hold)*") { $holdItems[$holdSeen[$key]].instruction += ' ' + $it.hold }
  } else {
    $holdSeen[$key] = $holdItems.Count
    [void]$holdItems.Add([ordered]@{ tool = $key; instruction = $it.hold })
  }
}
$holdText = $null
$clockLines = @()
if ($holdItems.Count) {
  $lines = @('AI PRESERVATION NOTICE - DRAFT FOR COUNSEL TO ADAPT',
    "Prepared from a LUMINOL check of this computer on $((Local-Date $nowUtc).ToString('d MMMM yyyy', $Inv)) (Windows account shown as %USERPROFILE%).",
    'Until you are told otherwise in writing, preserve all information created with or by AI tools, including the following found on this computer:')
  $n = 0
  foreach ($h in $holdItems) { $n++; $lines += "$n. $($h.tool): $($h.instruction)" }
  foreach ($e in $present) {
    $it = @($catalog.items | Where-Object { $_.id -eq $e.id })[0]
    if (@('none', 'unknown') -contains $it.clock.type -or $e.clock.status -eq 'unknown' -or $e.source -eq 'NOT-MEASURED') { continue }
    $sourceKind = $catalog.sources.($e.source).kind
    $sourceLabel = switch ($sourceKind) { 'measured' { 'Lab measurement' } 'vendor' { 'Vendor policy' } 'design' { 'System design' } default { $null } }
    if (-not $sourceLabel) { continue }
    $sentence = [string]$e.clock.headline
    if (-not $sentence) { continue }
    $sentence = $sentence.Substring(0, 1).ToLowerInvariant() + $sentence.Substring(1).TrimEnd('.') + '.'
    $clockLines += "$($e.tool) - $($e.evidence): $sentence ($sourceLabel)."
  }
  if ($clockLines.Count) {
    $lines += 'Records may disappear while this notice is in effect:'
    $lines += $clockLines
    $lines += 'A preservation notice cannot stop automatic deletion: collect these items promptly.'
  }
  $lines += 'Also preserve AI tools and accounts used on other devices (phones, home computers) and anything not listed here: this check covers this Windows account on this computer.'
  $lines += 'Do not change retention or auto-delete settings, delete, reset or uninstall anything listed without written instructions from counsel.'
  $lines += 'This notice is a draft for your counsel to adapt.'
  $holdText = $lines -join "`n"
}

$os = $null
try { $o = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop; $os = [ordered]@{ name = $o.Caption; version = $o.Version; build = $o.BuildNumber } } catch { $os = [ordered]@{ name = 'Windows'; version = [Environment]::OSVersion.Version.ToString(); build = '' } }

$lastAccessRaw = $null
try {
  if ($LastAccessRawForTest) {
    if ($LastAccessRawForTest -ne 'unknown') { $lastAccessRaw = [long]::Parse($LastAccessRawForTest, $Inv) }
  } else {
    $lastAccessRaw = [long](Get-ItemPropertyValue -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\FileSystem' -Name 'NtfsDisableLastAccessUpdate' -ErrorAction Stop)
  }
} catch { $lastAccessRaw = $null }
$lastAccess = [ordered]@{ raw = $lastAccessRaw; enabled = $null; system_managed = $null }
if ($null -ne $lastAccessRaw) {
  $lastAccess.enabled = (($lastAccessRaw -band 1) -eq 0)
  $lastAccess.system_managed = (($lastAccessRaw -band 0x80000000L) -ne 0)
}
$lastAccessMessage = if ($null -eq $lastAccess.enabled) {
  'LUMINOL could not tell whether Windows records last-opened times on this computer; if it does, this check updated them for the files and folders it read.'
} elseif ($lastAccess.enabled) {
  'Windows on this computer records when files are last opened, so this check updated the last-access time of the files and folders it read. It changed nothing else about them.'
} else {
  'Windows on this computer does not record when files are last opened, so this check left those times as they were.'
}

# The report folder must be writable before the report is built (Documents can be a full, offline or read-only
# network/OneDrive folder). Default folder: fall back to the Desktop, then TEMP, and say so in the report.
if (-not (Test-Writable $OutDir)) {
  if ($outDirGiven) {
    $msg = "LUMINOL cannot write the report to $(Hide-Profile $OutDir) (no permission, or the drive is unavailable). No report was written."
    Write-Host $msg -ForegroundColor Red; if ($null -ne $ProgressSink) { $ProgressSink['error'] = $msg }; exit 4
  }
  $fallback = Join-Path ([Environment]::GetFolderPath('Desktop')) 'LUMINOL'
  if (-not (Test-Writable $fallback)) { $fallback = Join-Path $env:TEMP 'LUMINOL' }
  [void]$problems.Add("Documents\LUMINOL could not be written to, so this report was saved in $(Hide-Profile $fallback) instead.")
  $OutDir = $fallback
}

$usedSources = @{}
# Every source referenced by any item in the report (found, not found or not checked), so each id is linkable.
foreach ($e in $evidence) { $usedSources[$e.source] = 1; foreach ($s in $e.also_sources) { $usedSources[$s] = 1 } }
$sources = @($usedSources.Keys | Sort-Object | ForEach-Object {
  $s = $catalog.sources.$_
  [ordered]@{ id = $_; label = $s.label; kind = $s.kind; url = $(if ($s.PSObject.Properties.Name -contains 'url') { $s.url } else { $null }) }
})

$siteCount = @($catalog.services).Count
# AI apps = distinct apps behind the scoped catalogue entries (HQ 10 Dec 2026): several entries belong to one app and
# one entry can cover several apps. The /coverage page lists the same distinct apps.
$browserIds = @(@($catalog.browsers) | Where-Object { $_ } | ForEach-Object { [string]$_.id })
$scopedApps = New-Object System.Collections.Generic.List[string]
foreach ($scopedId in @($catalog.scope.app_store_ids)) {
  $scopedItem = @($catalog.items | Where-Object { $_.id -eq $scopedId }) | Select-Object -First 1
  $itemApps = if ($scopedItem -and $scopedItem.PSObject.Properties.Name -contains 'apps' -and @($scopedItem.apps).Count) { @($scopedItem.apps) } else { @($scopedId) }
  foreach ($app in $itemApps) { if ($browserIds -notcontains [string]$app -and -not $scopedApps.Contains([string]$app)) { $scopedApps.Add([string]$app) } }
}
$appCount = $scopedApps.Count
$scopeLine = "This check looks for $siteCount AI sites and $appCount AI apps, listed at shadowaiforensics.com/coverage. AI sites and apps outside that list are not reported."
$browserScopeLine = "LUMINOL 0.1.2 reads Chrome, Edge, Brave, Vivaldi and Opera from their standard profile folders, and every Firefox profile listed in Firefox's profiles.ini, including profiles stored outside the default folder; a Firefox profile on a drive that is not connected is reported as could not check, and one on a network share is not read. Browsers installed from the Microsoft Store, portable copies, and Chrome, Edge, Brave, Vivaldi or Opera set to use a custom profile folder are outside this version's scope."
# Published limits for SEV-1 presence gaps (80 4b.10); each line leaves in the release that fixes it (C18-P, C01-P).
$knownGapLines = @("The ChatGPT desktop app has a built-in browser that keeps its own history; LUMINOL 0.1.2 does not check it, so browsing done inside the app is not covered by this version.", "LUMINOL 0.1.2 does not check the older ChatGPT desktop app, installed as the package OpenAI.ChatGPT-Desktop; on a computer that still has that version, the report can say the ChatGPT desktop app was not found while it is there.")

$report = [ordered]@{
  schema = 'luminol.check/1'
  luminol_version = $LuminolVersion
  catalog_version = $catalog.catalog_version
  scope_line = $scopeLine
  generated_at = (Iso $nowUtc)
  sample_data = [bool]$SampleData
  run_settings = [ordered]@{ non_default = ($nonDefaultNames.Count -gt 0); parameters = @($nonDefaultNames) }
  generated_local = (Local-Date $nowUtc).ToString('dddd d MMMM yyyy, HH:mm', $Inv)
  duration_seconds = $(if ($SampleData) { 0 } else { [Math]::Round(((Get-Date) - $started).TotalSeconds, 1) })
  computer = [ordered]@{ os = $os; powershell = $PSVersionTable.PSVersion.ToString(); profile = '%USERPROFILE%' }
  last_access_updates = $lastAccess
  last_access_message = $lastAccessMessage
  absence_note = 'Not found does not mean AI was not used. Cleared browser history, private (InPrivate or Incognito) windows, another browser or Windows account, a phone or another computer leave nothing here for LUMINOL to find, and LUMINOL cannot tell whether history was cleared.'
  browsers_open = @($browsersOpen)
  summary = [ordered]@{
    evidence_found = $present.Count
    urgent = @($present | Where-Object { $_.clock.status -eq 'urgent' }).Count
    services_seen = @($servicesSeen.Keys | Sort-Object | ForEach-Object { [ordered]@{ id = $_; name = $serviceNames[$_]; seen_in = @($servicesSeen[$_]) } })
    not_found = $absent.Count
    could_not_check = $unreadable.Count
    partial_checks = $partialChecks.Count
  }
  actions = @($actions)
  hold_notice = [ordered]@{ items = @($holdItems); clock_lines = @($clockLines); text = $holdText }
  evidence = @($present) + @($unreadable) + @($absent)
  cannot_answer = @($catalog.cannot_answer) + @($scopeLine) + @($browserScopeLine) + @($knownGapLines) + @($partialChecks) + @($(if (@($evidence | Where-Object { $_.result.Contains('timestamp_anomalies') }).Count) { 'Some dates on this computer cannot be correct (before 1970, after 2100, or later than this check). No age-out date is given for those records.' }))
  lab_note = $catalog.lab_note
  sources = $sources
  problems = @($problems)
  privacy = $(if ($Timestamp) { "This report was made on this computer. LUMINOL read file names, sizes and dates, read visited browser URL records to check listed hosts, and checked AI app names in notifications and source addresses on downloads. It did not read conversation text. $lastAccessMessage Because you asked for a timestamp, a 32-byte fingerprint of this report, mixed with a random number, was sent to public OpenTimestamps calendars (see the .seal.json file)." } else { "This report was made on this computer. LUMINOL read file names, sizes and dates, read visited browser URL records to check listed hosts, and checked AI app names in notifications and source addresses on downloads. It did not read conversation text. $lastAccessMessage Running the check sent nothing over the internet. If you choose to timestamp this report later, a fingerprint of it is sent (see the .seal.json file)." })
  timestamp_requested = [bool]$Timestamp
}

$json = $report | ConvertTo-Json -Depth 12
$safe = $json.Replace('</', '<\/')
$html = $template.Replace('/*__LUMINOL_DATA__*/null', $safe)
if (-not (Test-Path -LiteralPath $OutDir)) { [void](New-Item -ItemType Directory -Path $OutDir -Force) }
$stamp = (Local-Date $nowUtc).ToString('yyyy-MM-dd_HHmmss', $Inv) + '_' + [guid]::NewGuid().ToString('N')
$htmlPath = Join-Path $OutDir "LUMINOL-Check_$stamp.html"
$jsonPath = Join-Path $OutDir "LUMINOL-Check_$stamp.json"
$utf8 = New-Object Text.UTF8Encoding($false)
$htmlFile = [IO.File]::Open($htmlPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write)
try {
  $writer = New-Object IO.StreamWriter($htmlFile, $utf8)
  try { $writer.Write($html) } finally { $writer.Dispose() }
} finally { $htmlFile.Dispose() }
$jsonFile = [IO.File]::Open($jsonPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write)
try {
  $writer = New-Object IO.StreamWriter($jsonFile, $utf8)
  try { $writer.Write($json) } finally { $writer.Dispose() }
} finally { $jsonFile.Dispose() }
if ($null -ne $ProgressSink) { $ProgressSink['html'] = $htmlPath; $ProgressSink['json'] = $jsonPath; $ProgressSink['done'] = $true }
if ($Timestamp) {
  Set-Progress 'Requesting a pending timestamp proof' 95
  . (Join-Path $here 'Luminol-Seal.ps1')
  $sealArgs = @{ Files = @($htmlPath, $jsonPath) }
  $cals = @($TimestampCalendars | ForEach-Object { $_ -split ',' } | Where-Object { $_ })  # one comma list is fine too
  if ($cals.Count) { $sealArgs.Calendars = $cals }
  $seal = New-LuminolSeal @sealArgs
  if ($null -ne $ProgressSink) { $ProgressSink['seal'] = $seal.seal; $ProgressSink['proofs'] = @($seal.proofs); $ProgressSink['seal_errors'] = @($seal.errors) }
  if (@($seal.proofs).Count) { Write-Host "Timestamp proofs: $(@($seal.proofs).Count) saved next to the report ($($seal.calendars -join ', '))" -ForegroundColor Green }
  else { Write-Host "Timestamp failed (offline?): $(Hide-Profile ($seal.errors -join '; ')). The report itself is complete." -ForegroundColor Yellow }
}
Set-Progress 'Done' 100

Write-Host ''
Write-Host "Evidence found: $($present.Count)   Urgent: $($report.summary.urgent)   AI services seen: $(@($servicesSeen.Keys).Count)" -ForegroundColor Green
# Console lines never show the account name or an unmasked path (independent review 0.1.2, B2 re-check).
Write-Host "Report: $(Hide-Profile $htmlPath)"
if ($problems.Count) { Write-Host "Notes: $($problems.Count) item(s) could not be fully checked (see the report)." -ForegroundColor Yellow }
if (-not $NoOpen) { Start-Process $htmlPath }
