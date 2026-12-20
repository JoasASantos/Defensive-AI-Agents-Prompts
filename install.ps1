<#
.SYNOPSIS
  Defensive AI Agents Prompts: quick installer for Windows (PowerShell 5.1+ or PowerShell 7).

.DESCRIPTION
  Installs the Defensive AI Agents Prompts blue-team skills into Claude Code, OpenCode and/or Codex.
  Skills live in skills\<category>\<skill>\SKILL.md and are flattened to <agent skills dir>\<skill>\.

  One-liner (no clone needed):
    irm https://raw.githubusercontent.com/JoasASantos/Defensive-AI-Agents-Prompts/main/install.ps1 | iex
  With options:
    & ([scriptblock]::Create((irm https://raw.githubusercontent.com/JoasASantos/Defensive-AI-Agents-Prompts/main/install.ps1))) -Target claude

  From a clone:
    .\install.ps1                              # auto-detect agents, install all skills
    .\install.ps1 -Target all
    .\install.ps1 -Target claude -Category soc-operations,threat-hunting
    .\install.ps1 -Skill alert-triage,ioc-enrichment -Dest C:\my-agent\skills
    .\install.ps1 -Vendor crowdstrike-falcon,wiz   # add vendor skills (opt-in)
    .\install.ps1 -Update                      # git pull, then reinstall
    .\install.ps1 -Uninstall
    .\install.ps1 -List

.NOTES
  Default mode is Copy, because symlinks on Windows need Developer Mode or admin rights.
  Use -Mode Symlink if you have them; then 'git pull' updates the installed skills.
#>
[CmdletBinding()]
param(
  [ValidateSet('claude', 'opencode', 'codex', 'agents', 'all')]
  [string[]]$Target,
  [ValidateSet('user', 'project')]
  [string]$Scope = 'user',
  [ValidateSet('copy', 'symlink')]
  [string]$Mode = 'copy',
  [string[]]$Category,
  [string[]]$Skill,
  [string[]]$Vendor,
  [switch]$AllVendors,
  [string]$Dest,
  [switch]$Uninstall,
  [switch]$List,
  [switch]$Update,
  [switch]$DryRun
)

$ErrorActionPreference = 'Stop'
$Repo     = if ($env:DAAP_REPO) { $env:DAAP_REPO } else { 'https://github.com/JoasASantos/Defensive-AI-Agents-Prompts' }
$Ref      = if ($env:DAAP_REF)  { $env:DAAP_REF }  else { 'main' }
$HomeDir  = [Environment]::GetFolderPath('UserProfile')
$DaapHome = if ($env:DAAP_HOME) { $env:DAAP_HOME } else { Join-Path $HomeDir '.defensive-ai-agents-prompts' }
$Marker   = '.daap'

function Say($msg)  { Write-Host "==> $msg" -ForegroundColor Cyan }
function Warn($msg) { Write-Host "!!  $msg" -ForegroundColor Yellow }

# 1. Locate or download the repository.
$here = if ($PSScriptRoot) { $PSScriptRoot } else { $null }
if ($here -and (Test-Path (Join-Path $here 'skills'))) {
  $RepoDir = $here
} else {
  $RepoDir = $DaapHome
  if (Test-Path (Join-Path $RepoDir '.git')) {
    $Update = $true
  } elseif (-not (Test-Path (Join-Path $RepoDir 'skills'))) {
    Say "Downloading Defensive AI Agents Prompts to $RepoDir"
    if (Get-Command git -ErrorAction SilentlyContinue) {
      git clone --depth 1 --branch $Ref "$Repo.git" $RepoDir
      if ($LASTEXITCODE -ne 0) { throw 'git clone failed' }
    } else {
      $zip = Join-Path ([IO.Path]::GetTempPath()) "daap-$([guid]::NewGuid()).zip"
      $tmp = Join-Path ([IO.Path]::GetTempPath()) "daap-$([guid]::NewGuid())"
      [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
      Invoke-WebRequest -UseBasicParsing -Uri "$Repo/archive/refs/heads/$Ref.zip" -OutFile $zip
      Expand-Archive -Path $zip -DestinationPath $tmp -Force
      $inner = Get-ChildItem $tmp -Directory | Select-Object -First 1
      New-Item -ItemType Directory -Force -Path $RepoDir | Out-Null
      Copy-Item -Path (Join-Path $inner.FullName '*') -Destination $RepoDir -Recurse -Force
      Remove-Item $zip, $tmp -Recurse -Force
    }
  }
}

if ($Update) {
  if ((Test-Path (Join-Path $RepoDir '.git')) -and (Get-Command git -ErrorAction SilentlyContinue)) {
    Say "Updating $RepoDir"
    git -C $RepoDir pull --ff-only --quiet
    if ($LASTEXITCODE -ne 0) { Warn 'git pull failed; installing the local copy' }
  } else {
    Warn "$RepoDir is not a git clone; skipping update"
  }
}

$SkillsRoot = Join-Path $RepoDir 'skills'

# 2. Select skills.
$selected = Get-ChildItem -Path $SkillsRoot -Directory | ForEach-Object {
  $cat = $_.Name
  Get-ChildItem -Path $_.FullName -Directory | Where-Object { Test-Path (Join-Path $_.FullName 'SKILL.md') } |
    ForEach-Object { [pscustomobject]@{ Category = $cat; Name = $_.Name; Path = $_.FullName } }
} | Where-Object {
  if ($_.Category -eq 'vendors') { return ($AllVendors -or ($Vendor -and $Vendor -contains $_.Name)) }  # vendor skills are opt-in
  (-not $Category -or $Category -contains $_.Category) -and (-not $Skill -or $Skill -contains $_.Name)
} | Sort-Object Category, Name

if (-not $selected) { throw 'No skills matched the filters.' }

if ($List) {
  $selected | ForEach-Object { '{0,-22} {1}' -f $_.Category, $_.Name }
  return
}

# 3. Resolve destination folders.
function Get-TargetDir([string]$t) {
  if ($Scope -eq 'project') {
    switch ($t) {
      'claude'   { return Join-Path (Get-Location) '.claude\skills' }
      'opencode' { return Join-Path (Get-Location) '.opencode\skills' }
      default    { return Join-Path (Get-Location) '.agents\skills' }
    }
  }
  switch ($t) {
    'claude'   { $base = if ($env:CLAUDE_CONFIG_DIR) { $env:CLAUDE_CONFIG_DIR } else { Join-Path $HomeDir '.claude' }; return Join-Path $base 'skills' }
    'opencode' { $base = if ($env:XDG_CONFIG_HOME) { $env:XDG_CONFIG_HOME } else { Join-Path $HomeDir '.config' }; return Join-Path $base 'opencode\skills' }
    'codex'    { $base = if ($env:CODEX_HOME) { $env:CODEX_HOME } else { Join-Path $HomeDir '.codex' }; return Join-Path $base 'skills' }
    'agents'   { return Join-Path $HomeDir '.agents\skills' }
  }
}

$dirs = @()
if ($Dest) {
  $dirs = @($Dest)
} else {
  if (-not $Target) {
    $detected = @()
    if ((Get-Command claude -ErrorAction SilentlyContinue) -or (Test-Path (Join-Path $HomeDir '.claude'))) { $detected += 'claude' }
    if ((Get-Command opencode -ErrorAction SilentlyContinue) -or (Test-Path (Join-Path $HomeDir '.config\opencode'))) { $detected += 'opencode' }
    if ((Get-Command codex -ErrorAction SilentlyContinue) -or (Test-Path (Join-Path $HomeDir '.codex'))) { $detected += 'codex' }
    if (-not $detected) { Warn 'No supported agent detected; installing for Claude Code. Use -Target to choose.'; $detected = @('claude') }
    else { Say "Detected agents: $($detected -join ', ')" }
    $Target = $detected
  }
  if ($Target -contains 'all') { $Target = @('claude', 'opencode', 'codex') }
  $dirs = $Target | ForEach-Object { Get-TargetDir $_ } | Select-Object -Unique
}

function Invoke-Step([scriptblock]$Action, [string]$Description) {
  if ($DryRun) { Write-Host "[dry-run] $Description" } else { & $Action }
}

function Test-Ours([string]$p) {
  $item = Get-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue
  if (-not $item) { return $false }
  if ($item.LinkType) { return $true }
  return Test-Path (Join-Path $p $Marker)
}

$shared = @((Join-Path $RepoDir 'docs\conventions.md'), (Join-Path $RepoDir 'docs\capability-contract.md'))

# 4. Install or uninstall.
foreach ($out in $dirs) {
  Invoke-Step { New-Item -ItemType Directory -Force -Path $out | Out-Null } "mkdir $out"
  $count = 0
  foreach ($s in $selected) {
    $destPath = Join-Path $out $s.Name
    $exists = Test-Path -LiteralPath $destPath
    if ($Uninstall) {
      if ($exists -and (Test-Ours $destPath)) {
        Invoke-Step { (Get-Item -LiteralPath $destPath -Force).Delete($true) } "remove $destPath"
        $count++
      }
      continue
    }
    if ($exists) {
      if (Test-Ours $destPath) {
        Invoke-Step { Remove-Item -LiteralPath $destPath -Recurse -Force } "replace $destPath"
      } else {
        Warn "skip: $destPath exists and was not installed by Defensive-AI-Agents-Prompts"
        continue
      }
    }
    if ($Mode -eq 'symlink') {
      Invoke-Step { New-Item -ItemType SymbolicLink -Path $destPath -Target $s.Path | Out-Null } "symlink $destPath -> $($s.Path)"
    } else {
      Invoke-Step {
        Copy-Item -LiteralPath $s.Path -Destination $destPath -Recurse
        $refs = Join-Path $destPath 'references'
        New-Item -ItemType Directory -Force -Path $refs | Out-Null
        Copy-Item -Path $shared -Destination $refs -Force
        New-Item -ItemType File -Path (Join-Path $destPath $Marker) -Force | Out-Null
      } "copy $($s.Path) -> $destPath"
    }
    $count++
  }
  $verb = if ($Uninstall) { 'removed' } else { 'installed' }
  Say "$verb $count skill(s) -> $out"
}

if (-not $Uninstall -and -not $DryRun) {
  Write-Host ''
  Write-Host 'Defensive AI Agents Prompts ready.' -ForegroundColor Green -NoNewline
  Write-Host ' Restart your agent and try: "triage this alert" or "hunt for lateral movement".'
  Write-Host "Repo: $RepoDir  ·  Update later: .\install.ps1 -Update"
}
