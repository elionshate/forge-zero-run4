# Posts the factory heartbeat to the run room as a bot seat (not as a person), and hands the
# Lead role to the Lead's backup when the acting Lead is out.
# Schedule it every 15 minutes on the host machine, for example:
#   schtasks /Create /TN FactoryHeartbeat /SC MINUTE /MO 15 /TR "powershell.exe -NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File <path>\heartbeat.ps1 -Room <room-id> -Bot <handle>/watchdog -Lead <owner>/foreman -LeadBackup <owner>/foreman-backup"
# The bot is a Band agent with a cheap runtime and heartbeat-instructions.md, added to the room.
#
# Failover (only with -LeadBackup): the acting Lead is out when its newest message in the room
# is an error (a usage limit, for example), or when it has not posted for -SilentMinutes after a
# heartbeat addressed to it. Then, if the other Lead seat is not itself showing an error, the
# heartbeat names that seat acting Lead. The choice is kept in heartbeat-<room>.json, so it
# holds until that seat is out in turn. Read-only checks use `band room messages` as the owner.
param(
  [Parameter(Mandatory)][string]$Room,
  # Handle of the bot seat, for example <your-band-handle>/watchdog.
  [Parameter(Mandatory)][string]$Bot,
  [string]$Lead = '',
  [string]$LeadBackup = '',
  [int]$SilentMinutes = 40,
  # Print what it would post and change, and post nothing.
  [switch]$DryRun
)
$band = Join-Path $env:LOCALAPPDATA 'Band\band.exe'
if (-not $Lead) { $Lead = ($Bot -replace '/watchdog$', '/foreman') }
$log = Join-Path $PSScriptRoot 'heartbeat.log'
$stateFile = Join-Path $PSScriptRoot "heartbeat-$Room.json"
function Write-Log([string]$m) { '{0} {1}' -f (Get-Date -Format s), $m | Add-Content $log }
function Send-Room([string]$text) {
  if ($DryRun) { "would post: $text"; return }
  $out = & $band send --as $Bot $Room $text 2>&1
  Write-Log ('exit={0} {1}' -f $LASTEXITCODE, ($out -join ' '))
}
function ConvertTo-Utc($v) {
  if ($v -is [datetime]) { return $v.ToUniversalTime() }
  [datetime]::Parse($v, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal)
}

$acting = $Lead
if ($LeadBackup -and (Test-Path $stateFile)) { $acting = (Get-Content $stateFile -Raw | ConvertFrom-Json).acting }

# The run is over once the acting Lead has posted its final report and no person has posted
# since (a new dispatch starts the next run): stop posting, so the room log ends with the
# band's own last message.
try {
  $leadId = ((& $band chat participants --as $Bot $Room --json | Out-String | ConvertFrom-Json) |
    ForEach-Object { if ($_.PSObject.Properties['value']) { $_.value } else { $_ } } |
    Where-Object { $_.handle -eq $acting }).id
  $texts = @((& $band room messages $Room --type text --json | Out-String | ConvertFrom-Json).messages)
  $final = $texts | Where-Object { $_.sender_id -eq $leadId -and $_.content -match 'FINAL REPORT' } |
    ForEach-Object { ConvertTo-Utc $_.inserted_at } | Sort-Object -Descending | Select-Object -First 1
  $person = $texts | Where-Object { $_.sender_type -ne 'Agent' } |
    ForEach-Object { ConvertTo-Utc $_.inserted_at } | Sort-Object -Descending | Select-Object -First 1
  if ($leadId -and $final -and (-not $person -or $person -lt $final)) {
    Write-Log "run finished ($acting posted its final report); not posting"
    return
  }
} catch {
  Write-Log "final-report check failed: $($_.Exception.Message)"
}

if ($LeadBackup) {
  try {
    $ids = @{}
    $people = & $band chat participants --as $Bot $Room --json | Out-String | ConvertFrom-Json
    if ($people -isnot [array] -and $people.PSObject.Properties['value']) { $people = $people.value }
    $people | Where-Object { $_.handle } | ForEach-Object { $ids[$_.handle] = $_.id }
    $msgs = @()
    foreach ($type in 'text', 'error') {
      $msgs += @((& $band room messages $Room --type $type --json | Out-String | ConvertFrom-Json).messages)
    }
    $now = (Get-Date).ToUniversalTime()
    # Why a seat is out, or '' when it is not.
    function Get-OutReason([string]$handle) {
      $id = $ids[$handle]
      if (-not $id) { return "$handle is not in the room" }
      $last = $msgs | Where-Object { $_.sender_id -eq $id } | Sort-Object { ConvertTo-Utc $_.inserted_at } -Descending | Select-Object -First 1
      if ($last -and $last.message_type -eq 'error') { return "its last message is an error: $($last.content)" }
      $since = if ($last) { ConvertTo-Utc $last.inserted_at } else { [datetime]::MinValue }
      $pings = $msgs | Where-Object { $_.sender_id -eq $ids[$Bot] -and $_.content -like "*$id*" -and (ConvertTo-Utc $_.inserted_at) -gt $since }
      $first = $pings | ForEach-Object { ConvertTo-Utc $_.inserted_at } | Sort-Object | Select-Object -First 1
      if ($first -and ($now - $first).TotalMinutes -gt $SilentMinutes) { return "no answer to heartbeats for $([int]($now - $first).TotalMinutes) minutes" }
      ''
    }
    $reason = Get-OutReason $acting
    if ($reason) {
      $other = if ($acting -eq $Lead) { $LeadBackup } else { $Lead }
      $otherReason = Get-OutReason $other
      if (-not $otherReason -or $otherReason -like 'no answer*') {
        if (-not $DryRun) { @{ acting = $other; since = (Get-Date -Format s); replaced = $acting; reason = $reason } | ConvertTo-Json | Set-Content $stateFile; Write-Log "failover: $acting -> $other ($reason)" }
        Send-Room "@$other Takeover (automatic, from the heartbeat): @$acting is out ($reason). You are now the acting Lead. Fetch the $(($Lead -split '/')[-1]) branch from the shared remote, read the ledger and its work-item table, post in the room that you are the acting Lead, and carry on from there as your mandate says. @$acting does not lead again unless the heartbeat hands the role back to it."
        return
      }
      Write-Log "both Lead seats out: $acting ($reason); $other ($otherReason)"
    }
  } catch {
    Write-Log "failover check failed: $($_.Exception.Message)"
  }
}

Send-Room "@$acting Heartbeat (automatic, every 15 minutes; not a task or a decision). If work is open: read the ledger and the work-item table, check each open item's branch, resend the complete handoff for any item whose seat has gone quiet, and hand a seat that is out to its backup, as your mandate says. Seats come first: send one line to each seat marked out asking whether it is available, and give new items to every seat that answers before any backup. Answer in one line: what you checked and what you resent."
