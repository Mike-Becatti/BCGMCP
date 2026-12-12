[CmdletBinding()]
param(
    [switch]$SyntheticDisposableEnvironment,
    [Parameter(Mandatory=$true)][string]$OldImage
)
$ErrorActionPreference = 'Stop'
if (-not $SyntheticDisposableEnvironment -or $OldImage -notmatch '^sha256:[a-f0-9]{64}$') {
    throw 'Explicit synthetic environment and exact local image ID are required.'
}
$docker = Join-Path $env:LOCALAPPDATA 'Programs/DockerDesktop/resources/bin/docker.exe'
if (-not (Test-Path $docker)) { $docker = (Get-Command docker.exe -ErrorAction Stop).Source }
$drill = (Resolve-Path (Join-Path $PSScriptRoot 'old-image-backup-drill.py')).Path
$id = 'home-pwa-old-backup-' + [Guid]::NewGuid().ToString('N').Substring(0,12)
function Docker([string[]]$Arguments) {
    $output = & $docker --context desktop-linux @Arguments 2>&1
    return [pscustomobject]@{Code=$LASTEXITCODE;Text=($output -join "`n")}
}
$image = Docker @('image','inspect',$OldImage,'--format','{{.Id}}')
if ($image.Code -ne 0 -or $image.Text -ne $OldImage) { throw 'Exact retained image is unavailable locally; no pull attempted.' }
$evidence = @()
foreach ($case in @('closed-wal','committed-wal')) {
    $prefix = "$id-$case"
    $volumes = @{}
    foreach ($name in @('data','security','delivery','activation','fixtures','scratch','backups','robackups')) {
        $volumes[$name] = "$prefix-$name"
        $existing = Docker @('volume','inspect',$volumes[$name])
        if ($existing.Code -eq 0) { throw 'Synthetic volume name collision; refusing reuse.' }
        $created = Docker @('volume','create','--label','bcgmcp.scope=synthetic-old-backup',$volumes[$name])
        if ($created.Code -ne 0) { throw 'Unable to create synthetic volume.' }
    }
    $common = @('run','--network','none','--read-only','--tmpfs','/tmp:size=32m,mode=1777','-e','HOME_PWA_ENV=test','-e','HOME_PWA_SYNTHETIC_BACKUP_DRILL=1','--mount',"type=bind,source=$drill,target=/drill/rehearse.py,readonly")
    $prepare = $common + @('--name',"$prefix-prepare",'--user','0:0')
    foreach ($name in $volumes.Keys) { $prepare += @('--mount',"type=volume,source=$($volumes[$name]),target=/$name") }
    $prepare += @('--entrypoint','python',$OldImage,'/drill/rehearse.py','prepare')
    if ($case -eq 'committed-wal') { $prepare += '--with-wal' }
    $prepared = Docker $prepare
    if ($prepared.Code -ne 0) { throw "Synthetic preparation failed: $($prepared.Text)" }
    Write-Output $prepared.Text

    $readOnly = $null
    if ($case -eq 'closed-wal') {
        $args = $common + @('--name',"$prefix-readonly")
        foreach ($name in @('data','security','delivery','activation','fixtures')) { $args += @('--mount',"type=volume,source=$($volumes[$name]),target=/$name,readonly") }
        $args += @('--mount',"type=volume,source=$($volumes['robackups']),target=/backups")
        foreach ($setting in @('HOME_PWA_ACTIVATION_MARKER=/activation/current.json','HOME_PWA_DATABASE=/data/family-pwa.sqlite3','HOME_MCP_SECURITY_DATABASE=/security/security.sqlite3','HOME_MCP_SECURITY_DELIVERY_DATABASE=/delivery/delivery.sqlite3','HOME_MCP_SECURITY_CONTEXT_KEY_FILE=/fixtures/context.key','HOME_MCP_SECURITY_DELIVERY_KEY_FILE=/fixtures/delivery.key','HOME_PWA_BACKUP_HMAC_KEY_FILE=/fixtures/backup.key','HOME_PWA_BACKUP_DIR=/backups','HOME_PWA_BACKUP_RETENTION=100')) { $args += @('-e',$setting) }
        $args += @('--entrypoint','python',$OldImage,'-m','family_pwa.verified_start','backup')
        $readOnly = Docker $args
        Write-Output ([pscustomobject]@{ClosedWalReadOnlyExit=$readOnly.Code;ReadOnlyFailureRecognized=($readOnly.Text -match 'readonly|read-only|cannot be opened')}|ConvertTo-Json -Compress)
    }

    $args = $common + @('--name',"$prefix-scratch")
    foreach ($name in @('data','security','delivery','activation','fixtures')) { $args += @('--mount',"type=volume,source=$($volumes[$name]),target=/$name,readonly") }
    foreach ($name in @('scratch','backups')) { $args += @('--mount',"type=volume,source=$($volumes[$name]),target=/$name") }
    $args += @('--entrypoint','python',$OldImage,'/drill/rehearse.py','scratch-backup')
    $scratch = Docker $args
    if ($scratch.Code -ne 0) { throw "Synthetic scratch backup failed: $($scratch.Text)" }
    Write-Output $scratch.Text
    $expected = if ($case -eq 'closed-wal') {'1'} else {'2'}
    $verify = Docker ($common + @('--name',"$prefix-verify",'--mount',"type=volume,source=$($volumes['backups']),target=/backups,readonly",'--entrypoint','python',$OldImage,'/drill/rehearse.py','verify',$expected))
    if ($verify.Code -ne 0) { throw "Signed backup verification failed: $($verify.Text)" }
    Write-Output $verify.Text
    $evidence += [pscustomobject]@{Case=$case;Image=$OldImage;Preparation=$prepared.Code;ReadOnlyExit=if($readOnly){$readOnly.Code}else{$null};ScratchExit=$scratch.Code;VerifyExit=$verify.Code;Volumes=$volumes}
}
$report = Join-Path ([IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))) "data/$id.json"
$evidence | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $report
Write-Output "Retained synthetic containers/volumes and metadata evidence: $report"
