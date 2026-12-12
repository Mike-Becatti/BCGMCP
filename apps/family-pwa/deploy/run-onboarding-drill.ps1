[CmdletBinding()]
param(
    [switch]$SyntheticDisposableEnvironment,
    [Parameter(Mandatory=$true)][string]$OldImage,
    [Parameter(Mandatory=$true)][string]$BaselineImage
)
$ErrorActionPreference = 'Stop'
if (-not $SyntheticDisposableEnvironment -or $OldImage -notmatch '^sha256:[a-f0-9]{64}$' -or $BaselineImage -notmatch '^sha256:[a-f0-9]{64}$') { throw 'Exact image IDs and explicit synthetic mode required.' }
$docker = Join-Path $env:LOCALAPPDATA 'Programs/DockerDesktop/resources/bin/docker.exe'
$id = 'home-pwa-onboard-' + [Guid]::NewGuid().ToString('N').Substring(0,12)
$hashes = @{}
foreach ($file in @('onboarding_maintenance.py','onboarding_drill.py','chat_maintenance.py','run-onboarding-drill.ps1')) { $hashes[$file] = (Get-FileHash -LiteralPath (Join-Path $PSScriptRoot $file) -Algorithm SHA256).Hash }
function Docker([string[]]$Arguments) {
    $output = & $docker --context desktop-linux @Arguments 2>&1
    if ($LASTEXITCODE -ne 0) { throw ($output -join "`n") }
    return ($output -join "`n")
}
foreach ($image in @($OldImage,$BaselineImage)) {
    if ((Docker @('image','inspect',$image,'--format','{{.Id}}')) -ne $image) { throw 'Exact image unavailable; no pull attempted.' }
}
$volumes = @{}
foreach ($name in @('data','security','delivery','activation','fixtures','scratch','backups','rehearsal')) {
    $volumes[$name] = "$id-$name"
    Docker @('volume','create','--label','bcgmcp.scope=synthetic-onboarding',$volumes[$name]) | Out-Null
}
$common = @('run','--pull','never','--network','none','--read-only','--tmpfs','/tmp:size=32m,mode=1777','-e','HOME_PWA_ENV=test','-e','HOME_PWA_MAINTENANCE_APPROVED=1','--mount',"type=bind,source=$PSScriptRoot,target=/drill,readonly")
$args = $common + @('--name',"$id-prepare",'--user','0:0','-e','HOME_PWA_SYNTHETIC_ONBOARDING=1')
foreach ($name in $volumes.Keys) { $args += @('--mount',"type=volume,source=$($volumes[$name]),target=/$name") }
Docker ($args + @('--entrypoint','python',$BaselineImage,'/drill/onboarding_drill.py'))
foreach ($operation in @('capture','rehearse')) {
    $args = $common + @('--name',"$id-$operation",'-e','HOME_MCP_SECURITY_CONTEXT_KEY_FILE=/run/secrets/context.key','-e','HOME_MCP_SECURITY_DELIVERY_KEY_FILE=/run/secrets/delivery.key')
    foreach ($name in @('data','security','delivery','activation')) { $args += @('--mount',"type=volume,source=$($volumes[$name]),target=/source/$name,readonly") }
    foreach ($target in @('/policy','/run/secrets')) { $args += @('--mount',"type=volume,source=$($volumes['fixtures']),target=$target,readonly") }
    foreach ($name in @('scratch','backups','rehearsal')) { $args += @('--mount',"type=volume,source=$($volumes[$name]),target=/$name") }
    $image = if ($operation -eq 'capture') {$OldImage} else {$BaselineImage}
    Docker ($args + @('--entrypoint','python',$image,'/drill/onboarding_maintenance.py',$operation))
}
$report = Join-Path (Join-Path $PSScriptRoot '../data') "$id.json"
foreach ($file in $hashes.Keys) { if ((Get-FileHash -LiteralPath (Join-Path $PSScriptRoot $file) -Algorithm SHA256).Hash -ne $hashes[$file]) { throw 'Drill source changed during execution; evidence rejected.' } }
[pscustomobject]@{OldImage=$OldImage;BaselineImage=$BaselineImage;Volumes=$volumes;SourceSHA256=$hashes;ContainersRetained=$true;Network='none';RealSecrets=$false;CaptureAndRehearsal='passed'} | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $report
Write-Output "Retained synthetic evidence: $report"
