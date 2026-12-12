[CmdletBinding()]
param(
    [switch]$SyntheticDisposableEnvironment,
    [Parameter(Mandatory=$true)][string]$OldImage,
    [Parameter(Mandatory=$true)][string]$FeatureImage,
    [Parameter(Mandatory=$true)][string]$FeatureCommit
)
$ErrorActionPreference='Stop'
if(-not $SyntheticDisposableEnvironment -or $OldImage -notmatch '^sha256:[a-f0-9]{64}$' -or $FeatureImage -notmatch '^sha256:[a-f0-9]{64}$' -or $FeatureCommit -notmatch '^[a-f0-9]{40}$'){throw 'Explicit synthetic mode and exact image/commit IDs required.'}
$docker=Join-Path $env:LOCALAPPDATA 'Programs/DockerDesktop/resources/bin/docker.exe'
$id='home-pwa-task-upgrade-'+[Guid]::NewGuid().ToString('N').Substring(0,12)
$data=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../data'))
$hashes=@{}
foreach($file in @('task_feature_maintenance.py','task_feature_drill.py','run-task-feature-drill.ps1','TASK_FEATURE_MAINTENANCE.md','../backend/tests/test_task_feature_maintenance.py','chat_maintenance.py')){$hashes[$file]=(Get-FileHash -LiteralPath (Join-Path $PSScriptRoot $file)).Hash}
function Docker([string[]]$Arguments){
    $output=& $docker --context desktop-linux @Arguments 2>&1
    if($LASTEXITCODE -ne 0){throw ($output -join "`n")}
    return ($output -join "`n")
}
foreach($image in @($OldImage,$FeatureImage)){if((Docker @('image','inspect',$image,'--format','{{.Id}}')) -ne $image){throw 'Exact image missing; no pull attempted.'}}
$label=Docker @('image','inspect',$FeatureImage,'--format','{{index .Config.Labels "org.opencontainers.image.revision"}}')
if($label -ne $FeatureCommit){throw 'Feature image does not identify the exact reviewed commit.'}
$common=@('run','--pull','never','--network','none','--read-only','--tmpfs','/tmp:size=32m,mode=1777','-e','HOME_PWA_ENV=test','-e','HOME_PWA_MAINTENANCE_APPROVED=1','-e','HOME_PWA_SYNTHETIC_TASK_FEATURE_DRILL=1','--mount',"type=bind,source=$PSScriptRoot,target=/drill,readonly")
$fingerprintCode="import sys,json;sys.path.insert(0,'/drill');from task_feature_maintenance import runtime_fingerprint;print(json.dumps(runtime_fingerprint()))"
$runtime=Docker ($common+@('--name',"$id-feature-fingerprint",'--entrypoint','python',$FeatureImage,'-c',$fingerprintCode))|ConvertFrom-Json -AsHashtable
$proof=Join-Path $data "$id-feature-runtime.json"
@{image_id=$FeatureImage;commit=$FeatureCommit;runtime_sha256=$runtime}|ConvertTo-Json -Depth 5|Set-Content -LiteralPath $proof
$volumes=@{}
foreach($name in @('data','security','delivery','activation','fixtures','scratch','backups','rehearsal','rollback')){
    $volumes[$name]="$id-$name"
    & $docker --context desktop-linux volume inspect $volumes[$name] *> $null
    if($LASTEXITCODE -eq 0){throw 'Synthetic volume collision; refusing reuse.'}
    Docker @('volume','create','--label','bcgmcp.scope=synthetic-task-feature-maintenance',$volumes[$name])|Out-Null
}
$args=$common+@('--name',"$id-prepare",'--user','0:0','-e',"HOME_PWA_DRILL_OLD_IMAGE=$OldImage",'--mount',"type=bind,source=$proof,target=/feature-runtime.json,readonly")
foreach($name in $volumes.Keys){$args+=@('--mount',"type=volume,source=$($volumes[$name]),target=/$name")}
Docker ($args+@('--entrypoint','python',$OldImage,'/drill/task_feature_drill.py','prepare'))
foreach($operation in @('capture','rehearse','rollback-check')){
    $args=$common+@('--name',"$id-$operation",'-e','HOME_MCP_SECURITY_CONTEXT_KEY_FILE=/run/secrets/context.key','-e','HOME_MCP_SECURITY_DELIVERY_KEY_FILE=/run/secrets/delivery.key')
    foreach($name in @('data','security','delivery','activation')){$args+=@('--mount',"type=volume,source=$($volumes[$name]),target=/source/$name,readonly")}
    foreach($target in @('/policy','/run/secrets')){$args+=@('--mount',"type=volume,source=$($volumes['fixtures']),target=$target,readonly")}
    foreach($name in @('scratch','backups','rehearsal','rollback')){$args+=@('--mount',"type=volume,source=$($volumes[$name]),target=/$name")}
    $image=if($operation -eq 'rehearse'){$FeatureImage}else{$OldImage}
    $script=if($operation -eq 'rollback-check'){'/drill/task_feature_drill.py'}else{'/drill/task_feature_maintenance.py'}
    Docker ($args+@('--entrypoint','python',$image,$script,$operation))
}
foreach($file in $hashes.Keys){if((Get-FileHash -LiteralPath (Join-Path $PSScriptRoot $file)).Hash -ne $hashes[$file]){throw 'Drill sources changed during execution; evidence rejected.'}}
$report=Join-Path $data "$id.json"
@{OldImage=$OldImage;FeatureImage=$FeatureImage;FeatureCommit=$FeatureCommit;SourceSHA256=$hashes;FeatureRuntimeProof=$proof;Volumes=$volumes;Network='none';PublicSyntheticFixturesOnly=$true;Retained=$true;CaptureRehearsalRollback='passed'}|ConvertTo-Json -Depth 6|Set-Content -LiteralPath $report
Write-Output "Retained synthetic task-feature drill: $report"
