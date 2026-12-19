#Requires -Version 7.0
# Run as the Windows user who owns the local Docker Desktop deployment.
# Return codes: 10 preflight, 20 pending/ambiguous result, 0 published or recent.
[CmdletBinding()]
param([switch]$CheckOnly)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$operator='home-google-operator@sha256:a325631c0ebf0cede3d93b5f09a9a149fc499974b41c183f382a818856d2c993'
$appImage='home-family-calendar-candidate@sha256:cdf69df4c3ab9a34879144d1fa9c02638083c4d8373ede8f5df146a7aefbb688'
$pending=Join-Path $PSScriptRoot 'refresh.pending'
$published=Join-Path $PSScriptRoot 'last-refresh.utc'
try {
    $helper=Join-Path $PSScriptRoot 'Invoke-GoogleOperator.ps1'
    if((Get-FileHash -LiteralPath $helper).Hash -cne 'C359B2E510FDB095D278DF495E716786D93815622B3773F91A6D2C7B8ABA888A'){exit 10}
    . $helper
    if(Test-Path -LiteralPath $pending){exit 20}
    $engine=(Get-Command docker.exe -CommandType Application).Source
    $services=Get-GoogleFamilyInventory -Executable $engine
    $source=@($services.app.mounts|Where-Object target -CEQ '/source-read')
    $policy=@($services.app.mounts|Where-Object target -CEQ '/security/policy.json')
    if($services.app.state -cne 'running' -or $source.Count -ne 1 -or $source[0].rw -or
       $source[0].name -cne 'home-source-reads' -or $policy.Count -ne 1){exit 10}
    $null=Assert-GoogleFamilyBindings -Roles $services -Policy (Convert-GoogleDockerHostPath $policy[0].source)
    $expected=(Get-GoogleDockerMetadata -Executable $engine -Arguments @('image','inspect','--format','{{.Id}}',$appImage)).Trim()
    if($services.app.image -cne $expected){exit 10}
    if($CheckOnly){exit 0}
    $now=[DateTimeOffset]::UtcNow
    if(Test-Path -LiteralPath $published){
        $age=$now.ToUnixTimeSeconds()-[long][IO.File]::ReadAllText($published)
        if($age -ge 0 -and $age -lt 1500){exit 0}
    }
    $lock=[IO.File]::Open($pending,'CreateNew','Write','None')
    $lock.Dispose()
} catch {exit 10}
try {
    $result=Invoke-GoogleOperator -Command refresh -Image $operator -Execute
    if($result -cne 'access_published_activation_not_verified'){exit 20}
    [IO.File]::WriteAllText($published,$now.ToUnixTimeSeconds().ToString())
    [IO.File]::Delete($pending)
    exit 0
} catch {exit 20}
