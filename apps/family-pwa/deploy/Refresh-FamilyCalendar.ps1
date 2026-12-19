#Requires -Version 7.0
# Run as the Windows user who owns the local Docker Desktop deployment.
# Return codes: 10 preflight, 20 pending/ambiguous result, 0 published or recent.
[CmdletBinding()]
param([switch]$CheckOnly)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$operator='home-google-operator@sha256:5b0b33d1e29a2f7319a5115d9807ac4aecf1a5f7ad9bafece034999214790624'
$appImage='home-family-calendar-candidate@sha256:033ae496d1257622a673bf8c7f7533067f29d7cd554b0e087a4910e6468f085c'
$pending=Join-Path $PSScriptRoot 'refresh.pending'
$published=Join-Path $PSScriptRoot 'last-refresh.utc'
try {
    $helper=Join-Path $PSScriptRoot 'Invoke-GoogleOperator.ps1'
    if((Get-FileHash -LiteralPath $helper).Hash -cne '0FA0BD3AA6AF8E94F5AA4F81D37FED1154946779CA4A39B29286B8699875F654'){exit 10}
    . $helper
    if(Test-Path -LiteralPath $pending){
        $status=[IO.File]::ReadAllText($pending)
        if($status -cmatch '^3[1-6]$'){exit ([int]$status)}
        exit 20
    }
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
} catch {
    if($_.Exception.Message -cmatch '^renewal_status_(3[1-6])$'){
        $status=$Matches[1]
        [IO.File]::WriteAllText($pending,$status)
        exit ([int]$status)
    }
    exit 20
}
