#Requires -Version 7.0
<#
  First connection only. Preview checks metadata. No policy changes or deployment.
  Use a local private PowerShell window. Do not paste consent or credentials into chat.
#>
[CmdletBinding()]
param(
    [ValidateSet('Initialize','Connect','Review')]
    [string]$StartAt = 'Initialize',
    [switch]$RunSetup
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Invoke-GoogleSharing.ps1')
$releaseOperator = 'home-google-operator@sha256:a325631c0ebf0cede3d93b5f09a9a149fc499974b41c183f382a818856d2c993'
$releaseApp = 'home-family-calendar-candidate@sha256:cdf69df4c3ab9a34879144d1fa9c02638083c4d8373ede8f5df146a7aefbb688'
$engine = (Get-Command docker.exe -CommandType Application).Source
$services = Get-GoogleFamilyInventory -Executable $engine
$policyMount = @($services.app.mounts | Where-Object target -CEQ '/security/policy.json')
if ($policyMount.Count -ne 1) { throw 'Expected one Home policy.' }
$currentPolicy = Get-GoogleOperatorInputPath (Convert-GoogleDockerHostPath $policyMount[0].source)
$null = Assert-GoogleFamilyBindings -Roles $services -Policy $currentPolicy
foreach ($ref in $releaseApp,$releaseOperator) {
    $revision = Get-GoogleDockerMetadata -Executable $engine -Arguments @(
        'image','inspect','--format','{{index .Config.Labels "org.opencontainers.image.revision"}}',$ref)
    $expectedRevision = if ($ref -ceq $releaseOperator) {
        '061a73d0025d797896430d59a6f689ab296bbd6d'
    } else {
        '4334c344b8775d3ee93143ced7d567dd5502be9c'
    }
    if ($revision.Trim() -cne $expectedRevision) { throw 'Local calendar release image mismatch.' }
}
Write-Host 'Home policy and both local calendar images verified.'
if (-not $RunSetup) {
    Write-Host 'Preview only. Run with -RunSetup in a private PowerShell 7 console to connect and prepare a review.'
    return
}
if (-not (Test-GoogleOperatorPrivateConsole)) { throw 'Use a private terminal without redirection or transcription.' }

function Protect-SelectedDesktopClient {
    param([string]$SelectedFile)
    $client = Get-Item -LiteralPath $SelectedFile -Force -ErrorAction Stop
    if ($client -isnot [IO.FileInfo] -or $client.Extension -ine '.json' -or $client.LinkType -or
        $client.Length -lt 1 -or $client.Length -gt 32768 -or $client.FullName -notmatch '^[A-Za-z]:\\' -or
        $client.FullName -match '[,\r\n]' -or $client.FullName -ieq $currentPolicy -or
        ([IO.DriveInfo]::new($client.Directory.Root.FullName)).DriveType -ne 'Fixed') {
        throw 'Choose the newly downloaded Google Desktop OAuth client JSON on a fixed local drive.'
    }
    $part = $client
    while ($null -ne $part) {
        if ($part.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Use a local folder without links.' }
        $part = if ($part -is [IO.FileInfo]) { $part.Directory } else { $part.Parent }
    }
    try {
        return Get-GoogleOperatorInputPath $client.FullName
    } catch {
        Write-Host ('Restrict the selected Google client file to your Windows user and SYSTEM: ' + $client.FullName)
        if ((Read-Host 'Type PROTECT to restrict file permissions, or press Enter to stop') -cne 'PROTECT') {
            throw 'Stopped before changing file permissions.'
        }
        Set-GoogleSharingProtection -Path $client.FullName
        return Get-GoogleOperatorInputPath $client.FullName
    }
}

if ($StartAt -eq 'Initialize') {
    $selection = (Read-Host 'Local path of the Google Desktop client JSON (path only)').Trim().Trim('"')
    $selectedClient = Protect-SelectedDesktopClient $selection
    Write-Host 'Choose the Home account responsible for the connection.'
    Invoke-GoogleOperator -Command initialize -Image $releaseOperator -PolicyFile $currentPolicy -ClientFile $selectedClient -Execute
}
if ($StartAt -ne 'Review') {
    Write-Host 'Use the Google account that owns the shared calendar. Select only that calendar.'
    Invoke-GoogleOperator -Command connect -Image $releaseOperator -Execute
}
Write-Host 'Select the two Parents by account number. Everyone else is a Kid. Check the list before saving.'
Invoke-GoogleOperator -Command prepare-sharing -Image $releaseOperator -PolicyFile $currentPolicy -Execute
Write-Host 'Review saved locally. Calendar activation still requires a separate release. No sharing changes were applied.'
