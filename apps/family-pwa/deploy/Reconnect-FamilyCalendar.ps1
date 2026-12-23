#Requires -Version 7.0
# Interactive recovery only. Never schedule this script.
[CmdletBinding()]
param([switch]$CheckOnly)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$helper=Join-Path $PSScriptRoot 'Invoke-GoogleOperator.ps1'
if((Get-FileHash -LiteralPath $helper).Hash -cne '0FA0BD3AA6AF8E94F5AA4F81D37FED1154946779CA4A39B29286B8699875F654'){throw 'Check your installed Home calendar operator.'}
. $helper
$operator='home-google-operator@sha256:5b0b33d1e29a2f7319a5115d9807ac4aecf1a5f7ad9bafece034999214790624'
$pending=Join-Path $PSScriptRoot 'refresh.pending'
if(-not (Test-Path -LiteralPath $pending -PathType Leaf)){throw 'No pending renewal. Check Home Calendar before requesting consent.'}
$marker=Get-Item -LiteralPath $pending -Force
if($marker.LinkType -or $marker.Length -gt 2){throw 'Unexpected renewal marker.'}
$task=Get-ScheduledTask -TaskName 'BCG Home Calendar Refresh'
if($task.State -ne 'Ready'){throw 'Wait for the current renewal check to finish.'}
$engine=(Get-Command docker.exe -CommandType Application).Source
$revision=Get-GoogleDockerMetadata -Executable $engine -Arguments @('image','inspect','--format','{{index .Config.Labels "org.opencontainers.image.revision"}}',$operator)
if($revision.Trim() -cne '6ff0692ba09a2d7a3152950927d6361974a3e2b4'){throw 'Check your installed Home calendar release.'}
if($CheckOnly){'Private reconnect preflight passed.';return}
if(-not (Test-GoogleOperatorPrivateConsole)){throw 'Use a private PowerShell window.'}
Write-Host 'Approve the existing calendar owner account in Google. Keep the browser link private.'
$null=Invoke-GoogleOperator -Command reconnect -Image $operator -Execute
# A successful same-account publication supersedes the pending attempt.
# Preserve the previous marker and allow the normal timer to renew the new grant.
[IO.File]::WriteAllText((Join-Path $PSScriptRoot 'last-refresh.utc'),[DateTimeOffset]::UtcNow.ToUnixTimeSeconds().ToString())
[IO.File]::Move($pending,(Join-Path $PSScriptRoot ('resolved-'+[guid]::NewGuid().ToString('N')+'.marker')))
Write-Host 'Google reconnected. Scheduled renewal is enabled. Open Home and refresh Calendar.'
