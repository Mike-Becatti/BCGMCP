[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'save-enrollment-key.ps1')

# Process-local mocks: never read or write the real Windows clipboard.
$script:reads = 0
$script:clears = 0
$script:clipboard = 'tskey-auth-PUBLIC-synthetic-current-fixture-00000000'
function Get-Clipboard { param([switch]$Raw) $script:reads++; return $script:clipboard }
function Set-Clipboard { param([string]$Value) if ($Value -ne '') { throw 'Only mock clipboard clearing allowed' }; $script:clears++ }
function Check([bool]$Condition, [string]$Message) { if (-not $Condition) { throw $Message } }
$root = Join-Path ([IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))) ('data/enrollment-saver-scratch-' + [Guid]::NewGuid().ToString('N'))
$ownerSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$goodStage = ${function:Set-OpenAIStageAcl}
$goodPublish = ${function:Publish-EnrollmentKey}
function New-Case([string]$Name) {
    $case = Join-Path $root $Name
    New-Item -ItemType Directory -Path (Join-Path $case 'apps/family-pwa/config') -Force | Out-Null
    return $case
}

$case = New-Case 'success-with-stale-stage'
$config = Join-Path $case 'apps/family-pwa/config'
$legacy = Join-Path $config '.local-secret-stage'
New-Item -ItemType Directory -Path $legacy | Out-Null
$stale = Join-Path $legacy 'tailscale-auth-key'
[IO.File]::WriteAllText($stale, 'tskey-auth-PUBLIC-stale-fixture-value-000000000')
$staleHash = (Get-FileHash $stale).Hash
$acl = Get-Acl $legacy
$acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new('S-1-1-0'), 'Read', 'Allow'))
Set-Acl -LiteralPath $legacy -AclObject $acl
Save-EnrollmentKeyFromClipboard $case | Out-Null
$target = Join-Path $config 'tailscale-auth-key'
Assert-OpenAIExactAcl $target $ownerSid $false
Check ([bool]((Get-Item $target).Attributes -band [IO.FileAttributes]::ReadOnly)) 'Final file must be readonly'
Check ([IO.File]::ReadAllText($target) -eq $script:clipboard) 'Must publish current mock clipboard, never stale stage'
Check ((Get-FileHash $stale).Hash -eq $staleHash) 'Legacy staged material must remain untouched'
Check ($script:reads -eq 1 -and $script:clears -eq 1) 'Successful intake must clear mock clipboard'
$failed = $false
try { Save-EnrollmentKeyFromClipboard $case | Out-Null } catch { $failed = $true }
Check ($failed -and $script:reads -eq 1) 'Existing final target must fail before clipboard intake'

foreach ($name in @('acl-failure', 'extra-ace')) {
    $case = New-Case $name
    if ($name -eq 'acl-failure') {
        function Set-OpenAIStageAcl { param($Path, $OwnerSid) throw 'Synthetic ACL setup failure' }
    } else {
        function Set-OpenAIStageAcl {
            param($Path, $OwnerSid)
            Set-OpenAIExactAcl $Path $OwnerSid $true
            $acl = Get-Acl $Path
            $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new('S-1-1-0'), 'Read', 'Allow'))
            Set-Acl -LiteralPath $Path -AclObject $acl
        }
    }
    $before = $script:clears
    $failed = $false
    try { Save-EnrollmentKeyFromClipboard $case | Out-Null } catch { $failed = $true }
    Check ($failed -and $script:clears -eq $before + 1) 'Post-intake ACL failure must clear clipboard'
    Check (@(Get-ChildItem (Join-Path $case 'apps/family-pwa/config') -Filter tailscale-auth-key -Recurse -Force).Count -eq 0) 'ACL rejection must occur before any secret write'
}
Set-Item Function:Set-OpenAIStageAcl -Value $goodStage

$case = Join-Path $root 'junction'
New-Item -ItemType Directory -Path (Join-Path $case 'apps/family-pwa') -Force | Out-Null
$redirect = Join-Path $root 'junction-target'
New-Item -ItemType Directory -Path $redirect | Out-Null
New-Item -ItemType Junction -Path (Join-Path $case 'apps/family-pwa/config') -Target $redirect | Out-Null
$before = $script:reads
$failed = $false
try { Save-EnrollmentKeyFromClipboard $case | Out-Null } catch { $failed = $true }
Check ($failed -and $script:reads -eq $before) 'Ancestor junction must fail before clipboard read'

$case = New-Case 'publication-failure'
function Publish-EnrollmentKey { param($Source, $Target) throw 'Synthetic publication failure' }
$before = $script:clears
$failed = $false
try { Save-EnrollmentKeyFromClipboard $case | Out-Null } catch { $failed = $true }
Check ($failed -and $script:clears -eq $before + 1) 'Failure after private write must clear clipboard'
$staged = @(Get-ChildItem (Join-Path $case 'apps/family-pwa/config') -Filter tailscale-auth-key -Recurse -Force)
Check ($staged.Count -eq 1) 'Failure must retain only protected staged evidence'
Assert-OpenAIExactAcl $staged[0].FullName $ownerSid $false
$stagedHash = (Get-FileHash $staged[0].FullName).Hash
Set-Item Function:Publish-EnrollmentKey -Value $goodPublish
$script:clipboard = 'tskey-auth-PUBLIC-next-fresh-fixture-value-000000000'
Save-EnrollmentKeyFromClipboard $case | Out-Null
$target = Join-Path $case 'apps/family-pwa/config/tailscale-auth-key'
Check ([IO.File]::ReadAllText($target) -eq $script:clipboard) 'Retry must use fresh intake, never resume failed stage'
Check ((Get-FileHash $staged[0].FullName).Hash -eq $stagedHash) 'Prior failed stage must remain untouched'

$case = New-Case 'racing-final'
function Publish-EnrollmentKey {
    param($Source, $Target)
    [IO.File]::WriteAllText($Target, 'PUBLIC-concurrent-final-must-remain')
    [IO.File]::Move($Source, $Target)
}
$before = $script:clears
$failed = $false
try { Save-EnrollmentKeyFromClipboard $case | Out-Null } catch { $failed = $true }
Check ($failed -and $script:clears -eq $before + 1) 'Publication race must fail and clear clipboard'
Check ([IO.File]::ReadAllText((Join-Path $case 'apps/family-pwa/config/tailscale-auth-key')) -eq 'PUBLIC-concurrent-final-must-remain') 'Racing final must never be overwritten'
Write-Output 'PASS 8 synthetic enrollment checks: exact ACL/current intake ignoring stale stage; no overwrite; ACL failure cleanup; extra ACE denied before write; junction denied before intake; publication failure cleanup; fresh retry without staged resume; racing final preserved. Real clipboard untouched; ignored scratch retained.'
