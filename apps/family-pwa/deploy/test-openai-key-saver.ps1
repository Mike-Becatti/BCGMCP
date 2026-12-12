[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'save-openai-key.ps1')

# Shadow clipboard commands in this process. The real clipboard is never read.
$script:reads = 0
$script:clears = 0
function Get-Clipboard { param([switch]$Raw) $script:reads++; return 'sk-synthetic-not-a-real-project-key-0000000000' }
function Set-Clipboard { param([string]$Value) if ($Value -ne '') { throw 'Only clipboard clearing is allowed' }; $script:clears++ }
function Check([bool]$Condition, [string]$Message) { if (-not $Condition) { throw $Message } }
$root = Join-Path ([IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))) ('data/saver-scratch-' + [Guid]::NewGuid().ToString('N'))
$goodStage = ${function:Set-OpenAIStageAcl}
$ownerSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
function New-Case([string]$Name) {
    $case = Join-Path $root $Name
    New-Item -ItemType Directory -Path (Join-Path $case 'apps/family-pwa/config') -Force | Out-Null
    return $case
}

$case = New-Case 'success'
$oldStage = Join-Path $case 'apps/family-pwa/config/.local-secret-stage'
New-Item -ItemType Directory -Path $oldStage | Out-Null
$acl = Get-Acl $oldStage
$acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new('S-1-1-0'), 'Read', 'Allow'))
Set-Acl -LiteralPath $oldStage -AclObject $acl
Save-OpenAIKeyFromClipboard $case | Out-Null
$target = Join-Path $case 'apps/family-pwa/config/openai_api_key.txt'
Assert-OpenAIExactAcl $target $ownerSid $false
Check ([bool]((Get-Item $target).Attributes -band [IO.FileAttributes]::ReadOnly)) 'Target must be readonly'
Check ($script:reads -eq 1 -and $script:clears -eq 1) 'Success must clear clipboard'
Check (@(Get-ChildItem $oldStage -Force).Count -eq 0) 'Legacy stage must not be used'
$failed = $false
try { Save-OpenAIKeyFromClipboard $case | Out-Null } catch { $failed = $true }
Check ($failed -and $script:reads -eq 1) 'Existing target must fail before clipboard access'

$case = New-Case 'acl-failure'
function Set-OpenAIStageAcl { param($Path, $OwnerSid) throw 'Synthetic ACL setup failure' }
$failed = $false
try { Save-OpenAIKeyFromClipboard $case | Out-Null } catch { $failed = $true }
Check ($failed -and $script:clears -eq 2) 'ACL failure after intake must clear clipboard'
Check (@(Get-ChildItem (Join-Path $case 'apps/family-pwa/config') -Filter openai_api_key.txt -Recurse -Force).Count -eq 0) 'ACL failure must write no key'

$case = New-Case 'extra-ace'
function Set-OpenAIStageAcl {
    param($Path, $OwnerSid)
    Set-OpenAIExactAcl $Path $OwnerSid $true
    $acl = Get-Acl $Path
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new('S-1-1-0'), 'Read', 'Allow'))
    Set-Acl -LiteralPath $Path -AclObject $acl
}
$failed = $false
try { Save-OpenAIKeyFromClipboard $case | Out-Null } catch { $failed = $true }
Check ($failed -and $script:clears -eq 3) 'Unexpected explicit ACE must fail and clear clipboard'
Check (@(Get-ChildItem (Join-Path $case 'apps/family-pwa/config') -Filter openai_api_key.txt -Recurse -Force).Count -eq 0) 'Extra ACE must be rejected before File.Open'
Set-Item Function:Set-OpenAIStageAcl -Value $goodStage

$case = Join-Path $root 'reparse'
New-Item -ItemType Directory -Path (Join-Path $case 'apps/family-pwa') -Force | Out-Null
$redirect = Join-Path $root 'redirect-target'
New-Item -ItemType Directory -Path $redirect | Out-Null
New-Item -ItemType Junction -Path (Join-Path $case 'apps/family-pwa/config') -Target $redirect | Out-Null
$before = $script:reads
$failed = $false
try { Save-OpenAIKeyFromClipboard $case | Out-Null } catch { $failed = $true }
Check ($failed -and $script:reads -eq $before) 'Reparse ancestor must fail before clipboard read'
Write-Output 'PASS 5 synthetic saver cases: exact protected ACL with legacy extra ACE ignored; no overwrite; ACL failure cleanup; extra ACE rejected before write; reparse rejected before intake. Real clipboard untouched. Scratch retained under ignored data/.'
