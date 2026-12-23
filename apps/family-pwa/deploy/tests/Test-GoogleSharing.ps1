#Requires -Version 7.0
# Public dummy Windows tests. No Docker Engine, provider or production input.
param([string]$PythonExecutable)
$ErrorActionPreference='Stop'
$root=(Resolve-Path (Join-Path $PSScriptRoot '../../../..')).Path
$deploy=Join-Path $PSScriptRoot '..'
$tokens=$null;$parseErrors=$null
foreach($file in @('Invoke-GoogleOperator.ps1','Invoke-GoogleSharing.ps1')){
    $null=[Management.Automation.Language.Parser]::ParseFile((Join-Path $deploy $file),[ref]$tokens,[ref]$parseErrors)
    if($parseErrors.Count){throw 'PowerShell syntax error.'}
}
. (Join-Path $deploy 'Invoke-GoogleSharing.ps1')
$image='home-google-operator@sha256:'+('c'*64)
$public=Join-Path ([IO.Path]::GetTempPath()) ('home-sharing-public-'+[guid]::NewGuid().ToString('N'))
$null=[IO.Directory]::CreateDirectory($public)
Set-GoogleSharingProtection -Path $public -Directory
Assert-GoogleSharingParent $public
$policy=Join-Path $public 'security-policy.json';$managed=Join-Path $public 'calendar-managed.json'
$p1=[Text.Encoding]::UTF8.GetBytes('{"household":{},"members":[],"descriptors":[],"rules":[]}')
$p2=[Text.Encoding]::UTF8.GetBytes('{"household":{"policy_version":2},"members":[],"descriptors":[],"rules":[]}')
$p3=[Text.Encoding]::UTF8.GetBytes('{"household":{"policy_version":3},"members":[],"descriptors":[],"rules":[]}')
$m1=[Text.Encoding]::UTF8.GetBytes('{"schema_version":1,"policy_version":2,"policy_digest":"public-one","descriptor_digest":"public-one","catalog_pins":[],"catalog_identity_pins":[],"managed_rules":[],"digest":"public-one"}')
$m2=[Text.Encoding]::UTF8.GetBytes('{"schema_version":1,"policy_version":3,"policy_digest":"public-two","descriptor_digest":"public-two","catalog_pins":[],"catalog_identity_pins":[],"managed_rules":[],"digest":"public-two"}')
# These are STRUCTURAL publisher fixtures, not canonical settings authority.
[IO.File]::WriteAllBytes($policy,$p1);Set-GoogleSharingProtection -Path $policy -ReadOnly
$null=Publish-GoogleSharingPair -PolicyFile $policy -ManagedFile $managed -PolicyBytes $p2 -ManagedBytes $m1 -ExpectedPolicyHash (Get-GoogleSharingHash $p1)
if((Get-GoogleSharingHash (Read-GoogleSharingFile $policy)) -cne (Get-GoogleSharingHash $p2)){throw 'Policy publication failed'}
if((Get-GoogleSharingHash (Read-GoogleSharingFile $managed)) -cne (Get-GoogleSharingHash $m1)){throw 'Absent managed publication failed'}
$stages=@(Get-ChildItem -LiteralPath $public -Directory).Count
$null=Publish-GoogleSharingPair -PolicyFile $policy -ManagedFile $managed -PolicyBytes $p2 -ManagedBytes $m1 -ExpectedPolicyHash (Get-GoogleSharingHash $p2) -ExpectedManagedHash (Get-GoogleSharingHash $m1)
if(@(Get-ChildItem -LiteralPath $public -Directory).Count -ne $stages){throw 'Exact replay rewrote files'}
$denied=$false
try{Publish-GoogleSharingPair -PolicyFile $policy -ManagedFile $managed -PolicyBytes $p3 -ManagedBytes $m2 -ExpectedPolicyHash ('0'*64) -ExpectedManagedHash (Get-GoogleSharingHash $m1)|Out-Null}catch{$denied=$true}
if(-not $denied -or (Get-GoogleSharingHash (Read-GoogleSharingFile $policy)) -cne (Get-GoogleSharingHash $p2)){throw 'Expected-old barrier failed'}
$originalPublish=${function:Publish-GoogleSharingFile}
function Publish-GoogleSharingFile {
    param([string]$Target,[byte[]]$Bytes,[AllowNull()][string]$ExpectedHash)
    if($Target.EndsWith('calendar-managed.json')){throw 'synthetic second publication failure'}
    & $script:originalPublish @PSBoundParameters
}
$denied=$false
try{Publish-GoogleSharingPair -PolicyFile $policy -ManagedFile $managed -PolicyBytes $p3 -ManagedBytes $m2 -ExpectedPolicyHash (Get-GoogleSharingHash $p2) -ExpectedManagedHash (Get-GoogleSharingHash $m1)|Out-Null}catch{$denied=$true}
if(-not $denied -or (Get-GoogleSharingHash (Read-GoogleSharingFile $policy)) -cne (Get-GoogleSharingHash $p3) -or (Get-GoogleSharingHash (Read-GoogleSharingFile $managed)) -cne (Get-GoogleSharingHash $m1)){throw 'Partial pair was hidden or rolled back'}
$linked=Join-Path $public 'public-linked.json';[IO.File]::WriteAllBytes($linked,$p1);Set-GoogleSharingProtection $linked
$null=New-Item -ItemType HardLink -Path (Join-Path $public 'public-link-copy.json') -Value $linked
$denied=$false;try{Read-GoogleSharingFile $linked|Out-Null}catch{$denied=$true};if(-not $denied){throw 'Hardlink accepted'}
$script:rows=@{};$script:roles=@('app','ingress-proxy','delivery-reconciler','email-worker','tailscale','email-egress-proxy')
for($i=0;$i -lt $script:roles.Count;$i++){
 $role=$script:roles[$i];$id=('{0:x64}' -f ($i+1));$mounts=@()
 if($role -cin @('app','ingress-proxy','delivery-reconciler')){$mounts+=@{type='bind';name='';source=$policy;target='/security/policy.json';rw=$false}}
 $map=if($role -ceq 'app'){@{'/data'='home-family-pwa_family_pwa_data';'/security'='home-family-pwa_family_security_data';'/delivery'='home-family-pwa_family_delivery_data';'/activation'='home-family-pwa_family_restore_activation'}}elseif($role -ceq 'delivery-reconciler'){@{'/security'='home-family-pwa_family_security_data';'/delivery'='home-family-pwa_family_delivery_data';'/activation'='home-family-pwa_family_restore_activation'}}elseif($role -ceq 'email-worker'){@{'/security'='home-family-pwa_family_delivery_data';'/activation'='home-family-pwa_family_restore_activation'}}else{@{}}
 foreach($target in $map.Keys){$mounts+=@{type='volume';name=$map[$target];source=('/volumes/'+$map[$target]);target=$target;rw=($target -cne '/activation')}}
 if($role -cin @('tailscale','email-egress-proxy')){$mounts+=@{type='tmpfs';name='';source='';target='/tmp';rw=$true}}
 $script:rows[$id]=@{id=$id;image=('sha256:'+('a'*64));state=$(if($role -cin @('tailscale','email-egress-proxy')){'running'}else{'exited'});project='home-family-pwa';service=$role;mounts=$mounts}
}
function Get-GoogleDockerMetadata {
 param([string]$Executable,[string[]]$Arguments)
 if($Arguments[0] -ceq 'volume'){return '/volumes/home-source-reads'}
 if($Arguments[0] -ceq 'inspect'){return ($script:rows[$Arguments[-1]]|ConvertTo-Json -Depth 10 -Compress)}
 if($Arguments -contains '--all'){return (($script:rows.Values|Where-Object project -CEQ 'home-family-pwa'|ForEach-Object id)-join "`n")}
 return (($script:rows.Values|Where-Object state -CEQ 'running'|ForEach-Object id)-join "`n")
}
$null=Assert-GoogleFamilyStopped -Executable 'public-fake-docker' -PolicyFile $policy
$appId=('{0:x64}' -f 1);$script:rows[$appId].state='running';$denied=$false
try{Assert-GoogleFamilyStopped -Executable 'public-fake-docker' -PolicyFile $policy|Out-Null}catch{$denied=$true};if(-not $denied){throw 'Running app accepted'}
$script:rows[$appId].state='exited'
$writerId='f'*64;$script:rows[$writerId]=@{id=$writerId;image=('sha256:'+('b'*64));state='running';project='unrelated';service='other';mounts=@(@{type='volume';name='home-family-pwa_family_security_data';source='/volumes/home-family-pwa_family_security_data';target='/x';rw=$true})}
$denied=$false;try{Assert-GoogleFamilyStopped -Executable 'public-fake-docker' -PolicyFile $policy|Out-Null}catch{$denied=$true};if(-not $denied){throw 'Other RW writer accepted'}
$script:rows[$writerId].mounts=@(@{type='bind';name='';source='/volumes';target='/x';rw=$true})
$denied=$false;try{Assert-GoogleFamilyStopped -Executable 'public-fake-docker' -PolicyFile $policy|Out-Null}catch{$denied=$true};if(-not $denied){throw 'Overlapping parent bind writer accepted'}
$exchange=Join-Path $public 'exchange';$null=[IO.Directory]::CreateDirectory($exchange);Set-GoogleSharingProtection -Path $exchange -Directory
$apply=Get-GoogleOperatorPlan -Command apply-sharing -Image $image -PolicyFile $policy -ManagedFile $managed -ExchangeDirectory $exchange
if($apply.Interactive -or $apply.Arguments -contains '--publish' -or $apply.Arguments -cnotcontains 'none' -or $apply.Arguments -cnotcontains 'type=volume,source=home-google-operator-key,target=/operator-key,readonly'){throw 'Apply isolation wrong'}
if($apply.Arguments -cnotcontains "type=bind,source=$exchange,target=/operator-exchange"){throw 'Apply exchange missing'}
$reconnect=Get-GoogleOperatorPlan -Command reconnect -Image $image
if(-not $reconnect.Interactive -or $reconnect.Arguments -cnotcontains '127.0.0.1:8765:8765'){throw 'Reconnect private console shape wrong'}
if (-not $PythonExecutable) { $PythonExecutable = Join-Path $deploy '../backend/.venv/Scripts/python.exe' }
$python=(Resolve-Path -LiteralPath $PythonExecutable).Path
$resources=Join-Path $public 'public-docker/resources'
$null=[IO.Directory]::CreateDirectory((Join-Path $resources 'bin'))
$null=[IO.Directory]::CreateDirectory((Join-Path $resources 'cli-plugins'))
$fakeDocker=Join-Path $resources 'bin/docker.exe';$script:pluginPath=Join-Path $resources 'cli-plugins/docker-compose.exe'
[IO.File]::WriteAllText($fakeDocker,'public executable metadata fixture');[IO.File]::WriteAllText($script:pluginPath,'public plugin metadata fixture')
$pluginDirectory=Get-GoogleComposePluginDirectory $fakeDocker
if($pluginDirectory -cne (Split-Path $script:pluginPath)){throw 'Sibling plugin directory not derived exactly'}
$configDir=Join-Path $public 'public-docker-config';$null=[IO.Directory]::CreateDirectory($configDir)
$configFile=New-GoogleComposeConfiguration -Executable $fakeDocker -Directory $configDir
$config=[IO.File]::ReadAllText($configFile)|ConvertFrom-Json -AsHashtable
if($config.Count -ne 1 -or -not $config.ContainsKey('cliPluginsExtraDirs') -or $config.cliPluginsExtraDirs.Count -ne 1 -or $config.cliPluginsExtraDirs[0] -cne $pluginDirectory){throw 'Generated config inherited or broadened Docker settings'}
[IO.File]::Move($script:pluginPath,$script:pluginPath+'.missing')
$denied=$false;try{Get-GoogleComposePluginDirectory $fakeDocker|Out-Null}catch{$denied=$true};if(-not $denied){throw 'Missing plugin accepted'}
[IO.File]::Move($script:pluginPath+'.missing',$script:pluginPath)
function Get-Item {
 param([string]$LiteralPath,[switch]$Force)
 $item=Microsoft.PowerShell.Management\Get-Item @PSBoundParameters
 if($LiteralPath -ceq $script:pluginPath){
  return [pscustomobject]@{PSIsContainer=$false;Name=$(if($script:pluginFault -ceq 'mismatch'){'unexpected.exe'}else{$item.Name});FullName=$item.FullName;Length=$item.Length;Attributes=$(if($script:pluginFault -ceq 'reparse'){[IO.FileAttributes]::ReparsePoint}else{$item.Attributes});Directory=$item.Directory;Parent=$item.Directory}
 }
 return $item
}
foreach($script:pluginFault in @('reparse','mismatch')){
 $denied=$false;try{Get-GoogleComposePluginDirectory $fakeDocker|Out-Null}catch{$denied=$true};if(-not $denied){throw 'Untrusted plugin metadata accepted'}
}
Remove-Item Function:Get-Item
$originalComposeDirectory=${function:Get-GoogleComposePluginDirectory}
function Get-GoogleComposePluginDirectory {param([string]$Executable) return $script:testPluginDirectory}
$script:testPluginDirectory=$pluginDirectory
try {
 $program='import json,os,sys; p=os.environ["DOCKER_CONFIG"]; c=json.load(open(os.path.join(p,"config.json"))); assert set(c)=={"cliPluginsExtraDirs"}; assert c["cliPluginsExtraDirs"]==[sys.argv[1]]; assert not any(k in os.environ for k in ("DOCKER_HOST","DOCKER_CONTEXT","HTTP_PROXY","HTTPS_PROXY","OPENAI_API_KEY")); print("sharing_exported_NOT_restarted")'
 $reply=Invoke-GoogleOperatorDocker -Executable $python -Arguments @('-I','-c',$program,$pluginDirectory,'compose') -Refresh -ExpectedStatus sharing_exported_NOT_restarted
 if($reply.ExitCode -ne 0 -or $reply.Output -cne 'sharing_exported_NOT_restarted'){throw 'Actual fake-child config/environment emission failed'}
} finally {Set-Item Function:Get-GoogleComposePluginDirectory $originalComposeDirectory}
$statuses=@('access_published_activation_not_verified','expired_effect_reconciled_new_attempt_required','expired_unpublished_reservation_burned_new_attempt_required')
foreach($status in $statuses){
 $reply=Invoke-GoogleOperatorDocker -Executable $python -Arguments @('-I','-c',('print("'+$status+'")')) -Refresh
 if($reply.ExitCode -ne 0 -or $reply.Output -cne $status){throw 'Neutral fixed outcome lost or misstated'}
}
$reply=Invoke-GoogleOperatorDocker -Executable $python -Arguments @('-I','-c','print("sharing_exported_NOT_restarted")') -Refresh -ExpectedStatus sharing_exported_NOT_restarted
if($reply.ExitCode -ne 0 -or $reply.Output -cne 'sharing_exported_NOT_restarted'){throw 'Apply success filter failed'}
$reply=Invoke-GoogleOperatorDocker -Executable $python -Arguments @('-I','-c','print("expired_effect_reconciled_new_attempt_required")') -Refresh -ExpectedStatus sharing_exported_NOT_restarted
if($reply.ExitCode -eq 0){throw 'Refresh neutral accepted as apply success'}
$reply=Invoke-GoogleOperatorDocker -Executable $python -Arguments @('-I','-c','import sys;print("sharing_exported_NOT_restarted");sys.stderr.write("PUBLIC_CHILD_ONLY_UNEXPECTED")') -Refresh -ExpectedStatus sharing_exported_NOT_restarted
if($reply.ExitCode -eq 0 -or $reply.Output.Contains('PUBLIC_CHILD_ONLY_UNEXPECTED')){throw 'Unexpected raw stderr retained in public result'}
$script:RealProcessInvoker=${function:Invoke-GoogleOperatorDocker}
$script:rows.Remove($writerId)
$script:runs=0
function Invoke-GoogleOperatorDocker {
 param([string]$Executable,[string[]]$Arguments,[switch]$Interactive,[switch]$Refresh,[string]$ExpectedStatus,[switch]$Backup,[string]$SourceAppImage,[string]$SourceIngressImage,[string]$TaskBoard,[string]$TaskImage)
 if($Arguments[2] -ceq 'image'){return [pscustomobject]@{ExitCode=0;Output=('sha256:'+('d'*64))}}
 if($Arguments[2] -ceq 'volume'){
  if($Arguments[3] -ceq 'ls'){$filter=$Arguments[[Array]::IndexOf($Arguments,'--filter')+1];return [pscustomobject]@{ExitCode=0;Output=(($filter -replace '^name=\^','') -replace '\$$','')}}
  $volume=$Arguments[-1];$role=switch($volume){'home-google-operator-private'{'private'}'home-google-operator-key'{'key'}'home-source-reads'{'sources'}default{throw 'Unexpected volume'}}
  return [pscustomobject]@{ExitCode=0;Output=(@{name=$volume;driver='local';options=$null;labels=@{'home.mcp.operator.namespace'='home-google-operator-v1';'home.mcp.operator.role'=$role}}|ConvertTo-Json -Compress)}
 }
 if($Arguments[2] -ceq 'run'){$script:runs++;return [pscustomobject]@{ExitCode=0;Output='sharing_exported_NOT_restarted'}}
 throw 'Unexpected fake Engine operation'
}
$script:rows[$appId].state='running';$denied=$false
try{Invoke-GoogleOperator -Command apply-sharing -Image $image -PolicyFile $policy -ManagedFile $managed -ExchangeDirectory $exchange -Execute|Out-Null}catch{$denied=$true}
if(-not $denied -or $script:runs -ne 0){throw 'Actual launcher dispatched before stopped-state proof'}
$script:rows[$appId].state='exited'
$preview=Invoke-GoogleOperator -Command apply-sharing -Image $image -PolicyFile $policy -ManagedFile $managed -ExchangeDirectory $exchange
if($preview.Command -cne 'apply-sharing' -or $script:runs -ne 0){throw 'Default operator call was not a pure preview'}
foreach($bad in @('{"household":{},"household":{},"members":[],"descriptors":[],"rules":[]}', '{"household":{},"members":[],"descriptors":[],"rules":[],"access_token":"PUBLIC_NOT_A_SECRET"}')){
 $denied=$false;try{Assert-GoogleSharingJson -Bytes ([Text.Encoding]::UTF8.GetBytes($bad)) -Kind policy}catch{$denied=$true};if(-not $denied){throw 'Open or duplicate export JSON accepted'}
}
[pscustomobject]@{publisher='PASS';expected_old='PASS';absent_managed='PASS';idempotent='PASS';partial_no_rollback='PASS';native_single_link='PASS';closed_duplicate_json='PASS';fake_stopped_barrier='PASS';fake_unknown_rw_and_parent_overlap='PASS';default_preview_zero_engine='PASS';apply_reconnect_plans='PASS';fixed_status_process_cases=6;engine_calls=0;cohort='native_primitives_and_wire';limits='Actual Windows public dummy file/DACL/fsync/replace and stdlib child filtering; Engine metadata is fake. JSON fixtures structural only, no canonical settings authority. This first cohort covers primitives; same-function fake workflow evidence follows.'}|ConvertTo-Json -Compress

Set-Item Function:Publish-GoogleSharingFile $originalPublish

$script:flowBaseRows=@{};foreach($id in $script:rows.Keys){$script:flowBaseRows[$id]=($script:rows[$id]|ConvertTo-Json -Depth 12 -Compress|ConvertFrom-Json -AsHashtable)}
$script:events=[Collections.Generic.List[string]]::new();$script:fail='';$script:checkCount=0
$script:newApp='home-family-new@sha256:'+('1'*64);$script:newIngress='home-ingress-new@sha256:'+('2'*64);$script:newOperator='home-operator-new@sha256:'+('3'*64)
$script:nextPolicy=[Text.Encoding]::UTF8.GetBytes('{"household":{"policy_version":4},"members":[],"descriptors":[],"rules":[]}')
$script:nextManaged=$m2
function Get-GoogleSharingDeploymentLayout { [pscustomobject]@{Root=$deploy;Policy=$script:flowPolicy} }
function Reset-SharingFlow {
 param([string]$Failure)
 $script:fail=$Failure;$script:events.Clear();$script:checkCount=0;$script:policyExecs=0
 $script:flowDir=Join-Path $public ('flow-'+[guid]::NewGuid().ToString('N'));$null=[IO.Directory]::CreateDirectory($script:flowDir);Set-GoogleSharingProtection -Path $script:flowDir -Directory
 $script:flowPolicy=Join-Path $script:flowDir 'security-policy.json';$script:flowManaged=Join-Path $script:flowDir 'calendar-managed.json';$script:flowEnv=Join-Path $script:flowDir 'public.env'
 foreach($file in @($script:flowPolicy,$script:flowManaged,$script:flowEnv)){[IO.File]::WriteAllBytes($file,$p1);Set-GoogleSharingProtection -Path $file -ReadOnly}
 Set-GoogleSharingProtection $script:flowManaged;[IO.File]::WriteAllBytes($script:flowManaged,$m1);Set-GoogleSharingProtection -Path $script:flowManaged -ReadOnly
 $script:rows=@{}
 foreach($id in $script:flowBaseRows.Keys){
  $row=$script:flowBaseRows[$id]|ConvertTo-Json -Depth 12 -Compress|ConvertFrom-Json -AsHashtable;$row.state='running';$row.networks=if($row.service -ceq 'app'){@('home-family-pwa_app-private','home-family-pwa_app-egress')}else{@()}
  foreach($mount in $row.mounts){if($mount.target -ceq '/security/policy.json'){$mount.source=$script:flowPolicy}}
  $script:rows[$id]=$row
 }
 $script:marker=[Text.Encoding]::UTF8.GetBytes((@{generation=('9'*32);files=@{family_pwa=@{};canonical_security=@{};email_delivery=@{}};authentication=@{context_hmac_sha256='public-dummy';delivery_hmac_sha256='public-dummy'}}|ConvertTo-Json -Depth 5 -Compress))
}
function Get-GoogleDockerMetadata {
 param([string]$Executable,[string[]]$Arguments)
 if($Arguments[0] -ceq 'image'){return ('sha256:'+($Arguments[-1] -split '@sha256:')[1])}
 if($Arguments[0] -ceq 'network'){
  $rendered=$Arguments[3] -replace '\{\{json [^}]+\}\}', 'false'
  $null=$rendered|ConvertFrom-Json
  return (@{internal=($script:fail -ceq 'internal');project='home-family-pwa';network='app-egress'}|ConvertTo-Json -Compress)}
 if($Arguments[0] -ceq 'volume'){
  if($Arguments -contains '{{.Mountpoint}}'){return '/volumes/home-source-reads'}
  $name=$Arguments[-1];$role=switch($name){'home-google-operator-private'{'private'}'home-google-operator-key'{'key'}'home-source-reads'{'sources'}}
  return (@{name=$name;driver='local';options=$null;labels=@{'home.mcp.operator.namespace'='home-google-operator-v1';'home.mcp.operator.role'=$role}}|ConvertTo-Json -Compress)
 }
 if($Arguments[0] -ceq 'ps'){
  $values=$script:rows.Values;if($Arguments -notcontains '--all'){$values=@($values|Where-Object state -CEQ 'running')}
  if($Arguments -contains '--filter'){$values=@($values|Where-Object project -CEQ 'home-family-pwa')}
  return (($values|ForEach-Object id)-join "`n")
 }
 if($Arguments[0] -ceq 'inspect'){
  if($Arguments[2] -like '*HOME_MCP_TRELLO_BOARD_SHORT_LINK*'){return 'a'*24}
  if($Arguments[2] -ceq '{{json .State.Health.Status}}'){if($script:fail -ceq 'health'){throw 'synthetic health metadata failure'};return '"healthy"'}
  return ($script:rows[$Arguments[-1]]|ConvertTo-Json -Depth 12 -Compress)
 }
 if($Arguments[0] -ceq 'cp'){[IO.File]::WriteAllBytes($Arguments[-1],$script:marker);return ''}
 if($Arguments[0] -ceq 'exec'){$script:policyExecs++;return (Get-GoogleSharingHash (Read-GoogleSharingFile $script:flowPolicy))}
 if($Arguments[0] -ceq 'stop'){$row=$script:rows[$Arguments[-1]];$script:events.Add('stop-'+$row.service);$row.state='exited';return $row.id}
 if($Arguments[0] -ceq 'start'){$row=$script:rows[$Arguments[-1]];$script:events.Add('start-worker');$row.state='running';return $row.id}
 throw 'Unexpected fake metadata operation'
}
function Invoke-GoogleOperatorDocker {
 param([string]$Executable,[string[]]$Arguments,[switch]$Interactive,[switch]$Refresh,[string]$ExpectedStatus,[switch]$Backup,[string]$SourceAppImage,[string]$SourceIngressImage,[string]$TaskBoard,[string]$TaskImage)
 if($Executable.EndsWith('icacls.exe',[StringComparison]::OrdinalIgnoreCase)){return (& $script:RealProcessInvoker @PSBoundParameters)}
 if($Arguments[2] -ceq 'image'){return [pscustomobject]@{ExitCode=0;Output=('sha256:'+('3'*64))}}
 if($Arguments[2] -ceq 'volume'){
  if($Arguments[3] -ceq 'ls'){$filter=$Arguments[[Array]::IndexOf($Arguments,'--filter')+1];return [pscustomobject]@{ExitCode=0;Output=(($filter -replace '^name=\^','') -replace '\$$','')}}
  return [pscustomobject]@{ExitCode=0;Output=(Get-GoogleDockerMetadata -Executable $Executable -Arguments @('volume','inspect','--format','profile',$Arguments[-1]))}
 }
 if($Arguments[2] -ceq 'compose'){
  if($TaskBoard -cne ('a'*24) -or $TaskImage -cnotmatch '^sha256:[0-9a-f]{64}$'){throw 'Missing task bindings'}
  $files=@($Arguments|Where-Object {$_ -like '*compose.*yaml'}|ForEach-Object {Split-Path $_ -Leaf})
  if(($files[0..4] -join ',') -cne 'compose.login.yaml,compose.chat-readonly.yaml,compose.delivery.yaml,compose.delivery-auto.yaml,compose.tasks.yaml'){throw 'Unexpected base deployment'}
  $file=@($Arguments|Where-Object {$_ -like '*images.yaml'})[0];$run=[IO.Path]::GetDirectoryName($file)
  if($Arguments -contains 'up'){
   $script:events.Add('recreate');if($script:events -notcontains 'init'){throw 'Recreated before real init step'}
   foreach($role in @('app','ingress-proxy','delivery-reconciler')){
    $old=@($script:rows.Values|Where-Object service -CEQ $role)[0];$script:rows.Remove($old.id);$new=$old|ConvertTo-Json -Depth 12 -Compress|ConvertFrom-Json -AsHashtable
    $number=switch($role){app{101}'ingress-proxy'{102}'delivery-reconciler'{103}};$new.id=('{0:x64}' -f $number);$new.image='sha256:'+$(if($role -ceq 'ingress-proxy'){'2'*64}else{'1'*64});$new.state='running'
    if($role -ceq 'app'){
     $new.mounts+=@{type='volume';name='home-source-reads';source='/volumes/home-source-reads';target='/source-read';rw=$false}
     foreach($mount in $new.mounts){if($mount.target -ceq '/security/policy.json'){
      if($script:fail -ceq 'bind-source'){$mount.source='C:\public-synthetic\different-policy-copy.json'}
      if($script:fail -ceq 'bind-rw'){$mount.rw=$true}
     }}
    }
    $script:rows[$new.id]=$new
   }
   return [pscustomobject]@{ExitCode=0;Output=''}
  }
  $operation=$Arguments[-1]
  if($operation -ceq 'source-read-check'){$script:checkCount++;$script:events.Add('check');return [pscustomobject]@{ExitCode=$(if(($script:fail -ceq 'check' -and $script:checkCount -eq 1) -or ($script:fail -ceq 'second-check' -and $script:checkCount -eq 2)){1}else{0});Output='source_stores_checked_NOT_ready'}}
  if($operation -ceq 'backup'){
   $script:events.Add('backup');if($script:fail -ceq 'backup'){return [pscustomobject]@{ExitCode=1;Output='signed_backup_needs_attention'}}
   $name='recovery-20261213T172000000000Z';$folder=Join-Path $run ('backups/'+$name);$null=[IO.Directory]::CreateDirectory($folder);[IO.File]::WriteAllText((Join-Path $folder 'manifest.hmac'),'PUBLIC_DUMMY_NOT_A_SIGNATURE')
   return [pscustomobject]@{ExitCode=0;Output=$name}
  }
  if($operation -ceq 'source-read-init'){$script:events.Add('init');return [pscustomobject]@{ExitCode=$(if($script:fail -ceq 'init'){1}else{0});Output='source_runtime_initialized_NOT_ready'}}
 }
 if($Arguments[2] -ceq 'run' -and $Arguments[-1] -ceq 'apply-sharing'){
  $script:events.Add('export');if($script:fail -ceq 'export'){return [pscustomobject]@{ExitCode=1;Output='operator_needs_attention'}}
  $mount=@($Arguments|Where-Object {$_ -like 'type=bind,*target=/operator-exchange'})[0];$dir=$mount.Substring('type=bind,source='.Length);$dir=$dir.Substring(0,$dir.Length-',target=/operator-exchange'.Length)
  foreach($pair in @(@('candidate-policy.json',$script:nextPolicy),@('candidate-managed.json',$script:nextManaged))){$path=Join-Path $dir $pair[0];[IO.File]::WriteAllBytes($path,$pair[1])}
  return [pscustomobject]@{ExitCode=0;Output='sharing_exported_NOT_restarted'}
 }
 throw 'Unexpected fake executor operation'
}
$preview=Invoke-GoogleSharing
$explicitPreview=Invoke-GoogleSharing -Preview -Execute
if($explicitPreview.Executes){throw 'Preview did not override Execute'}
if($preview.Executes -or $script:events.Count){throw 'Default workflow executed an effect'}
$unknown=$false;try{Invoke-GoogleSharing -UnrecognizedFlag}catch{$unknown=$true};if(-not $unknown){throw 'Unknown flag accepted'}
$outcomes=@{}
function Publish-GoogleSharingFile {
 param([string]$Target,[byte[]]$Bytes,[AllowNull()][string]$ExpectedHash)
 if($script:fail -ceq 'partial' -and $Target.EndsWith('calendar-managed.json')){throw 'synthetic second file failure'}
 & $script:originalPublish @PSBoundParameters
}
foreach($failure in @('bind-source','bind-rw','check','internal','second-check','backup','export','partial','init','health','')){
 Reset-SharingFlow $failure
 $arguments=@{AppImage=$script:newApp;IngressImage=$script:newIngress;OperatorImage=$script:newOperator;EnvFile=$script:flowEnv;PolicyFile=$script:flowPolicy;ManagedFile=$script:flowManaged;WorkDirectory=$script:flowDir;Execute=$true}
 $flowFailed=$false;try{$status=Invoke-GoogleSharing @arguments}catch{$flowFailed=$true;$script:lastFlowError=$_}
 if($failure){
  if(-not $flowFailed){throw ('Failure path succeeded: '+$failure)}
  if($failure -cin @('check','internal')){if(@($script:events|Where-Object {$_ -like 'stop-*'}).Count){throw 'Failed preflight stopped services'}}
  else{if(@($script:rows.Values|Where-Object {$_.service -cin @('app','ingress-proxy','delivery-reconciler','email-worker') -and $_.state -ne 'exited'}).Count){throw 'Failed workflow left a writer running'}}
  if($failure -cin @('second-check','backup') -and $script:events -contains 'export'){throw 'Export happened after failed safety gate'}
  if($failure -ceq 'init' -and $script:events -contains 'recreate'){throw 'Recreated after failed init'}
  if($failure -cin @('bind-source','bind-rw')){
   if($script:policyExecs -ne 0){throw 'Bad binding reached content-only verification'}
   foreach($role in @('app','ingress-proxy','delivery-reconciler')){
    $row=@($script:rows.Values|Where-Object service -CEQ $role)[0]
    if($row.state -cne 'exited' -or [Convert]::ToInt32($row.id,16) -lt 100){throw 'Binding failure cleanup did not target fresh recreated identities'}
   }
  }
  if($failure -ceq 'partial'){
   if($script:events -contains 'init' -or (Get-GoogleSharingHash (Read-GoogleSharingFile $script:flowPolicy)) -cne (Get-GoogleSharingHash $script:nextPolicy) -or (Get-GoogleSharingHash (Read-GoogleSharingFile $script:flowManaged)) -cne (Get-GoogleSharingHash $m1)){throw 'Partial pair did not stay stopped without rollback'}
  }
 }else{
  if($flowFailed){throw $script:lastFlowError}
  if($status -cne 'sharing_services_healthy_sign_in_again_Google_unverified'){throw 'Incorrect final safe status'}
  $expected=@('check','stop-ingress-proxy','stop-app','stop-delivery-reconciler','stop-email-worker','check','backup','export','init','recreate','start-worker')
  if(($script:events -join ',') -cne ($expected -join ',')){throw 'Actual workflow order changed'}
 }
 $outcomes[$(if($failure){$failure}else{'success'})]=@($script:events)
}
[pscustomobject]@{workflow_cases=$outcomes;default_zero_engine='PASS';unknown_flag='PASS';same_production_functions='PASS';actual_engine_calls=0;limits='Explicit Execute ONLY under fake Docker boundary/public TEMP DACLs; checker/Root/backup cryptographic effects are declared doubles, not real signed/Root/native-container proof.'}|ConvertTo-Json -Depth 6 -Compress
