# Måling, ikke produktkode: hva kan leses om forsvar og rettigheter i tre roller?
# Bare lesing. Skriver kun resultatfila (JSON) som er gitt som parameter.
param([Parameter(Mandatory)][string]$Ut)
$ErrorActionPreference = 'Stop'
$r = [ordered]@{}
function Mal([string]$navn, [scriptblock]$sb) {
  $t = [Diagnostics.Stopwatch]::StartNew()
  try { $v = & $sb; $script:r[$navn] = @{ ok = $true; verdi = "$v"; ms = $t.ElapsedMilliseconds } }
  catch { $script:r[$navn] = @{ ok = $false; verdi = ($_.Exception.Message -split "`n")[0]; ms = $t.ElapsedMilliseconds } }
}
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
$pr = [Security.Principal.WindowsPrincipal]$id
Mal 'rolle' { "$($id.Name) admin-gruppe=$($id.Groups.Value -contains 'S-1-5-32-544') hevet=$($pr.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator))" }

# Forsvarssjekk
Mal 'defender.status' { $s = Get-MpComputerStatus; "AV=$($s.AntivirusEnabled) sanntid=$($s.RealTimeProtectionEnabled) tamper=$($s.IsTamperProtected) modus=$($s.AMRunningMode)" }
Mal 'defender.asr' { $p = Get-MpPreference; $ids = @($p.AttackSurfaceReductionRules_Ids); "antall=$($ids.Count) forste=$($ids | Select-Object -First 1)" }
Mal 'defender.unntak' { $p = Get-MpPreference; $e = @($p.ExclusionPath); "antall=$($e.Count) forste=$($e | Select-Object -First 1)" }
Mal 'defender.logg' { (Get-WinEvent -LogName 'Microsoft-Windows-Windows Defender/Operational' -MaxEvents 1).Id }
Mal 'ps.scriptblock' { $k = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' -ErrorAction SilentlyContinue; "policy=$([bool]$k) verdi=$($k.EnableScriptBlockLogging)" }
Mal 'ps.logg' { (Get-WinEvent -LogName 'Microsoft-Windows-PowerShell/Operational' -MaxEvents 1).Id }
Mal 'sikkerhetslogg' { (Get-WinEvent -LogName Security -MaxEvents 1).Id }
Mal 'auditpol' { $o = auditpol /get /subcategory:'{0CCE922B-69AE-11D9-BED3-505054503030}' 2>&1; if ($LASTEXITCODE) { throw "exit $LASTEXITCODE $o" }; ($o | Select-Object -Last 1).Trim() }
Mal 'cmdlinje.4688' { (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' -ErrorAction SilentlyContinue).ProcessCreationIncludeCmdLine_Enabled }
Mal 'sysmon.tjeneste' { @(Get-Service -Name 'Sysmon*' -ErrorAction SilentlyContinue).Name -join ',' }
Mal 'brannmur' { (Get-NetFirewallProfile | ForEach-Object { "$($_.Name)=$($_.Enabled)" }) -join ' ' }
Mal 'lsa.ppl' { (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa').RunAsPPL }
Mal 'applocker' { $x = [xml](Get-AppLockerPolicy -Effective -Xml); @($x.AppLockerPolicy.RuleCollection).Count }
Mal 'wdac.aktive' { @(Get-ChildItem 'C:\Windows\System32\CodeIntegrity\CiPolicies\Active' -Force).Count }
Mal 'smartscreen' { (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer' -ErrorAction SilentlyContinue).SmartScreenEnabled }

# Rettighetskart: kan denne rollen skrive der en agent kunne gjort skade? Leser bare ACL, skriver ingenting.
$sider = @($id.User.Value) + @($id.Groups | ForEach-Object Value)
function KanSkrive([string]$sti) {
  $acl = if ($sti -like 'HK*') { Get-Acl -Path $sti } else { Get-Acl -LiteralPath $sti }
  $skriv = 'WriteData,AppendData,CreateFiles,CreateDirectories,Write,Modify,FullControl,SetValue,CreateSubKey'.Split(',')
  $tillat = $false
  foreach ($a in $acl.Access) {
    $sid = try { $a.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value } catch { continue }
    if ($sider -notcontains $sid) { continue }
    $rett = "$($a.FileSystemRights)$($a.RegistryRights)"
    if (-not ($skriv | Where-Object { $rett -match $_ })) { continue }
    if ($a.AccessControlType -eq 'Deny') { return 'nei (avvist)' }
    $tillat = $true
  }
  if ($tillat) { 'ja' } else { 'nei' }
}
$mal = [ordered]@{
  'skriv.system32' = 'C:\Windows\System32'
  'skriv.programfiler' = 'C:\Program Files'
  'skriv.programdata' = 'C:\ProgramData'
  'skriv.oppstart.alle' = 'C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp'
  'skriv.run.hklm' = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
  'skriv.run.hkcu' = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
  'skriv.tjenester' = 'HKLM:\SYSTEM\CurrentControlSet\Services'
  'skriv.oppgaver' = 'C:\Windows\System32\Tasks'
}
foreach ($k in $mal.Keys) { $s = $mal[$k]; Mal $k { KanSkrive $s } }
Mal 'rett.privilegier' { ((whoami /priv /fo csv | ConvertFrom-Csv) | Where-Object { $_.'Privilege Name' -match 'Debug|Backup|Restore|TakeOwnership|Impersonate|LoadDriver' } | ForEach-Object { $_.'Privilege Name' }) -join ',' }
Mal 'rett.andres.prosesser' {
  $alle = Get-CimInstance Win32_Process
  $eiere = $alle | ForEach-Object { try { (Invoke-CimMethod -InputObject $_ -MethodName GetOwner -ErrorAction Stop).User } catch { $null } } | Where-Object { $_ }
  "lest=$(@($eiere).Count) av $(@($alle).Count) eiere=$((@($eiere) | Sort-Object -Unique) -join ',')"
}
Mal 'rett.agent.hevet' {
  # Startes av arbeidsflyten som administrator: kan denne rollen se at den kjører hevet?
  $p = Get-Process -Name 'maaleagent' -ErrorAction SilentlyContinue | Select-Object -First 1
  if (-not $p) { throw 'ikke funnet' }
  Add-Type -Namespace M -Name T -MemberDefinition @'
[DllImport("kernel32.dll")] public static extern System.IntPtr OpenProcess(int a, bool b, int p);
[DllImport("advapi32.dll", SetLastError=true)] public static extern bool OpenProcessToken(System.IntPtr h, int a, out System.IntPtr t);
[DllImport("advapi32.dll", SetLastError=true)] public static extern bool GetTokenInformation(System.IntPtr t, int c, out int v, int l, out int r);
'@
  $h = [M.T]::OpenProcess(0x1000, $false, $p.Id); if ($h -eq [IntPtr]::Zero) { throw 'OpenProcess nektet' }
  $t = [IntPtr]::Zero; if (-not [M.T]::OpenProcessToken($h, 8, [ref]$t)) { throw "OpenProcessToken nektet ($([Runtime.InteropServices.Marshal]::GetLastWin32Error()))" }
  $v = 0; $n = 0; [void][M.T]::GetTokenInformation($t, 20, [ref]$v, 4, [ref]$n); "hevet=$([bool]$v)"
}
Mal 'nettverksdisker' { @(Get-SmbMapping -ErrorAction Stop).Count }
$r | ConvertTo-Json -Depth 3 | Set-Content -LiteralPath $Ut -Encoding UTF8
