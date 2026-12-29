# lab05-laps.ps1 - Windows LAPS setup for lab.local
# Run on DC01 in PowerShell as Administrator.
# Needs: Administrator temporarily in Schema Admins (sign out/in after adding).
$ErrorActionPreference = 'Stop'
function Step($m) { Write-Host "`n=== $m ===" -ForegroundColor Cyan }

Step "1. Pre-checks"
if (-not (Get-Command Update-LapsADSchema -ErrorAction SilentlyContinue)) {
    Write-Host "Windows LAPS cmdlets not found. DC01 needs Windows updates (April 2023 or later)." -ForegroundColor Red
    return
}
if (-not ((whoami /groups) -match 'Schema Admins')) {
    Write-Host "This logon is NOT in Schema Admins. Add Administrator, sign out, sign back in, then rerun." -ForegroundColor Red
    return
}
Write-Host "OK: LAPS cmdlets found, this logon has Schema Admins" -ForegroundColor Green

Step "2. Extend the AD schema for Windows LAPS"
Update-LapsADSchema -Confirm:$false
Write-Host "OK: schema extended" -ForegroundColor Green

Step "3. Workstations OU + move CLIENT01 into it"
$domainDN = (Get-ADDomain).DistinguishedName
$ouDN = "OU=Workstations,$domainDN"
if (-not (Get-ADOrganizationalUnit -Filter "DistinguishedName -eq '$ouDN'")) {
    New-ADOrganizationalUnit -Name 'Workstations' -Path $domainDN
}
$client = Get-ADComputer CLIENT01
if ($client.DistinguishedName -notlike "*,$ouDN") {
    $client | Move-ADObject -TargetPath $ouDN
}
Write-Host "OK: CLIENT01 is in $ouDN" -ForegroundColor Green

Step "4. Let computers in the OU write their own LAPS password"
Set-LapsADComputerSelfPermission -Identity $ouDN | Out-Null
Write-Host "OK: self-permission set" -ForegroundColor Green

Step "5. Create + link GPO 'LAPS - Workstations'"
$gpoName = 'LAPS - Workstations'
if (-not (Get-GPO -Name $gpoName -ErrorAction SilentlyContinue)) {
    New-GPO -Name $gpoName | Out-Null
}
$key = 'HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\LAPS'
Set-GPRegistryValue -Name $gpoName -Key $key -ValueName BackupDirectory    -Type DWord -Value 2  | Out-Null  # 2 = back up to Active Directory
Set-GPRegistryValue -Name $gpoName -Key $key -ValueName PasswordComplexity -Type DWord -Value 4  | Out-Null  # upper+lower+numbers+symbols
Set-GPRegistryValue -Name $gpoName -Key $key -ValueName PasswordLength     -Type DWord -Value 15 | Out-Null
Set-GPRegistryValue -Name $gpoName -Key $key -ValueName PasswordAgeDays    -Type DWord -Value 30 | Out-Null
$links = (Get-GPInheritance -Target $ouDN).GpoLinks.DisplayName
if (-not ($links -contains $gpoName)) {
    New-GPLink -Name $gpoName -Target $ouDN | Out-Null
}
Write-Host "OK: GPO created and linked to Workstations OU" -ForegroundColor Green

Step "6. Remove Administrator from Schema Admins again"
Remove-ADGroupMember 'Schema Admins' -Members Administrator -Confirm:$false
Write-Host "OK: Schema Admins members now:" (@(Get-ADGroupMember 'Schema Admins').Count) -ForegroundColor Green

Step "Summary"
$schemaNC = (Get-ADRootDSE).schemaNamingContext
Get-ADObject -SearchBase $schemaNC -Filter "name -like 'ms-LAPS-*'" | Select-Object Name | Format-Table -AutoSize
Get-ADComputer CLIENT01 | Select-Object Name, DistinguishedName | Format-List
(Get-GPInheritance -Target $ouDN).GpoLinks | Select-Object DisplayName, Enabled | Format-Table -AutoSize
