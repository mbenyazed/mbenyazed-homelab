# lab05-hardenedpaths.ps1 - require signed + mutually authenticated SMB to SYSVOL/NETLOGON
# Run on DC01 in PowerShell as Administrator.
$ErrorActionPreference = 'Stop'
$gpo = 'Hardened UNC Paths'
if (-not (Get-GPO -Name $gpo -ErrorAction SilentlyContinue)) { New-GPO -Name $gpo | Out-Null }
$key = 'HKLM\Software\Policies\Microsoft\Windows\NetworkProvider\HardenedPaths'
$val = 'RequireMutualAuthentication=1, RequireIntegrity=1, RequirePrivacy=1'
Set-GPRegistryValue -Name $gpo -Key $key -ValueName '\\*\NETLOGON' -Type String -Value $val | Out-Null
Set-GPRegistryValue -Name $gpo -Key $key -ValueName '\\*\SYSVOL'   -Type String -Value $val | Out-Null
Write-Host "OK: GPO '$gpo' has NETLOGON + SYSVOL hardened paths" -ForegroundColor Green

$domainDN = (Get-ADDomain).DistinguishedName
if (-not ((Get-GPInheritance -Target $domainDN).GpoLinks.DisplayName -contains $gpo)) {
    New-GPLink -Name $gpo -Target $domainDN | Out-Null
}
Write-Host "OK: linked to $domainDN (applies to DC01 and CLIENT01)" -ForegroundColor Green

gpupdate /force | Out-Null
Write-Host "`nApplied values on DC01:" -ForegroundColor Cyan
Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\NetworkProvider\HardenedPaths' |
    Select-Object '\\*\NETLOGON', '\\*\SYSVOL' | Format-List
