# lab05-backup.ps1 - AD system state backup for DC01
# Run on DC01 in PowerShell as Administrator. The backup step is SLOW under emulation.
$ErrorActionPreference = 'Stop'
function Step($m) { Write-Host "`n=== $m ===" -ForegroundColor Cyan }
$letter = 'R'   # backup volume letter

Step "1. Install Windows Server Backup"
if (-not (Get-WindowsFeature Windows-Server-Backup).Installed) {
    Install-WindowsFeature Windows-Server-Backup | Out-Null
}
Write-Host "OK: Windows Server Backup installed" -ForegroundColor Green

Step "2. Create a 25 GB backup volume ($letter`:) by shrinking C:"
if (-not (Get-Volume -DriveLetter $letter -ErrorAction SilentlyContinue)) {
    $c   = Get-Partition -DriveLetter C
    $sup = Get-PartitionSupportedSize -DriveLetter C
    $target = $c.Size - 25GB
    if ($target -lt $sup.SizeMin) {
        Write-Host ("C: can't shrink by 25 GB (smallest allowed: {0:N1} GB). Stopping." -f ($sup.SizeMin/1GB)) -ForegroundColor Red
        return
    }
    Resize-Partition -DriveLetter C -Size $target
    New-Partition -DiskNumber $c.DiskNumber -UseMaximumSize -DriveLetter $letter |
        Format-Volume -FileSystem NTFS -NewFileSystemLabel 'ADBackup' -Confirm:$false | Out-Null
}
Get-Volume -DriveLetter C, $letter |
    Select-Object DriveLetter, FileSystemLabel, @{n='FreeGB';e={[math]::Round($_.SizeRemaining/1GB,1)}}, @{n='SizeGB';e={[math]::Round($_.Size/1GB,1)}} |
    Format-Table -AutoSize
Write-Host "OK: backup volume ready" -ForegroundColor Green

Step "3. System state backup (includes the AD database) - this takes a while"
wbadmin start systemstatebackup -backuptarget:"$letter`:" -quiet
if ($LASTEXITCODE -ne 0) {
    Write-Host "wbadmin exited with code $LASTEXITCODE - screenshot the output above." -ForegroundColor Red
    return
}
Write-Host "OK: system state backup finished" -ForegroundColor Green

Step "4. Verify AD sees the backup"
repadmin /showbackup
