Write-Output '--- service'; Get-Service LanmanServer | Format-List Name,Status,StartType
Write-Output '--- shares'; Get-SmbShare | Format-Table -AutoSize
Write-Output '--- commande'
'#partages'; Get-SmbShare -Special $false -ErrorAction Stop | ForEach-Object { $n = $_.Name; Get-SmbShareAccess -Name $n -ErrorAction Stop | Where-Object { $_.AccessControlType -eq 'Allow' } | ForEach-Object { $a = $_; try { $sid = (New-Object Security.Principal.NTAccount($a.AccountName)).Translate([Security.Principal.SecurityIdentifier]).Value } catch { $sid = $a.AccountName }; $n + ';' + $a.AccessRight + ';' + $sid } }
Write-Output ('--- exit ok=' + $?)
