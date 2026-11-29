<#
.SYNOPSIS
    Guest-side verification and cleanup for a VMware Windows VM that must not
    identify itself as a virtual machine.

.DESCRIPTION
    Run INSIDE the guest, elevated (Administrator).

    Sections
      1. VMware Tools detection               (must be absent)
      2. SMBIOS / motherboard / BIOS identity (must reflect the host)
      3. Hypervisor presence                  (CPUID + systeminfo)
      4. Virtual disk identity                (must read Samsung SSD 980)
      5. Network adapter MAC address          (must be 00:11:56:20:D2:E8)
      6. Extra VM fingerprints                (video adapter, vTPM, BIOS registry)
      7. Registry sanitizer                   (dry run by default)

.PARAMETER CleanRegistry
    Actually rewrite VMware / Virtual strings in DeviceDesc and FriendlyName
    under HKLM\SYSTEM\ControlSet001\Enum. A .reg backup is exported first and
    the run aborts if that backup cannot be written.

.PARAMETER IncludeGenericVirtual
    Also rewrite values that merely contain the word "Virtual" without a VM brand
    (for example "NVIDIA Virtual Audio Device"). Off by default: those belong to
    real hardware or Windows components and renaming them gains nothing.

.PARAMETER BackupDir
    Folder for the .reg backup and the CSV report. Default: C:\vm_stealth_backup

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File .\vm_stealth_guest.ps1

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File .\vm_stealth_guest.ps1 -CleanRegistry

.NOTES
    DeviceDesc / FriendlyName are display strings only. PnP binds drivers by
    hardware ID, so renaming them does not break drivers. Windows may restore
    the original strings on the next boot from the driver INF.
#>
[CmdletBinding()]
param(
    [switch]$CleanRegistry,
    [switch]$IncludeGenericVirtual,
    [string]$BackupDir = 'C:\vm_stealth_backup'
)

$ErrorActionPreference = 'Continue'
$ProgressPreference    = 'SilentlyContinue'

# --------------------------------------------------------------------------
# Expectations - keep in sync with the .vmx on the host
# --------------------------------------------------------------------------
$script:ExpectedMac       = '00:11:56:20:D2:E8'
$script:ExpectedDiskModel = 'Samsung SSD 980'
$script:BrandPattern      = 'VMware|VirtualBox|QEMU|Xen|Bochs|Parallels|innotek|Virtual Machine|Virtual Platform|Virtual PC'
$script:GenericPattern    = '\bVirtual\b'
$script:Results           = New-Object System.Collections.Generic.List[object]
$script:FailCount         = 0
$script:WarnCount         = 0

# --------------------------------------------------------------------------
# Output helpers
# --------------------------------------------------------------------------
function Write-Banner([string]$Text) {
    Write-Host ''
    Write-Host ('=' * 78) -ForegroundColor DarkCyan
    Write-Host ('  ' + $Text) -ForegroundColor Cyan
    Write-Host ('=' * 78) -ForegroundColor DarkCyan
}

function Write-Section([string]$Text) {
    Write-Host ''
    $pad = 70 - $Text.Length
    if ($pad -lt 2) { $pad = 2 }
    Write-Host ('--- ' + $Text + ' ' + ('-' * $pad)) -ForegroundColor DarkGray
}

function Add-Check {
    param(
        [string]$Name,
        [ValidateSet('PASS','FAIL','WARN','SKIP','INFO')]
        [string]$Status,
        [string]$Detail = ''
    )
    $script:Results.Add([pscustomobject]@{ Check = $Name; Status = $Status; Detail = $Detail })
    if ($Status -eq 'FAIL') { $script:FailCount++ }
    if ($Status -eq 'WARN') { $script:WarnCount++ }

    $color = 'Gray'
    switch ($Status) {
        'PASS' { $color = 'Green' }
        'FAIL' { $color = 'Red' }
        'WARN' { $color = 'Yellow' }
        'SKIP' { $color = 'DarkGray' }
        'INFO' { $color = 'Gray' }
    }
    Write-Host ('  [{0,-4}] {1}' -f $Status, $Name) -ForegroundColor $color

    if ($Detail) {
        $nl = [string][char]10
        foreach ($line in ($Detail -split [regex]::Escape($nl))) {
            if ($line.Trim()) { Write-Host ('         ' + $line) -ForegroundColor DarkYellow }
        }
    }
}

function Get-Prop {
    param($Object, [string]$Name)
    if ($null -eq $Object) { return $null }
    $p = $Object.PSObject.Properties[$Name]
    if ($null -eq $p) { return $null }
    return $p.Value
}

# --------------------------------------------------------------------------
# 0. Context
# --------------------------------------------------------------------------
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
$isAdmin   = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

Write-Banner 'VM STEALTH GUEST CHECK  -  Windows inside VMware'
Write-Host ('  Host name      : ' + $env:COMPUTERNAME)
Write-Host ('  OS             : ' + (Get-CimInstance Win32_OperatingSystem).Caption)
Write-Host ('  PowerShell     : ' + $PSVersionTable.PSVersion.ToString())
Write-Host ('  Elevated       : ' + $isAdmin)
Write-Host ('  Mode           : ' + $(if ($CleanRegistry) { 'CLEAN REGISTRY (writes)' } else { 'DRY RUN (read only)' }))
if (-not $isAdmin) {
    Write-Host ''
    Write-Host '  WARNING: not running elevated. Some checks and the registry backup will fail.' -ForegroundColor Yellow
    Write-Host '  Relaunch from an elevated prompt.' -ForegroundColor Yellow
}

# --------------------------------------------------------------------------
# 1. VMware Tools
# --------------------------------------------------------------------------
Write-Section '1. VMware Tools'
$toolsFound = New-Object System.Collections.Generic.List[string]

foreach ($svcName in @('VMTools','VGAuthService','VMwareCAFManagementAgentHost')) {
    $svc = Get-Service -Name $svcName -ErrorAction SilentlyContinue
    if ($svc) { $toolsFound.Add(('service ' + $svc.Name + ' [' + $svc.Status + ']')) }
}
foreach ($drvName in @('vmci','vmhgfs','vmx_svga','vm3dmp','vmmemctl','vmusb','vmxnet3','vmmouse')) {
    $svc = Get-Service -Name $drvName -ErrorAction SilentlyContinue
    if ($svc) { $toolsFound.Add('driver service ' + $svc.Name) }
}
foreach ($regPath in @('HKLM:\SOFTWARE\VMware, Inc.\VMware Tools',
                       'HKLM:\SOFTWARE\WOW6432Node\VMware, Inc.\VMware Tools',
                       'HKLM:\SOFTWARE\VMware, Inc.')) {
    if (Test-Path -LiteralPath $regPath) { $toolsFound.Add('registry ' + $regPath) }
}
foreach ($uninstRoot in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
                          'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*')) {
    Get-ItemProperty -Path $uninstRoot -ErrorAction SilentlyContinue |
        Where-Object { $_.DisplayName -and $_.DisplayName -match 'VMware Tools|VMware, Inc' } |
        ForEach-Object { $toolsFound.Add('installed product ' + $_.DisplayName) }
}
foreach ($dir in @((Join-Path $env:ProgramFiles 'VMware'),
                   (Join-Path $env:ProgramFiles 'VMware\VMware Tools'))) {
    if (Test-Path -LiteralPath $dir) { $toolsFound.Add('folder ' + $dir) }
}

if ($toolsFound.Count -gt 0) {
    $detail = $toolsFound -join [string][char]10
    $detail += [string][char]10 + 'Uninstall: Settings > Apps > VMware Tools > Uninstall, then reboot.'
    $detail += [string][char]10 + 'Use RDP or VNC for console access instead of the VMware console.'
    Add-Check -Name 'VMware Tools removed' -Status 'FAIL' -Detail $detail
} else {
    Add-Check -Name 'VMware Tools removed' -Status 'PASS' -Detail 'No VMware Tools services, drivers, registry or files found.'
}

# --------------------------------------------------------------------------
# 2. SMBIOS / board / BIOS
# --------------------------------------------------------------------------
Write-Section '2. SMBIOS identity (Manufacturer / Model / BIOS / Baseboard)'
$cs   = Get-CimInstance -ClassName Win32_ComputerSystem   -ErrorAction SilentlyContinue
$csp  = Get-CimInstance -ClassName Win32_ComputerSystemProduct -ErrorAction SilentlyContinue
$bios = Get-CimInstance -ClassName Win32_BIOS            -ErrorAction SilentlyContinue
$bb   = Get-CimInstance -ClassName Win32_BaseBoard       -ErrorAction SilentlyContinue

$identity = [ordered]@{
    'ComputerSystem.Manufacturer' = [string](Get-Prop $cs 'Manufacturer')
    'ComputerSystem.Model'        = [string](Get-Prop $cs 'Model')
    'ComputerSystem.SystemFamily' = [string](Get-Prop $cs 'SystemFamily')
    'Product.Vendor'              = [string](Get-Prop $csp 'Vendor')
    'Product.Name'                = [string](Get-Prop $csp 'Name')
    'Product.Version'             = [string](Get-Prop $csp 'Version')
    'Product.IdentifyingNumber'   = [string](Get-Prop $csp 'IdentifyingNumber')
    'BIOS.Manufacturer'           = [string](Get-Prop $bios 'Manufacturer')
    'BIOS.SerialNumber'           = [string](Get-Prop $bios 'SerialNumber')
    'BIOS.SMBIOSBIOSVersion'      = [string](Get-Prop $bios 'SMBIOSBIOSVersion')
    'BaseBoard.Manufacturer'      = [string](Get-Prop $bb 'Manufacturer')
    'BaseBoard.Product'           = [string](Get-Prop $bb 'Product')
    'BaseBoard.SerialNumber'      = [string](Get-Prop $bb 'SerialNumber')
}

foreach ($k in $identity.Keys) {
    $v = $identity[$k]
    if (-not $v) { $v = '(empty)' }
    Write-Host ('    {0,-30} : {1}' -f $k, $v)
}

$offenders = @()
foreach ($k in $identity.Keys) {
    if ($identity[$k] -match $script:BrandPattern) { $offenders += ($k + ' = ' + $identity[$k]) }
}
$emptyCore = ($identity['ComputerSystem.Manufacturer'] -in @('','(empty)','System manufacturer')) -or
             ($identity['ComputerSystem.Model'] -in @('','(empty)','System Product Name'))

if ($offenders.Count -gt 0) {
    Add-Check -Name 'SMBIOS reflects host' -Status 'FAIL' -Detail (($offenders -join [string][char]10) + [string][char]10 + 'smbios.reflectHost / board-id.reflectHost / serialNumber.reflectHost are not taking effect.')
} elseif ($emptyCore) {
    Add-Check -Name 'SMBIOS reflects host' -Status 'WARN' -Detail 'Manufacturer or Model is a generic SMBIOS placeholder, not a real host value.'
} else {
    Add-Check -Name 'SMBIOS reflects host' -Status 'PASS' -Detail 'No VMware / Virtual strings in SMBIOS identity.'
}

# --------------------------------------------------------------------------
# 3. Hypervisor presence
# --------------------------------------------------------------------------
Write-Section '3. Hypervisor presence (CPUID leaf 0x1 / systeminfo)'
$hypervisorPresent = $null
try { $hypervisorPresent = (Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop).HypervisorPresent } catch { }

$cpu = Get-CimInstance -ClassName Win32_Processor -ErrorAction SilentlyContinue
$cpuName = ''
$cpuMfr  = ''
if ($cpu -and $cpu.Count -gt 0) {
    $cpuName = [string]$cpu[0].Name
    $cpuMfr  = [string]$cpu[0].Manufacturer
    Write-Host ('    CPU            : ' + $cpuMfr + ' / ' + $cpuName)
    Write-Host ('    Cores/Threads  : ' + $cpu[0].NumberOfCores + ' / ' + $cpu[0].NumberOfLogicalProcessors)
}

$vbsStatus = -1
try {
    $vbs = Get-CimInstance -Namespace 'root\Microsoft\Windows\DeviceGuard' -ClassName Win32_DeviceGuard -ErrorAction Stop
    if ($vbs) { $vbsStatus = [int]$vbs.VirtualizationBasedSecurityStatus }
} catch { $vbsStatus = -1 }
$vbsRunning = ($vbsStatus -eq 2)
if ($vbsStatus -ge 0) { Write-Host ('    VBS status     : ' + $vbsStatus + '  (2 = running inside this guest)') }

$hvBad = @()
if ($cpuName -match $script:BrandPattern) { $hvBad += ('Win32_Processor.Name = ' + $cpuName) }
if ($cpuMfr  -match $script:BrandPattern) { $hvBad += ('Win32_Processor.Manufacturer = ' + $cpuMfr) }

if ($hvBad.Count -gt 0) {
    Add-Check -Name 'No hypervisor reported' -Status 'FAIL' -Detail (($hvBad -join [string][char]10) + [string][char]10 + 'Check hypervisor.cpuid.v0 = "FALSE" in the .vmx (set while the VM was powered off).')
} elseif ($hypervisorPresent -eq $true -and $vbsRunning) {
    Add-Check -Name 'No hypervisor reported' -Status 'WARN' -Detail ('HypervisorPresent = True, but Windows VBS/Hyper-V is running inside this guest, so the visible hypervisor is Microsoft Hv, not VMware. The VMware bit is masked correctly; if you want a clean False, turn off Core Isolation / VBS.')
} elseif ($hypervisorPresent -eq $true) {
    Add-Check -Name 'No hypervisor reported' -Status 'FAIL' -Detail ('Win32_ComputerSystem.HypervisorPresent = True with VBS off: the hypervisor bit is still exposed.' + [string][char]10 + 'Check hypervisor.cpuid.v0 = "FALSE" in the .vmx (set while the VM was powered off).')
} else {
    Add-Check -Name 'No hypervisor reported' -Status 'PASS' -Detail 'HypervisorPresent = False and CPU identity is not virtualized.'
}

# systeminfo carries its own tell
$siText = ''
try { $siText = ((& systeminfo.exe 2>$null) -join [string][char]10) } catch { $siText = '' }
if (-not $siText) {
    Add-Check -Name 'systeminfo hypervisor notice' -Status 'SKIP' -Detail 'systeminfo produced no output.'
} elseif ($siText -match 'hypervisor has been detected' -and $vbsRunning) {
    Add-Check -Name 'systeminfo hypervisor notice' -Status 'WARN' -Detail 'systeminfo reports a hypervisor; that is the guest''s own VBS layer, not VMware.'
} elseif ($siText -match 'hypervisor has been detected') {
    Add-Check -Name 'systeminfo hypervisor notice' -Status 'FAIL' -Detail 'systeminfo says: "A hypervisor has been detected. Features required for Hyper-V will not be displayed."'
} else {
    Add-Check -Name 'systeminfo hypervisor notice' -Status 'PASS' -Detail 'No "hypervisor has been detected" notice.'
}

# --------------------------------------------------------------------------
# 4. Disk identity
# --------------------------------------------------------------------------
Write-Section '4. Virtual disk identity'
$disks = @(Get-CimInstance -ClassName Win32_DiskDrive -ErrorAction SilentlyContinue)
if ($disks.Count -eq 0) {
    Add-Check -Name 'Disk model spoofed' -Status 'SKIP' -Detail 'Win32_DiskDrive returned no disks.'
} else {
    $diskBad  = @()
    $diskGood = @()
    foreach ($d in $disks) {
        $model = [string]$d.Model
        $sizeGb = 0
        if ($d.Size) { $sizeGb = [math]::Round($d.Size / 1GB, 1) }
        Write-Host ('    Disk           : {0} ({1} GB, {2})' -f $model, $sizeGb, $d.InterfaceType)
        Write-Host ('    PNPDeviceID    : ' + $d.PNPDeviceID)
        if ($model -match $script:BrandPattern) { $diskBad += ('Model = ' + $model) }
        if ($model -like ('*' + $script:ExpectedDiskModel + '*')) { $diskGood += $model }
    }
    if ($diskBad.Count -gt 0) {
        $detail = ($diskBad -join [string][char]10)
        $detail += [string][char]10 + 'If the guest disk is NVMe, the NVMe controller may ignore productID/vendorID;'
        $detail += [string][char]10 + 'the spoof only binds on SCSI. Expected value was: ' + $script:ExpectedDiskModel
        Add-Check -Name 'Disk model spoofed' -Status 'FAIL' -Detail $detail
    } elseif ($diskGood.Count -gt 0) {
        Add-Check -Name 'Disk model spoofed' -Status 'PASS' -Detail ('Disk reports: ' + ($diskGood -join ', '))
    } else {
        Add-Check -Name 'Disk model spoofed' -Status 'WARN' -Detail ('No VMware string, but model is not "' + $script:ExpectedDiskModel + '".')
    }
}

# --------------------------------------------------------------------------
# 5. Network adapter MAC
# --------------------------------------------------------------------------
Write-Section '5. Network adapter MAC address'
$expectedNorm = ($script:ExpectedMac -replace '[-:]', '').ToUpper()
$nicBad    = @()
$nicMatch  = @()
$vmOuis    = @('000C29','000569','001C14','005056')

foreach ($nic in (Get-CimInstance -ClassName Win32_NetworkAdapter -ErrorAction SilentlyContinue)) {
    if (-not $nic.MACAddress) { continue }
    $raw  = [string]$nic.MACAddress
    $norm = ($raw -replace '[-:]', '').ToUpper()
    Write-Host ('    NIC            : {0}  {1}' -f $nic.NetConnectionID, $raw)
    if ($norm -eq $expectedNorm) { $nicMatch += $raw }
    foreach ($oui in $vmOuis) {
        if ($norm.StartsWith($oui)) { $nicBad += ($raw + ' (VMware OUI ' + $oui + ')') }
    }
}

if ($nicBad.Count -gt 0) {
    Add-Check -Name 'MAC address spoofed' -Status 'FAIL' -Detail (($nicBad -join [string][char]10) + [string][char]10 + 'VMware OUI still present; addressType/address in the .vmx did not apply.')
} elseif ($nicMatch.Count -gt 0) {
    Add-Check -Name 'MAC address spoofed' -Status 'PASS' -Detail ('Adapter reports ' + ($nicMatch -join ', '))
} else {
    Add-Check -Name 'MAC address spoofed' -Status 'FAIL' -Detail ('No adapter reports ' + $script:ExpectedMac + '.')
}

# --------------------------------------------------------------------------
# 6. Extra fingerprints
# --------------------------------------------------------------------------
Write-Section '6. Extra VM fingerprints'

$videoBad = @()
foreach ($v in (Get-CimInstance -ClassName Win32_VideoController -ErrorAction SilentlyContinue)) {
    Write-Host ('    Video          : ' + $v.Name)
    if ([string]$v.Name -match $script:BrandPattern) { $videoBad += [string]$v.Name }
}
if ($videoBad.Count -gt 0) {
    Add-Check -Name 'Video adapter clean' -Status 'WARN' -Detail (($videoBad -join [string][char]10) + [string][char]10 + 'Uninstall VMware Tools to fall back to Microsoft Basic Display Adapter.')
} else {
    Add-Check -Name 'Video adapter clean' -Status 'PASS' -Detail 'No VMware SVGA string.'
}

$tpmNote = ''
try {
    $tpm = Get-CimInstance -Namespace 'root\cimv2\security\microsofttpm' -ClassName Win32_Tpm -ErrorAction Stop
    if ($tpm) {
        $mfr = [string]$tpm.ManufacturerIdTxt
        $tpmNote = 'TPM present, manufacturer id: ' + $mfr
        Write-Host ('    TPM            : ' + $tpmNote)
        if ($mfr -match 'VMW|VMware') {
            Add-Check -Name 'vTPM not fingerprinted' -Status 'WARN' -Detail 'TPM reports the VMware vendor id (VMW). A vTPM is a strong VM tell; remove vtpm.present from the .vmx if BitLocker is not in use.'
        } else {
            Add-Check -Name 'vTPM not fingerprinted' -Status 'PASS' -Detail $tpmNote
        }
    }
} catch {
    Add-Check -Name 'vTPM not fingerprinted' -Status 'SKIP' -Detail 'No TPM interface available.'
}

$biosRegPath = 'HKLM:\HARDWARE\DESCRIPTION\System\BIOS'
if (Test-Path -LiteralPath $biosRegPath) {
    $biosReg = Get-ItemProperty -LiteralPath $biosRegPath -ErrorAction SilentlyContinue
    $regBad = @()
    foreach ($n in @('SystemManufacturer','SystemProductName','SystemVersion','BIOSVendor','BIOSVersion','BaseBoardManufacturer','BaseBoardProduct')) {
        $val = [string](Get-Prop $biosReg $n)
        if ($val) {
            Write-Host ('    BIOS.{0,-19} : {1}' -f $n, $val)
            if ($val -match $script:BrandPattern) { $regBad += ($n + ' = ' + $val) }
        }
    }
    if ($regBad.Count -gt 0) {
        Add-Check -Name 'BIOS registry values' -Status 'FAIL' -Detail (($regBad -join [string][char]10) + [string][char]10 + 'HKLM\HARDWARE\DESCRIPTION\System\BIOS is rebuilt from SMBIOS at every boot; fix it at the .vmx, not here.')
    } else {
        Add-Check -Name 'BIOS registry values' -Status 'PASS' -Detail 'No VMware / Virtual strings.'
    }
}

# --------------------------------------------------------------------------
# 7. Registry sanitizer
# --------------------------------------------------------------------------
Write-Section '7. Device registry strings (Enum\DeviceDesc, Enum\FriendlyName)'

$enumRoot = 'SYSTEM\ControlSet001\Enum'

function Get-EnumVmHits {
    param([string]$RootPath)
    $hits  = New-Object System.Collections.Generic.List[object]
    $stack = New-Object System.Collections.Generic.Stack[string]
    $stack.Push($RootPath)
    $scanned = 0

    while ($stack.Count -gt 0) {
        $cur = $stack.Pop()
        $key = $null
        try { $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($cur, $false) } catch { $key = $null }
        if ($null -eq $key) { continue }
        $scanned++
        if (($scanned % 2000) -eq 0) { Write-Host ('    ... ' + $scanned + ' keys scanned') -ForegroundColor DarkGray }

        foreach ($valueName in @('DeviceDesc','FriendlyName')) {
            $val = $null
            try {
                $val = $key.GetValue($valueName, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            } catch { $val = $null }
            if ($val -is [string] -and $val -match $script:BrandPattern -and $val -notmatch 'Microsoft') {
                $hits.Add([pscustomobject]@{ Path = ('HKLM:\' + $cur); Name = $valueName; Value = $val; Class = 'VM' })
            } elseif ($val -is [string] -and $val -match $script:GenericPattern) {
                $hits.Add([pscustomobject]@{ Path = ('HKLM:\' + $cur); Name = $valueName; Value = $val; Class = 'Virtual' })
            }
        }

        try { foreach ($sub in $key.GetSubKeyNames()) { $stack.Push($cur + '\' + $sub) } } catch { }
        $key.Close()
    }
    Write-Host ('    ' + $scanned + ' Enum keys scanned.') -ForegroundColor DarkGray
    return ,$hits
}

function Convert-VmString {
    param([string]$Text)
    $r = $Text
    $r = $r -replace 'VMware Virtual', 'Standard'
    $r = $r -replace 'VMware', 'Generic'
    $r = $r -replace 'VirtualBox', 'Standard'
    $r = $r -replace 'Virtual Machine', 'Standard'
    $r = $r -replace 'Virtual Platform', 'Standard'
    $r = $r -replace '\bVirtual\b', 'Standard'
    $r = $r -replace '\s{2,}', ' '
    return $r.Trim()
}

Write-Host '    Scanning (this takes about a minute)...' -ForegroundColor DarkGray
$hits = Get-EnumVmHits -RootPath $enumRoot

if (-not (Test-Path -LiteralPath $BackupDir)) {
    New-Item -ItemType Directory -Force -Path $BackupDir -ErrorAction SilentlyContinue | Out-Null
}

$vmHits   = @($hits | Where-Object { $_.Class -eq 'VM' })
$virtHits = @($hits | Where-Object { $_.Class -eq 'Virtual' })
$targets  = @($vmHits)
if ($IncludeGenericVirtual) { $targets = @($vmHits + $virtHits) }

Write-Host ('    VMware-brand values : ' + $vmHits.Count)
Write-Host ('    generic "Virtual"   : ' + $virtHits.Count + ' (left alone unless -IncludeGenericVirtual)')

if ($vmHits.Count -gt 0) {
    Write-Host '    VM-brand hits:' -ForegroundColor Yellow
    foreach ($h in ($vmHits | Select-Object -First 15)) {
        Write-Host ('      {0} [{1}] = {2}' -f $h.Path, $h.Name, $h.Value) -ForegroundColor DarkYellow
    }
    if ($vmHits.Count -gt 15) { Write-Host ('      ... and ' + ($vmHits.Count - 15) + ' more (full list in the CSV)') -ForegroundColor DarkYellow }
}

if ($targets.Count -eq 0) {
    $detail = 'No VMware-brand DeviceDesc or FriendlyName values.'
    if ($virtHits.Count -gt 0) { $detail += [string][char]10 + $virtHits.Count + ' generic "Virtual" strings found but left untouched (they belong to real devices).' }
    Add-Check -Name 'Enum strings clean' -Status 'PASS' -Detail $detail
}
else {

    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    $csvPath = Join-Path $BackupDir ('enum-vm-strings-' + $stamp + '.csv')
    try { $hits | Export-Csv -LiteralPath $csvPath -NoTypeInformation -Encoding UTF8 -ErrorAction Stop } catch { }
    if (-not (Test-Path -LiteralPath $csvPath)) { $csvPath = '(not written - backup folder not writable)' }

    if (-not $CleanRegistry) {
        Add-Check -Name 'Enum strings clean' -Status 'WARN' -Detail ('Dry run: ' + $targets.Count + ' values would be rewritten. CSV: ' + $csvPath + [string][char]10 + 'Re-run with -CleanRegistry to apply (needs an elevated prompt; SYSTEM token may be required).')
    }
    else {
        if (-not $isAdmin) {
            Add-Check -Name 'Enum strings clean' -Status 'FAIL' -Detail '-CleanRegistry requires an elevated prompt. Nothing was written.'
        }
        else {
            $regBackup = Join-Path $BackupDir ('Enum-backup-' + $stamp + '.reg')
            Write-Host ('    Exporting backup -> ' + $regBackup) -ForegroundColor DarkGray
            & reg.exe export ('HKLM\' + $enumRoot) $regBackup /y | Out-Null
            $backupOk = ($LASTEXITCODE -eq 0) -and (Test-Path -LiteralPath $regBackup) -and ((Get-Item -LiteralPath $regBackup).Length -gt 0)
            if (-not $backupOk) {
                Add-Check -Name 'Enum strings clean' -Status 'FAIL' -Detail 'Backup export failed; nothing was modified. Aborting for safety.'
            }
            else {
                Write-Host ('    Backup OK (' + [math]::Round((Get-Item -LiteralPath $regBackup).Length / 1MB, 1) + ' MB)') -ForegroundColor DarkGray
                $changed = 0
                $denied  = 0
                $failed  = 0
                foreach ($h in $targets) {
                    $newValue = Convert-VmString -Text $h.Value
                    if ($newValue -eq $h.Value) { continue }
                    try {
                        Set-ItemProperty -LiteralPath $h.Path -Name $h.Name -Value $newValue -Force -ErrorAction Stop
                        $changed++
                    } catch {
                        $ex = $_.Exception
                        $name = $ex.GetType().Name
                        if ($ex -is [System.UnauthorizedAccessException] -or $name -match 'Unauthorized|Security' -or $ex.Message -match 'not allowed|denied') {
                            $denied++
                        } else {
                            $failed++
                        }
                    }
                }
                $detail = ('rewritten: ' + $changed + ', access denied: ' + $denied + ', other failures: ' + $failed)
                $detail += [string][char]10 + 'Backup: ' + $regBackup

                if ($changed -eq 0 -and $denied -gt 0) {
                    $detail += [string][char]10 + 'Enum keys are owned by SYSTEM; Administrators have read only.'
                    $detail += [string][char]10 + 'Re-run from a SYSTEM prompt, e.g.:'
                    $detail += [string][char]10 + '  psexec -s -i -d powershell -NoProfile -ExecutionPolicy Bypass -File "' + $PSCommandPath + '" -CleanRegistry'
                    Add-Check -Name 'Enum strings clean' -Status 'FAIL' -Detail $detail
                } elseif ($failed -gt 0) {
                    Add-Check -Name 'Enum strings clean' -Status 'WARN' -Detail $detail
                } else {
                    Add-Check -Name 'Enum strings clean' -Status 'PASS' -Detail $detail
                }
                Add-Check -Name 'Enum backup written' -Status 'PASS' -Detail $regBackup
            }
        }
    }
}

# --------------------------------------------------------------------------
# Report
# --------------------------------------------------------------------------
Write-Banner 'RESULT'
foreach ($r in $script:Results) {
    $color = 'Gray'
    switch ($r.Status) {
        'PASS' { $color = 'Green' }
        'FAIL' { $color = 'Red' }
        'WARN' { $color = 'Yellow' }
    }
    Write-Host ('  {0,-4}  {1}' -f $r.Status, $r.Check) -ForegroundColor $color
}
Write-Host ''
Write-Host ('  FAIL: ' + $script:FailCount + '   WARN: ' + $script:WarnCount + '   CHECKS: ' + $script:Results.Count)
if ($script:FailCount -eq 0) {
    Write-Host '  VERDICT: guest side looks clean.' -ForegroundColor Green
} else {
    Write-Host '  VERDICT: guest is still identifiable as a VM.' -ForegroundColor Red
}

Write-Host ''
Write-Host '  Reminder' -ForegroundColor Cyan
Write-Host '    - SMBIOS/ACPI tables are built by the hypervisor; the guest cannot rewrite them.'
Write-Host '    - If target software still flags the VM after these checks, the next step is'
Write-Host '      firmware-level patching on the HOST: VMwareHardenedLoader, VMDOG or NoVM'
Write-Host '      (GitHub). Those modify the ACPI/SMBIOS tables the guest sees, may be'
Write-Host '      flagged by security software, and are third-party: review before use.'
Write-Host '    - Power the VM off and edit the .vmx on the host; changes do not apply live.'
Write-Host ''

exit $script:FailCount
