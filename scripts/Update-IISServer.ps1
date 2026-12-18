<#
.SYNOPSIS
    Patches Windows against the December 2026 IIS and .NET Framework
    vulnerabilities and, optionally, rotates the ASP.NET machine keys.
.DESCRIPTION
    Server 2016-2025 and Windows 10 1607/1809/21H2/22H2, Windows 11
    23H2/24H2/25H2/26H2/26H1. Run it, restart when told to, run it again.
    On servers it only runs where IIS is installed unless -IncludeNonIIS is
    given; on clients it always runs, since the .NET flaw applies everywhere.
    1. Installs what is missing: servicing stack (1607), the out-of-band
       Windows update, the .NET Framework update and, on 26H1, the separate
       .NET 3.5 update. Hotpatch builds count as patched. Packages come from Microsoft
       Update Catalog, signatures are verified, wusa is used first with DISM
       as fallback, also when wusa hangs for 20 minutes with servicing idle or
       runs for more than 2 hours. The server is never restarted by the script.
    2. On a patched server with IIS, reports KEYS NOT ROTATED (exit 1) until the
       machine keys have been rotated on or after the day the update was
       installed. With -RotateKeys, and only when everything is installed and no restart
       is pending, writes new explicit machineKey values for every managed
       IIS site and application and restarts IIS. Exchange and SharePoint
       are skipped. A site that cannot be rotated (path or app pool missing)
       ends the run with KEYS NOT ROTATED. Old web.config files are backed up first.
    Key rotation does not replace an intrusion check.
    Exit 0 = done or restart needed. Exit 1 = failed or keys not rotated.
.PARAMETER RotateKeys
    Rotate the ASP.NET machine keys once the server is patched.
.PARAMETER Force
    Rotate again even if a previous rotation is recorded.
.PARAMETER IncludeNonIIS
    Also run on servers without IIS. Clients always run.
.PARAMETER NoIisReset
    Do not restart IIS after rotating keys.
.PARAMETER WorkDir
    Download folder. Removed after successful installations.
.PARAMETER BackupDir
    Folder for web.config backups. They contain the old keys; delete when
    the applications are verified.
.PARAMETER CustomField
    Optional NinjaOne text custom field that receives the result line.
.EXAMPLE
    .\Update-IISServer.ps1 -RotateKeys -WhatIf
.NOTES
    Author:  André
    Created: 2026-12-15
#>
[CmdletBinding(SupportsShouldProcess=$true)]
param(
    [switch]$RotateKeys,
    [switch]$Force,
    [switch]$IncludeNonIIS,
    [switch]$NoIisReset,
    [string]$WorkDir = 'C:\Temp\IISServerUpdate',
    [string]$BackupDir = 'C:\Temp\MachineKeyBackup',
    [string]$CustomField
)

# PowerShell 2.0 means Server 2008 R2 / Windows 7 or older: Microsoft has no update for
# these releases and the rest of the script needs PowerShell 3.0, so report and stop here.
# This block and everything above it must keep parsing on PowerShell 2.0.
if ($PSVersionTable.PSVersion.Major -lt 3) {
    $osName = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').ProductName
    $line = 'FAILED: unsupported OS ({0}, PowerShell {1}), no Microsoft update listed, isolate or migrate | {2} | 00:00:00' -f $osName, $PSVersionTable.PSVersion, $env:COMPUTERNAME
    Write-Output $line
    if ($CustomField) {
        $value = '{0:yyyy-MM-dd HH:mm} {1}' -f (Get-Date), $line
        if ($value.Length -gt 199) { $value = $value.Substring(0, 196) + '...' }
        try { Ninja-Property-Set $CustomField $value 2>&1 | Out-Null } catch { }
    }
    exit 1
}

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$MarkerKey = 'HKLM:\SOFTWARE\ServerPatching'
$Stopwatch = [Diagnostics.Stopwatch]::StartNew()

function Complete-Run {
    param([string]$Status, [int]$Code = 0)
    $line = '{0} | {1} | {2:hh\:mm\:ss}' -f $Status, $env:COMPUTERNAME, $Stopwatch.Elapsed
    Write-Output $line
    if ($CustomField) {
        # Dry runs are written too; their status line starts with WHATIF:
        # Ninja-Property-Set writes a non-terminating error; the script-wide Stop would make it
        # terminating and change the exit code, so capture it here instead
        $WhatIfPreference = $false
        $ErrorActionPreference = 'Continue'
        # Ninja text fields accept fewer than 200 characters
        $value = '{0:yyyy-MM-dd HH:mm} {1}' -f (Get-Date), $line
        if ($value.Length -gt 199) { $value = $value.Substring(0, 196) + '...' }
        try { $result = Ninja-Property-Set $CustomField $value 2>&1 }
        catch { $result = $_ }
        if ($result) { Write-Warning "Could not set custom field ${CustomField}: $result" }
    }
    exit $Code
}

function Test-RebootPending {
    (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
    (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
}

function Test-ServicingBusy {
    # TiWorker lingers while idle; only treat it as busy when it uses CPU
    $before = Get-Process TiWorker -ErrorAction SilentlyContinue
    if (-not $before) { return $false }
    Start-Sleep -Seconds 5
    foreach ($p in $before) {
        $after = Get-Process -Id $p.Id -ErrorAction SilentlyContinue
        if ($after -and ($after.CPU - $p.CPU) -gt 0.2) { return $true }
    }
    return $false
}

function Get-SystemWebVersion {
    $file = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\System.Web.dll'
    if (-not (Test-Path $file)) { return $null }
    $v = (Get-Item $file).VersionInfo
    [version]('{0}.{1}.{2}.{3}' -f $v.FileMajorPart, $v.FileMinorPart, $v.FileBuildPart, $v.FilePrivatePart)
}

function Get-Fingerprint {
    param([string]$Text)
    $sha = [Security.Cryptography.SHA256]::Create()
    $hash = $sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Text))
    $sha.Dispose()
    -join ($hash[0..3] | ForEach-Object { $_.ToString('X2') })
}

function New-HexKey {
    param([int]$Bytes)
    $buffer = New-Object byte[] $Bytes
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    $rng.GetBytes($buffer)
    $rng.Dispose()
    -join ($buffer | ForEach-Object { $_.ToString('X2') })
}

function Set-RotationMarker {
    New-Item $MarkerKey -Force | Out-Null
    Set-ItemProperty $MarkerKey -Name MachineKeysRotated -Value (Get-Date -Format 's')
}

function Get-PatchDate {
    # Latest install date among the fix KBs that are installed. $null when none
    # is listed, e.g. when a later cumulative update superseded them.
    param([string[]]$Kb)
    $dates = foreach ($k in $Kb) {
        if (-not $k) { continue }
        $h = Get-HotFix -Id $k -ErrorAction SilentlyContinue
        if ($h -and $h.InstalledOn) { [datetime]$h.InstalledOn }
    }
    $dates | Sort-Object | Select-Object -Last 1
}

function Write-Step([string]$Message) {
    Write-Host ('[{0:HH:mm:ss}] {1}' -f (Get-Date), $Message) -ForegroundColor Cyan
}

function Get-OsBuild { [Environment]::OSVersion.Version.Build }

function Remove-WorkDir {
    # Never delete a drive root or a very short path, whatever -WorkDir was set to
    if (-not (Test-Path $WorkDir)) { return }
    $full = [IO.Path]::GetFullPath($WorkDir)
    if ($full -eq [IO.Path]::GetPathRoot($full) -or $full.TrimEnd('\', '/').Length -lt 8) {
        Write-Warning "Not removing $full, the path looks unsafe"
        return
    }
    Remove-Item $WorkDir -Recurse -Force -ErrorAction SilentlyContinue
}

function Test-ServicingIdle {
    # Nothing is being installed: no DISM, and TiWorker (which lingers while idle) not using CPU
    if (Get-Process dism, DismHost -ErrorAction SilentlyContinue) { return $false }
    return -not (Test-ServicingBusy)
}

function Invoke-Wusa {
    # Runs wusa and waits for it. On 2016 wusa can hang in its applicability search
    # through the Windows Update agent and never hand the package to the servicing
    # engine. When servicing stays idle for $IdleMinutes while wusa is open, nothing
    # is half-installed, so wusa is stopped and Hung is returned for the DISM fallback.
    # A wusa that is still open after $MaxMinutes is stopped the same way.
    param([string]$Path, [int]$IdleMinutes = 20, [int]$MaxMinutes = 120)
    $p = Start-Process wusa.exe -ArgumentList "`"$Path`" /quiet /norestart" -PassThru
    $null = $p.Handle   # keeps ExitCode readable after the process ends
    $idlePolls = 0
    $polls = 0
    while (-not $p.HasExited) {
        Start-Sleep -Seconds 30
        if ($p.HasExited) { break }
        $polls++
        if (Test-ServicingIdle) { $idlePolls++ } else { $idlePolls = 0 }
        if ($idlePolls -ge ($IdleMinutes * 2) -or $polls -ge ($MaxMinutes * 2)) {
            Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
            return New-Object psobject -Property @{ ExitCode = $null; Hung = $true }
        }
    }
    return New-Object psobject -Property @{ ExitCode = $p.ExitCode; Hung = $false }
}

function Install-CatalogPackage {
    [CmdletBinding(SupportsShouldProcess=$true)]
    param([string]$Kb, [string[]]$Product = @('server.*x64'))

    Write-Step "$Kb : searching Update Catalog"
    $search = Invoke-WebRequest -UseBasicParsing -Headers @{ 'Accept-Language' = 'en-US' } `
        -Uri "https://www.catalog.update.microsoft.com/Search.aspx?q=$Kb"
    $rows = [regex]::Matches($search.Content, '(?s)<a id=[''"]([0-9a-f-]{36})_link[''"][^>]*>(.*?)</a>')
    # Patterns from most to least specific; the first that matches a title wins
    $row = $null
    foreach ($pattern in $Product) {
        $row = $rows | Where-Object { $_.Groups[2].Value -match $pattern } | Select-Object -First 1
        if ($row) { break }
    }
    if (-not $row) { throw "$Kb not found in catalog" }
    $id = $row.Groups[1].Value
    Write-Verbose "$Kb : update id $id"

    $body = @{ updateIDs = "[{`"size`":0,`"languages`":`"`",`"uidInfo`":`"$id`",`"updateID`":`"$id`"}]" }
    $dialog = Invoke-WebRequest -UseBasicParsing -Method Post -Body $body `
        -Uri 'https://www.catalog.update.microsoft.com/DownloadDialog.aspx'
    # Some versions list prerequisite (checkpoint) packages as well
    $urls = @([regex]::Matches($dialog.Content, 'https?://[^''"]+\.msu') | ForEach-Object { $_.Value } | Sort-Object -Unique)
    if (-not ($urls -match $Kb)) { throw "no download link for $Kb" }

    Write-Verbose "$Kb : $($urls -join ', ')"
    if (-not $PSCmdlet.ShouldProcess($env:COMPUTERNAME, "Download and install $Kb")) { return }

    Write-Step "$Kb : downloading"
    $folder = Join-Path $WorkDir $Kb
    New-Item $folder -ItemType Directory -Force | Out-Null
    foreach ($url in $urls) {
        $file = Join-Path $folder ([IO.Path]::GetFileName($url))
        Start-BitsTransfer -Source $url -Destination $file
        $sig = Get-AuthenticodeSignature $file
        if ($sig.Status -ne 'Valid' -or -not $sig.SignerCertificate -or $sig.SignerCertificate.Subject -notmatch 'Microsoft Corporation') { throw "invalid signature on $file" }
    }

    Write-Step "$Kb : installing (can take 20-60 min, no output until done)"
    $package = Get-ChildItem $folder -Filter "*$($Kb.ToLower())*.msu" | Select-Object -First 1
    # Server 2025 needs DISM for checkpoint updates; older DISM cannot add .msu online
    if ((Get-OsBuild) -ge 26100) {
        Add-WindowsPackage -Online -PackagePath $package.FullName -NoRestart | Out-Null
    }
    else {
        $run = Invoke-Wusa $package.FullName
        # 0 = done, 3010 = reboot required, 2359302 = already installed
        Write-Verbose "$Kb : wusa exit code $($run.ExitCode)"
        # 14081 = 0x80073701 ERROR_SXS_ASSEMBLY_MISSING: the component store is damaged.
        # Repair it with DISM once and try again.
        if (@(14081, -2147010815) -contains $run.ExitCode) {
            Write-Step "$Kb : component store damaged (0x80073701), running DISM RestoreHealth (can take 10-30 min)"
            & dism.exe /Online /Cleanup-Image /RestoreHealth | Out-Host
            if (@(0, 3010) -notcontains $LASTEXITCODE) {
                throw "component store repair failed (DISM exit code $LASTEXITCODE); run DISM /RestoreHealth with a Windows ISO as /Source, or an in-place repair"
            }
            Write-Step "$Kb : component store repaired, retrying installation"
            $run = Invoke-Wusa $package.FullName
            Write-Verbose "$Kb : wusa exit code after repair $($run.ExitCode)"
            if (@(14081, -2147010815) -contains $run.ExitCode) { throw "$Kb : still 0x80073701 after DISM RestoreHealth, an in-place repair may be needed" }
        }
        if ($run.Hung -or @(-2145124329, -2145124330) -contains $run.ExitCode) {
            if ($run.Hung) { Write-Step "$Kb : wusa hung with servicing idle (applicability search), stopped it, falling back to DISM" }
            else { Write-Step "$Kb : wusa refused (exit $($run.ExitCode)), falling back to DISM" }
            # wusa can report "not applicable" although DISM accepts the cab
            $cabDir = Join-Path $folder 'cab'
            New-Item $cabDir -ItemType Directory -Force | Out-Null
            & expand.exe '-F:*.cab' $package.FullName $cabDir | Out-Null
            $cab = Get-ChildItem $cabDir -Filter "*$Kb*.cab" | Select-Object -First 1
            if (-not $cab) { throw "no cab for $Kb in package" }
            & dism.exe /Online /Add-Package "/PackagePath:$($cab.FullName)" /NoRestart | Out-Host
            if (@(0, 3010) -notcontains $LASTEXITCODE) { throw "DISM exit code $LASTEXITCODE for $Kb" }
        }
        elseif ($run.ExitCode -eq -2145124343) { throw "$Kb : another operation in progress (0x80240009), wait or restart" }
        elseif (@(0, 3010, 2359302) -notcontains $run.ExitCode) { throw "wusa exit code $($run.ExitCode) for $Kb" }
    }
}


function Update-MachineKeys {
    [CmdletBinding(SupportsShouldProcess=$true)]
    param()

    $savedWhatIf = $WhatIfPreference
    $WhatIfPreference = $false
    try { Import-Module WebAdministration -ErrorAction Stop }
    catch { throw "WebAdministration module not available: $($_.Exception.Message)" }
    finally { $WhatIfPreference = $savedWhatIf }

    $targets = New-Object System.Collections.Generic.List[object]
    foreach ($site in Get-Website) {
        $targets.Add([pscustomobject]@{
            PsPath = "IIS:\Sites\$($site.name)"; Pool = $site.applicationPool
            Physical = [Environment]::ExpandEnvironmentVariables($site.physicalPath) })
        foreach ($app in @(Get-WebApplication -Site $site.name)) {
            $targets.Add([pscustomobject]@{
                PsPath = "IIS:\Sites\$($site.name)$($app.path -replace '/', '\')"; Pool = $app.applicationPool
                Physical = [Environment]::ExpandEnvironmentVariables($app.PhysicalPath) })
        }
    }

    $validation = New-HexKey 64
    $decryption = New-HexKey 32
    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    $done = 0
    $skipped = @()
    $problems = 0   # skips that leave a managed site on its old keys; Exchange/SharePoint do not count

    foreach ($t in $targets) {
        if ($t.Physical -match 'Exchange|SharePoint|Web Server Extensions') { $skipped += "$($t.PsPath) (Exchange/SharePoint)"; continue }
        $pool = Get-Item "IIS:\AppPools\$($t.Pool)" -ErrorAction SilentlyContinue
        if (-not $pool) { $skipped += "$($t.PsPath) (pool missing)"; $problems++; continue }
        $runtime = $pool.managedRuntimeVersion
        if (-not $runtime) { $skipped += "$($t.PsPath) (no managed runtime)"; continue }
        if (-not (Test-Path $t.Physical)) { $skipped += "$($t.PsPath) (path missing)"; $problems++; continue }

        if (-not $PSCmdlet.ShouldProcess($t.PsPath, 'Replace machineKey')) { $done++; continue }

        $config = Join-Path $t.Physical 'web.config'
        if (Test-Path $config) {
            New-Item $BackupDir -ItemType Directory -Force | Out-Null
            Copy-Item $config (Join-Path $BackupDir ("$stamp-$done-web.config"))
        }
        # HMACSHA256 needs .NET 4.0; pools on the 2.0 runtime get SHA1
        $algorithm = if ($runtime -like 'v2.0*') { 'SHA1' } else { 'HMACSHA256' }
        $values = [ordered]@{ validationKey = $validation; decryptionKey = $decryption; validation = $algorithm; decryption = 'AES' }
        foreach ($name in $values.Keys) {
            Set-WebConfigurationProperty -PSPath $t.PsPath -Filter 'system.web/machineKey' -Name $name -Value $values[$name]
        }
        $read = (Get-WebConfigurationProperty -PSPath $t.PsPath -Filter 'system.web/machineKey' -Name validationKey).Value
        if ($read -ne $validation) { throw "Verification failed for $($t.PsPath)" }
        Write-Host "ROTATED: $($t.PsPath) | key $(Get-Fingerprint $read)"
        $done++
    }
    foreach ($s in $skipped) { Write-Warning "Skipped $s" }
    if (-not $WhatIfPreference -and $done -gt 0) {
        # The marker means every managed site has new keys
        if ($problems -eq 0) { Set-RotationMarker }
        if (-not $NoIisReset) { & iisreset.exe /restart | Out-Null }
    }
    return [pscustomobject]@{ Rotated = $done; Problems = $problems }
}

function Invoke-Main {
try {
    $os = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $build = [int]$os.CurrentBuildNumber
    $ubr = [int]$os.UBR

    $isServer = "$($os.InstallationType)" -like 'Server*'
    # Out-of-band Windows update per build (Microsoft KB pages, December 10 2026).
    # Hotpatch builds from HotpatchUbr up to, not including, the December 8
    # standard build (HotpatchEnd) also carry the fix.
    $win11 = @{ Kb = 'KB5143579'; Ubr = 10251; HotpatchKb = 'KB5143587'; HotpatchUbr = 10187; HotpatchEnd = 10248 }
    $targets = @{
        '14393'        = @{ Kb = 'KB5143581'; Ubr = 9784; Ssu = 'KB5134638' }   # Server 2016, Windows 10 1607
        '17763'        = @{ Kb = 'KB5143582'; Ubr = 9625 }                      # Server 2019, Windows 10 1809
        '19044'        = @{ Kb = 'KB5143583'; Ubr = 7943 }                      # Windows 10 21H2
        '19045'        = @{ Kb = 'KB5143583'; Ubr = 7943 }                      # Windows 10 22H2
        '20348'        = @{ Kb = 'KB5143584'; Ubr = 6019 }                      # Server 2022
        '22631'        = @{ Kb = $null }                                        # Windows 11 23H2: no IIS update
        '26100'        = $win11                                                 # Windows 11 24H2
        '26200'        = $win11                                                 # Windows 11 25H2
        '26300'        = $win11                                                 # Windows 11 26H2
        '28000'        = @{ Kb = 'KB5143578'; Ubr = 3782 }                      # Windows 11 26H1
        '26100-server' = @{ Kb = 'KB5143580'; Ubr = 34034; HotpatchKb = 'KB5143588'; HotpatchUbr = 33922; HotpatchEnd = 34029 }
    }
    $serverBuilds = 14393, 17763, 20348, 26100
    $key = if ($isServer -and $build -eq 26100) { '26100-server' } else { "$build" }
    $target = $targets[$key]
    if (($isServer -and $serverBuilds -notcontains $build) -or (-not $isServer -and $build -eq 20348)) { $target = $null }
    if (-not $target) {
        # 2008 R2 / Windows 7 with PowerShell 3.0 or later: same result as the PowerShell 2.0 stop
        if (@(7600, 7601) -contains $build) { Complete-Run "FAILED: unsupported OS ($($os.ProductName), build $build), no Microsoft update listed, isolate or migrate" 1 }
        # 2012/2012 R2 (builds 9200/9600): Microsoft lists no update for these releases
        $note = if (@(9200, 9600) -contains $build) { ', no Microsoft update listed, isolate or migrate' }
                elseif (-not $isServer) { ', release out of servicing, upgrade' } else { '' }
        Complete-Run "SKIPPED: unsupported OS ($($os.ProductName), build $build$note)"
    }
    $hasIis = [bool](Get-Service W3SVC -ErrorAction SilentlyContinue)
    if ($isServer -and -not $IncludeNonIIS -and -not $hasIis) { Complete-Run 'SKIPPED: no IIS' }

    # Update Catalog titles: servers by name, clients by version and architecture
    $arch = if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { 'arm64' } else { 'x64' }
    $version = if ($os.DisplayVersion) { $os.DisplayVersion } else { $os.ReleaseId }
    $products = if ($isServer) { @('server.*x64') } else { @("windows 1[01],? version $version\b.*$arch", "windows 1[01].*$arch") }

    # Windows update. No update for the release (Windows 11 23H2) is fine without IIS.
    if ($target.Kb) {
        $iisFixed = ($ubr -ge $target.Ubr) -or
            ($target.HotpatchUbr -and $ubr -ge $target.HotpatchUbr -and $ubr -lt $target.HotpatchEnd)
    }
    else { $iisFixed = -not $hasIis }

    # .NET Framework 4.x: fixed System.Web version and update by OS and release
    $release = [int](Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -ErrorAction SilentlyContinue).Release
    $webVersion = Get-SystemWebVersion
    $expected = $null
    $netKb = $null
    if ($webVersion -and $release -ge 461808) {
        if ($release -ge 533320)     { $expected = [version]'4.8.9366.0' }
        elseif ($release -ge 528040) { $expected = [version]'4.8.4813.0' }
        else                         { $expected = [version]'4.7.4152.0' }
        switch ($build) {
            14393 { if ($release -ge 528040) { $netKb = 'KB5137295' } }   # 4.7.2 and older: included in the 1607 cumulative update
            17763 { if ($release -ge 528040) { $netKb = 'KB5137289' } else { $netKb = 'KB5137290' } }
            { @(19044, 19045) -contains $_ } { if ($release -ge 533320) { $netKb = 'KB5137285' } else { $netKb = 'KB5137288' } }
            20348 { if ($release -ge 533320) { $netKb = 'KB5137284' } else { $netKb = 'KB5137287' } }
            22631 { $netKb = 'KB5137286' }
            { @(26100, 26200) -contains $_ } { $netKb = 'KB5137282' }
            26300 { $netKb = 'KB5137299' }
            28000 { $netKb = 'KB5137297' }
        }
    }
    # 26H1 is the only release with a separate .NET 3.5 update. It has no
    # System.Web 4.x to compare, so the installed KB is the check.
    $net35Kb = $null
    if ($build -eq 28000 -and (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v3.5' -ErrorAction SilentlyContinue).Install -eq 1) {
        if (-not (Get-HotFix -Id 'KB5138063' -ErrorAction SilentlyContinue)) { $net35Kb = 'KB5138063' }
    }
    $netFixed = (-not $expected) -or ($webVersion -ge $expected)

    $queue = New-Object System.Collections.Generic.List[string]
    if (-not $iisFixed -and $target.Kb -and -not (Get-HotFix -Id $target.Kb -ErrorAction SilentlyContinue)) {
        if ($target.Ssu -and -not (Get-HotFix -Id $target.Ssu -ErrorAction SilentlyContinue)) { $queue.Add($target.Ssu) }
        $queue.Add($target.Kb)
    }
    if (-not $netFixed -and $netKb -and -not (Get-HotFix -Id $netKb -ErrorAction SilentlyContinue)) { $queue.Add($netKb) }
    if ($net35Kb) { $queue.Add($net35Kb) }

    Write-Step "Build $build.$ubr, System.Web $webVersion, queue: $(if ($queue.Count) { $queue -join ', ' } else { 'nothing' })"
    if ($queue.Count -gt 0) {
        if (Get-Process wusa -ErrorAction SilentlyContinue) { Complete-Run 'FAILED: wusa already running' 1 }
        if (Test-ServicingBusy) { Complete-Run 'FAILED: servicing in progress (TiWorker is working), wait and run again' 1 }
        if (Test-RebootPending) { Complete-Run 'REBOOT PENDING: restart before installing, then run again' }
        $freeGB = (Get-PSDrive -Name $env:SystemDrive.Substring(0,1)).Free / 1GB
        if ($freeGB -lt 10) { Complete-Run ('FAILED: only {0:N1} GB free' -f $freeGB) 1 }

        $installed = @()
        $later = @()
        foreach ($item in $queue) {
            try {
                Install-CatalogPackage $item $products
                $installed += $item
                Write-Step "$item : done"
            }
            catch {
                if ($item -eq $target.Ssu) { Write-Warning "$item not installed ($($_.Exception.Message)), continuing" }
                elseif ($installed.Count -gt 0) { Write-Warning "$item failed after $($installed -join ', '): $($_.Exception.Message)"; $later += $item }
                else { throw }
            }
        }
        if ($WhatIfPreference) { Complete-Run "WHATIF: would install $($queue -join ', ')" }
        if ($installed.Count -gt 0) { Remove-WorkDir }
        $note = if ($later) { "; $($later -join ', ') not installed, run again after restart" } else { '; run again after restart' }
        Complete-Run "REBOOT REQUIRED: installed $($installed -join ', ')$note"
    }

    if (Test-RebootPending) { Complete-Run 'REBOOT PENDING: restart, then run again' }

    if (-not $iisFixed -and -not $target.Kb) { Complete-Run "FAILED: IIS is installed but Microsoft has no IIS update for $($os.ProductName) $version, upgrade to 24H2 or later" 1 }
    if (-not $iisFixed) { Complete-Run "FAILED: build $build.$ubr is below $($target.Ubr) and no update was found" 1 }
    if (-not $netFixed) { Complete-Run "FAILED: System.Web $webVersion is below $expected, check the .NET Framework update" 1 }

    $patched = "patched (build $build.$ubr, System.Web $webVersion)"
    if (-not $hasIis) {
        if ($RotateKeys) { Complete-Run 'OK: patched, no IIS on this server, nothing to rotate' }
        Complete-Run "OK: $patched"
    }

    # With IIS the job is only done once the keys were rotated after the update was
    # installed: keys that leaked before the patch stay valid until they are replaced.
    # InstalledOn has no time of day, so the dates are compared by day.
    $patchDate = Get-PatchDate @($target.Kb, $target.HotpatchKb, $netKb, $(if ($build -eq 28000) { 'KB5138063' }))
    $previous = (Get-ItemProperty $MarkerKey -Name MachineKeysRotated -ErrorAction SilentlyContinue).MachineKeysRotated
    $rotatedAt = $null
    if ($previous) { try { $rotatedAt = [datetime]$previous } catch { $rotatedAt = $null } }
    $current = $rotatedAt -and (-not $patchDate -or $rotatedAt.Date -ge $patchDate.Date)
    $since = if ($patchDate) { ' (update installed {0:yyyy-MM-dd})' -f $patchDate } else { '' }

    if (-not $RotateKeys) {
        if ($current) { Complete-Run "OK: $patched, keys rotated $previous$since" }
        $last = if ($previous) { "last rotated $previous" } else { 'never rotated by this script' }
        Complete-Run "KEYS NOT ROTATED: $patched, machine keys $last$since; run with -RotateKeys" 1
    }

    if ($current -and -not $Force) { Complete-Run "OK: patched, keys already rotated $previous$since (use -Force to repeat)" }

    Write-Step 'Rotating ASP.NET machine keys'
    $result = Update-MachineKeys
    $count = $result.Rotated
    $problems = $result.Problems
    if ($WhatIfPreference) {
        $more = if ($problems) { "; $problems site(s) would be skipped (path missing/pool missing)" } else { '' }
        Complete-Run "WHATIF: would rotate machine keys for $count site(s)/app(s)$more"
    }
    if ($problems -gt 0) {
        Complete-Run "KEYS NOT ROTATED: $count site(s)/app(s) rotated, $problems site(s) skipped (path missing/pool missing), rotate them by hand" 1
    }
    if ($count -eq 0) {
        # Recorded so later runs without -RotateKeys report OK for this host
        Set-RotationMarker
        Complete-Run 'OK: patched, no site uses a managed (ASP.NET) app pool, nothing to rotate'
    }
    Complete-Run "OK: patched, machine keys rotated for $count site(s)/app(s)"
}
catch {
    Complete-Run "FAILED: $($_.Exception.Message)" 1
}
}

# Dot-sourcing (Pester) loads the functions without running anything
if ($MyInvocation.InvocationName -ne '.') { Invoke-Main }
