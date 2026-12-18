<#
.SYNOPSIS
    Pester tests for Update-IISServer.ps1. Runs on any OS: Windows-only
    commands are stubbed and mocked, nothing touches the machine.
.NOTES
    Author:  André
    Created: 2026-12-15
    Run:     Invoke-Pester ./tests
#>

BeforeAll {
    $ScriptPath = Join-Path $PSScriptRoot '..' 'scripts' 'Update-IISServer.ps1'

    # Stubs for commands that only exist on Windows, so they can be mocked
    function Get-Service { [CmdletBinding()] param([string]$Name) }
    function Get-HotFix { [CmdletBinding()] param([string]$Id) }
    function Add-WindowsPackage { param([switch]$Online, $PackagePath, [switch]$NoRestart) }
    function Start-BitsTransfer { param($Source, $Destination) }
    function Get-AuthenticodeSignature { param($FilePath) }
    function Get-Website { }
    function Get-WebApplication { param($Site) }
    function Set-WebConfigurationProperty { param($PSPath, $Filter, $Name, $Value) }
    function Get-WebConfigurationProperty { param($PSPath, $Filter, $Name) }
    function iisreset.exe { }
    function expand.exe { }
    function dism.exe { $global:LASTEXITCODE = $script:DismExit }
    function Ninja-Property-Set { }

    . $ScriptPath
    $ErrorActionPreference = 'Stop'
}

Describe 'Get-Fingerprint' {
    It 'returns the first four SHA-256 bytes as hex' {
        Get-Fingerprint 'abc' | Should -Be 'BA7816BF'
    }
}

Describe 'New-HexKey' {
    It 'returns two hex characters per byte' {
        New-HexKey 64 | Should -Match '^[0-9A-F]{128}$'
    }
    It 'returns a new key every time' {
        New-HexKey 32 | Should -Not -Be (New-HexKey 32)
    }
}

Describe 'Test-ServicingBusy' {
    BeforeEach { Mock Start-Sleep { } }

    It 'is false when TiWorker is not running' {
        Mock Get-Process { }
        Test-ServicingBusy | Should -BeFalse
        Should -Invoke Start-Sleep -Times 0
    }
    It 'is true when TiWorker uses CPU' {
        Mock Get-Process { [pscustomobject]@{ Id = 1; CPU = 10 } } -ParameterFilter { $Name -eq 'TiWorker' }
        Mock Get-Process { [pscustomobject]@{ Id = 1; CPU = 11 } } -ParameterFilter { $Id -eq 1 }
        Test-ServicingBusy | Should -BeTrue
    }
    It 'is false when TiWorker is idle' {
        Mock Get-Process { [pscustomobject]@{ Id = 1; CPU = 10 } } -ParameterFilter { $Name -eq 'TiWorker' }
        Mock Get-Process { [pscustomobject]@{ Id = 1; CPU = 10.1 } } -ParameterFilter { $Id -eq 1 }
        Test-ServicingBusy | Should -BeFalse
    }
}

Describe 'Test-ServicingIdle' {
    BeforeEach { Mock Start-Sleep { } }

    It 'is false while DISM runs' {
        Mock Get-Process { [pscustomobject]@{ Name = 'dism' } } -ParameterFilter { $Name -contains 'dism' }
        Mock Test-ServicingBusy { $false }
        Test-ServicingIdle | Should -BeFalse
    }
    It 'is false while TiWorker uses CPU' {
        Mock Get-Process { }
        Mock Test-ServicingBusy { $true }
        Test-ServicingIdle | Should -BeFalse
    }
    It 'is true with a lingering TiWorker that does not use CPU' {
        Mock Get-Process { }
        Mock Test-ServicingBusy { $false }
        Test-ServicingIdle | Should -BeTrue
    }
}

Describe 'Invoke-Wusa' {
    BeforeEach {
        $script:Polls = 0
        Mock Start-Process { $o = [pscustomobject]@{ ExitCode = 0; Id = 42 }
            $o | Add-Member ScriptProperty HasExited { $script:Polls -ge $script:ExitAfter }; $o }
        Mock Start-Sleep { $script:Polls++ }
        Mock Stop-Process { }
    }

    It 'resets the idle counter when servicing becomes busy' {
        # 39 idle polls, one busy poll, then 29 idle polls before wusa exits: never 40 in a row
        $script:ExitAfter = 70
        Mock Test-ServicingIdle { $script:Polls -ne 40 }
        $r = Invoke-Wusa 'x.msu'
        $r.Hung | Should -BeFalse
        $r.ExitCode | Should -Be 0
        Should -Invoke Stop-Process -Times 0
    }
    It 'stops wusa after 20 idle minutes' {
        $script:ExitAfter = 1000
        Mock Test-ServicingIdle { $true }
        $r = Invoke-Wusa 'x.msu'
        $r.Hung | Should -BeTrue
        Should -Invoke Start-Sleep -Times 40
        Should -Invoke Stop-Process -Times 1 -ParameterFilter { $Id -eq 42 }
    }
    It 'stops wusa after 120 minutes in total even while servicing works' {
        $script:ExitAfter = 1000
        Mock Test-ServicingIdle { $false }
        $r = Invoke-Wusa 'x.msu'
        $r.Hung | Should -BeTrue
        $r.ExitCode | Should -BeNullOrEmpty
        Should -Invoke Start-Sleep -Times 240
        Should -Invoke Stop-Process -Times 1 -ParameterFilter { $Id -eq 42 }
    }
}

Describe 'Remove-WorkDir' {
    BeforeEach { Mock Write-Warning { } }

    It 'removes a normal work folder' {
        $WorkDir = Join-Path $TestDrive 'work'
        New-Item $WorkDir -ItemType Directory | Out-Null
        Remove-WorkDir
        Test-Path $WorkDir | Should -BeFalse
    }
    It 'refuses <Path>' -ForEach @(@{ Path = '/' }, @{ Path = '/tmp' }) {
        $WorkDir = $Path
        Mock Test-Path { $true }
        Mock Remove-Item { }
        Remove-WorkDir
        Should -Invoke Remove-Item -Times 0
        Should -Invoke Write-Warning -Times 1
    }
}

Describe 'Install-CatalogPackage' {
    BeforeEach {
        $WorkDir = $TestDrive
        $script:DismExit = 0
        $script:SearchHtml = "<a id='aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee_link' href='#'>2026-12 Cumulative Update for Windows Server 2019 for x64-based Systems (KB5143582)</a>"
        Mock Invoke-WebRequest { [pscustomobject]@{ Content = $script:SearchHtml } } -ParameterFilter { $Uri -like '*Search.aspx*' }
        Mock Invoke-WebRequest { [pscustomobject]@{ Content = "downloadInformation[0].files[0].url = 'https://catalog.example/windows10.0-kb5143582-x64_abc.msu';" } } -ParameterFilter { $Uri -like '*DownloadDialog*' }
        Mock Start-BitsTransfer { }
        Mock Get-AuthenticodeSignature { [pscustomobject]@{ Status = 'Valid'; SignerCertificate = [pscustomobject]@{ Subject = 'CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US' } } }
        Mock Get-ChildItem { [pscustomobject]@{ FullName = 'pkg.msu' } } -ParameterFilter { $Filter -like '*.msu' }
        Mock Get-ChildItem { [pscustomobject]@{ FullName = 'pkg.cab' } } -ParameterFilter { $Filter -like '*.cab' }
        $script:WusaQueue = New-Object System.Collections.Queue
        Mock Start-Process {
            $code = if ($script:WusaQueue.Count) { $script:WusaQueue.Dequeue() } else { $script:WusaExit }
            [pscustomobject]@{ ExitCode = $code; HasExited = $true; Id = 42 }
        }
        Mock expand.exe { }
        Mock dism.exe { $global:LASTEXITCODE = $script:DismExit }
        Mock Write-Step { }
    }

    It 'accepts wusa exit code <Code>' -ForEach @(@{ Code = 0 }, @{ Code = 3010 }, @{ Code = 2359302 }) {
        $script:WusaExit = $Code
        { Install-CatalogPackage 'KB5143582' } | Should -Not -Throw
        Should -Invoke Start-Process -Times 1
        Should -Invoke dism.exe -Times 0
    }
    It 'falls back to DISM when wusa refuses with <Code>' -ForEach @(@{ Code = -2145124329 }, @{ Code = -2145124330 }) {
        $script:WusaExit = $Code
        { Install-CatalogPackage 'KB5143582' } | Should -Not -Throw
        Should -Invoke dism.exe -Times 1
    }
    It 'throws when DISM fails in the fallback' {
        $script:WusaExit = -2145124329
        $script:DismExit = 87
        { Install-CatalogPackage 'KB5143582' } | Should -Throw '*DISM exit code 87*'
    }
    It 'repairs the component store and retries when wusa returns <Code>' -ForEach @(@{ Code = 14081 }, @{ Code = -2147010815 }) {
        $script:WusaQueue.Enqueue($Code)
        $script:WusaExit = 0
        { Install-CatalogPackage 'KB5143582' } | Should -Not -Throw
        Should -Invoke dism.exe -Times 1 -ParameterFilter { $args -contains '/RestoreHealth' }
        Should -Invoke Start-Process -Times 2
    }
    It 'throws when the component store repair fails' {
        $script:WusaExit = 14081
        $script:DismExit = 1726
        { Install-CatalogPackage 'KB5143582' } | Should -Throw '*component store repair failed*'
        Should -Invoke Start-Process -Times 1
    }
    It 'throws when the error remains after the repair' {
        $script:WusaExit = 14081
        { Install-CatalogPackage 'KB5143582' } | Should -Throw '*still 0x80073701*'
        Should -Invoke Start-Process -Times 2
    }
    It 'stops a wusa that hangs with servicing idle and falls back to DISM' {
        Mock Start-Process { [pscustomobject]@{ ExitCode = $null; HasExited = $false; Id = 42 } }
        Mock Start-Sleep { }
        Mock Test-ServicingIdle { $true }
        Mock Stop-Process { }
        { Install-CatalogPackage 'KB5143582' } | Should -Not -Throw
        Should -Invoke Stop-Process -Times 1 -ParameterFilter { $Id -eq 42 }
        Should -Invoke dism.exe -Times 1 -ParameterFilter { $args -contains '/Add-Package' }
        Should -Invoke Start-Sleep -Times 40
    }
    It 'keeps waiting while servicing works and never stops wusa' {
        $script:Polls = 0
        Mock Start-Process { $o = [pscustomobject]@{ ExitCode = 0; Id = 42 }
            $o | Add-Member ScriptProperty HasExited { $script:Polls -ge 100 }; $o }
        Mock Start-Sleep { $script:Polls++ }
        Mock Test-ServicingIdle { $false }
        Mock Stop-Process { }
        { Install-CatalogPackage 'KB5143582' } | Should -Not -Throw
        Should -Invoke Stop-Process -Times 0
        Should -Invoke dism.exe -Times 0
    }
    It 'throws a clear message on 0x80240009' {
        $script:WusaExit = -2145124343
        { Install-CatalogPackage 'KB5143582' } | Should -Throw '*another operation in progress*'
    }
    It 'throws on any other wusa exit code' {
        $script:WusaExit = 5
        { Install-CatalogPackage 'KB5143582' } | Should -Throw '*wusa exit code 5*'
    }
    It 'throws when the catalog has no server x64 package' {
        $script:SearchHtml = "<a id='aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee_link'>Update for Windows 11 for ARM64</a>"
        { Install-CatalogPackage 'KB5143582' } | Should -Throw '*not found in catalog*'
    }
    It 'throws on an invalid signature and does not install' {
        Mock Get-AuthenticodeSignature { [pscustomobject]@{ Status = 'HashMismatch' } }
        { Install-CatalogPackage 'KB5143582' } | Should -Throw '*invalid signature*'
        Should -Invoke Start-Process -Times 0
    }
    It 'throws when the signer is not Microsoft and does not install' {
        Mock Get-AuthenticodeSignature { [pscustomobject]@{ Status = 'Valid'; SignerCertificate = [pscustomobject]@{ Subject = 'CN=Someone Else' } } }
        { Install-CatalogPackage 'KB5143582' } | Should -Throw '*invalid signature*'
        Should -Invoke Start-Process -Times 0
    }
    It 'throws when a valid signature has no signer certificate' {
        Mock Get-AuthenticodeSignature { [pscustomobject]@{ Status = 'Valid'; SignerCertificate = $null } }
        { Install-CatalogPackage 'KB5143582' } | Should -Throw '*invalid signature*'
    }
    It 'installs with Add-WindowsPackage on Server 2025 and never uses wusa' {
        Mock Get-OsBuild { 26100 }
        Mock Add-WindowsPackage { }
        { Install-CatalogPackage 'KB5143582' } | Should -Not -Throw
        Should -Invoke Add-WindowsPackage -Times 1 -ParameterFilter { $Online -and $PackagePath -eq 'pkg.msu' }
        Should -Invoke Start-Process -Times 0
        Should -Invoke dism.exe -Times 0
    }
    It 'uses wusa below build 26100' {
        Mock Get-OsBuild { 17763 }
        Mock Add-WindowsPackage { }
        $script:WusaExit = 0
        Install-CatalogPackage 'KB5143582'
        Should -Invoke Add-WindowsPackage -Times 0
        Should -Invoke Start-Process -Times 1
    }
    It 'downloads and installs nothing with -WhatIf' {
        Install-CatalogPackage 'KB5143582' -WhatIf
        Should -Invoke Start-BitsTransfer -Times 0
        Should -Invoke Start-Process -Times 0
    }
}

Describe 'Update-MachineKeys' {
    BeforeEach {
        $BackupDir = Join-Path $TestDrive 'backup'
        $NoIisReset = $false
        $script:Written = @{}
        $script:Sites = @([pscustomobject]@{ name = 'Web'; applicationPool = 'NetPool'; physicalPath = '/inetpub/web' })
        $script:Pools = @{ NetPool = 'v4.0'; OldPool = 'v2.0'; NoManaged = '' }
        Mock Import-Module { } -ParameterFilter { $Name -eq 'WebAdministration' }
        Mock Get-Website { $script:Sites }
        Mock Get-WebApplication { }
        Mock Get-Item { $n = ($Path -split '\\')[-1]; if ($script:Pools.ContainsKey($n)) { [pscustomobject]@{ managedRuntimeVersion = $script:Pools[$n] } } } -ParameterFilter { $Path -like 'IIS:\AppPools\*' }
        Mock Test-Path { $true }
        Mock New-Item { }
        Mock Copy-Item { }
        Mock Set-ItemProperty { }
        Mock Set-WebConfigurationProperty { $script:Written["$PSPath|$Name"] = $Value }
        Mock Get-WebConfigurationProperty { [pscustomobject]@{ Value = $script:Written["$PSPath|$Name"] } }
        Mock iisreset.exe { }
        Mock Write-Host { }
        Mock Write-Warning { }
    }

    It 'rotates a managed site, records the marker and restarts IIS' {
        $r = Update-MachineKeys
        $r.Rotated | Should -Be 1
        $r.Problems | Should -Be 0
        $script:Written['IIS:\Sites\Web|validationKey'] | Should -Match '^[0-9A-F]{128}$'
        $script:Written['IIS:\Sites\Web|decryptionKey'] | Should -Match '^[0-9A-F]{64}$'
        $script:Written['IIS:\Sites\Web|validation'] | Should -Be 'HMACSHA256'
        Should -Invoke Copy-Item -Times 1
        Should -Invoke Set-ItemProperty -Times 1 -ParameterFilter { $Name -eq 'MachineKeysRotated' }
        Should -Invoke iisreset.exe -Times 1
    }
    It 'includes applications under a site' {
        Mock Get-WebApplication { [pscustomobject]@{ path = '/api'; applicationPool = 'NetPool'; PhysicalPath = '/inetpub/api' } }
        (Update-MachineKeys).Rotated | Should -Be 2
        $script:Written.Keys | Should -Contain 'IIS:\Sites\Web\api|validationKey'
    }
    It 'skips app pools without a managed runtime and reports zero' {
        $script:Sites[0].applicationPool = 'NoManaged'
        $r = Update-MachineKeys
        $r.Rotated | Should -Be 0
        $r.Problems | Should -Be 0
        Should -Invoke Set-ItemProperty -Times 0
        Should -Invoke iisreset.exe -Times 0
    }
    It 'uses SHA1 for a v2.0 app pool and HMACSHA256 for v4.0' {
        $script:Sites[0].applicationPool = 'OldPool'
        Mock Get-WebApplication { [pscustomobject]@{ path = '/api'; applicationPool = 'NetPool'; PhysicalPath = '/inetpub/api' } }
        Update-MachineKeys | Out-Null
        $script:Written['IIS:\Sites\Web|validation'] | Should -Be 'SHA1'
        $script:Written['IIS:\Sites\Web|decryption'] | Should -Be 'AES'
        $script:Written['IIS:\Sites\Web\api|validation'] | Should -Be 'HMACSHA256'
    }
    It 'counts a missing app pool as a problem and does not abort' {
        $script:Sites[0].applicationPool = 'Gone'
        $r = Update-MachineKeys
        $r.Rotated | Should -Be 0
        $r.Problems | Should -Be 1
        Should -Invoke Set-ItemProperty -Times 0
    }
    It 'counts a missing path as a problem and does not record the marker when others were rotated' {
        Mock Get-WebApplication { [pscustomobject]@{ path = '/api'; applicationPool = 'NetPool'; PhysicalPath = '/inetpub/gone' } }
        Mock Test-Path { $Path -notlike '*gone*' }
        $r = Update-MachineKeys
        $r.Rotated | Should -Be 1
        $r.Problems | Should -Be 1
        Should -Invoke Set-ItemProperty -Times 0
        Should -Invoke iisreset.exe -Times 1
    }
    It 'skips Exchange and SharePoint' {
        $script:Sites[0].physicalPath = 'C:\Program Files\Microsoft\Exchange Server\V15\FrontEnd\HttpProxy\owa'
        $r = Update-MachineKeys
        $r.Rotated | Should -Be 0
        $r.Problems | Should -Be 0
        Should -Invoke Set-WebConfigurationProperty -Times 0
    }
    It 'does not look up the app pool of an Exchange site' {
        $script:Sites[0].applicationPool = 'Gone'
        $script:Sites[0].physicalPath = 'C:\Program Files\Microsoft\Exchange Server\V15\owa'
        (Update-MachineKeys).Problems | Should -Be 0
    }
    It 'does not restart IIS with -NoIisReset' {
        $NoIisReset = $true
        (Update-MachineKeys).Rotated | Should -Be 1
        Should -Invoke iisreset.exe -Times 0
    }
    It 'counts but changes nothing with -WhatIf' {
        (Update-MachineKeys -WhatIf).Rotated | Should -Be 1
        Should -Invoke Set-WebConfigurationProperty -Times 0
        Should -Invoke Set-ItemProperty -Times 0
        Should -Invoke iisreset.exe -Times 0
    }
    It 'throws when the written key does not read back' {
        Mock Get-WebConfigurationProperty { [pscustomobject]@{ Value = 'OLD' } }
        { Update-MachineKeys } | Should -Throw '*Verification failed*'
    }
}

Describe 'Main flow' {
    BeforeAll {
        # Complete-Run exits; record the first call and stop instead
        Mock Complete-Run {
            $script:Runs.Add([pscustomobject]@{ Status = $Status; Code = $Code })
            throw 'COMPLETE-RUN'
        }
        Mock Get-ItemProperty {
            [pscustomobject]@{ CurrentBuildNumber = "$($Srv.Build)"; UBR = $Srv.Ubr; InstallationType = $Srv.Type; ProductName = $Srv.Product; DisplayVersion = $Srv.Version }
        } -ParameterFilter { $Path -like '*Windows NT\CurrentVersion' }
        Mock Get-ItemProperty { [pscustomobject]@{ Release = $Srv.Release } } -ParameterFilter { $Path -like '*NDP\v4\Full' }
        Mock Get-ItemProperty { [pscustomobject]@{ Install = $Srv.Net35 } } -ParameterFilter { $Path -like '*NDP\v3.5' }
        Mock Get-ItemProperty { [pscustomobject]@{ MachineKeysRotated = $Srv.Rotated } } -ParameterFilter { $Path -like '*ServerPatching' }
        Mock Get-Service { if ($Srv.IIS) { [pscustomobject]@{ Name = 'W3SVC' } } }
        Mock Get-HotFix { if ($Srv.HotFixes -contains $Id) { [pscustomobject]@{ HotFixID = $Id; InstalledOn = $Srv.InstalledOn } } }
        Mock Set-RotationMarker { $script:MarkerSet = $true }
        Mock Get-SystemWebVersion { if ($Srv.Web) { [version]$Srv.Web } }
        Mock Get-Process { if ($Srv.WusaRunning) { [pscustomobject]@{ Name = 'wusa' } } } -ParameterFilter { $Name -eq 'wusa' }
        Mock Test-ServicingBusy { $Srv.Busy }
        Mock Test-RebootPending { $Srv.RebootPending }
        Mock Get-PSDrive { [pscustomobject]@{ Free = $Srv.FreeGB * 1GB } }
        Mock Install-CatalogPackage {
            if ($Srv.Fail -contains $Kb) { throw "download failed for $Kb" }
            $Srv.Installed.Add($Kb)
            $script:Products = $Product
        }
        Mock Update-MachineKeys { [pscustomobject]@{ Rotated = $Srv.Rotatable; Problems = $Srv.Problems } }
        Mock Write-Step { }
        Mock Write-Warning { }

        function Invoke-Run {
            $script:Runs = [System.Collections.Generic.List[object]]::new()
            $script:MarkerSet = $false
            try { Invoke-Main } catch { if ("$_" -ne 'COMPLETE-RUN') { throw } }
            $script:Runs[0]
        }
        function New-Server {
            param($Build = 17763, $Ubr = 9487, $Release = 528040, $Web = '4.8.4700.0')
            @{
                Build = $Build; Ubr = $Ubr; Type = 'Server'; Product = 'Windows Server'
                Release = $Release; Web = $Web; IIS = $true; HotFixes = @(); Fail = @()
                WusaRunning = $false; Busy = $false; RebootPending = $false; FreeGB = 50
                Rotated = $null; Rotatable = 2; Problems = 0; Version = $null; Net35 = 0; InstalledOn = $null
                Installed = [System.Collections.Generic.List[string]]::new()
            }
        }
    }

    BeforeEach {
        $env:SystemDrive = 'C:'
        $WorkDir = Join-Path $TestDrive 'work'
        $RotateKeys = $false; $Force = $false; $IncludeNonIIS = $false
        $WhatIfPreference = $false
    }

    Context 'Skips' {
        It 'skips 2012 R2 and says to isolate or migrate' {
            $Srv = New-Server -Build 9600
            $r = Invoke-Run
            $r.Status | Should -BeLike 'SKIPPED: unsupported OS*isolate or migrate*'
            $r.Code | Should -Be 0
        }
        It 'fails on 2008 R2 / Windows 7 build <Build> with PowerShell 3.0 or later' -ForEach @(@{ Build = 7600 }, @{ Build = 7601 }) {
            $Srv = New-Server -Build $Build; $Srv.Product = 'Windows Server 2008 R2 Standard'
            $r = Invoke-Run
            $r.Status | Should -Be "FAILED: unsupported OS (Windows Server 2008 R2 Standard, build $Build), no Microsoft update listed, isolate or migrate"
            $r.Code | Should -Be 1
        }
        It 'skips a client release out of servicing' {
            $Srv = New-Server -Build 22621; $Srv.Type = 'Client'
            (Invoke-Run).Status | Should -BeLike 'SKIPPED: unsupported OS*upgrade*'
        }
        It 'skips build 20348 as a client' {
            $Srv = New-Server -Build 20348; $Srv.Type = 'Client'
            (Invoke-Run).Status | Should -BeLike 'SKIPPED: unsupported OS*'
        }
        It 'skips a client build on a server' {
            $Srv = New-Server -Build 19045
            (Invoke-Run).Status | Should -BeLike 'SKIPPED: unsupported OS*'
        }
        It 'patches a client without IIS' {
            $Srv = New-Server -Build 19045 -Ubr 7000; $Srv.Type = 'Client'; $Srv.IIS = $false
            (Invoke-Run).Status | Should -BeLike 'REBOOT REQUIRED*'
        }
        It 'skips a server without IIS' {
            $Srv = New-Server; $Srv.IIS = $false
            (Invoke-Run).Status | Should -Be 'SKIPPED: no IIS'
        }
        It 'patches a server without IIS with -IncludeNonIIS' {
            $Srv = New-Server; $Srv.IIS = $false
            $IncludeNonIIS = $true
            (Invoke-Run).Status | Should -BeLike 'REBOOT REQUIRED*'
        }
    }

    Context 'Queue per OS and .NET release' {
        It '<Name> queues <Expected>' -ForEach @(
            @{ Name = '2016, .NET 4.8';   Build = 14393; Ubr = 9000;  Release = 528040; Expected = 'KB5134638', 'KB5143581', 'KB5137295' }
            @{ Name = '2016, .NET 4.7.2'; Build = 14393; Ubr = 9000;  Release = 461808; Expected = 'KB5134638', 'KB5143581' }
            @{ Name = '2019, .NET 4.7.2'; Build = 17763; Ubr = 9487;  Release = 461808; Expected = 'KB5143582', 'KB5137290' }
            @{ Name = '2019, .NET 4.8';   Build = 17763; Ubr = 9487;  Release = 528040; Expected = 'KB5143582', 'KB5137289' }
            @{ Name = '2022, .NET 4.8';   Build = 20348; Ubr = 5870;  Release = 528449; Expected = 'KB5143584', 'KB5137287' }
            @{ Name = '2022, .NET 4.8.1'; Build = 20348; Ubr = 5870;  Release = 533320; Expected = 'KB5143584', 'KB5137284' }
            @{ Name = '2025, .NET 4.8.1'; Build = 26100; Ubr = 30000; Release = 533509; Expected = 'KB5143580', 'KB5137282' }
            @{ Name = 'Win10 1607, .NET 4.8'; Build = 14393; Ubr = 9000; Release = 528040; Type = 'Client'; Expected = 'KB5134638', 'KB5143581', 'KB5137295' }
            @{ Name = 'Win10 1809, .NET 4.7.2'; Build = 17763; Ubr = 9487; Release = 461808; Type = 'Client'; Expected = 'KB5143582', 'KB5137290' }
            @{ Name = 'Win10 21H2, .NET 4.8'; Build = 19044; Ubr = 7900; Release = 528372; Type = 'Client'; Expected = 'KB5143583', 'KB5137288' }
            @{ Name = 'Win10 22H2, .NET 4.8.1'; Build = 19045; Ubr = 7900; Release = 533320; Type = 'Client'; Expected = 'KB5143583', 'KB5137285' }
            @{ Name = 'Win11 23H2, .NET 4.8.1'; Build = 22631; Ubr = 6000; Release = 533320; Type = 'Client'; Expected = 'KB5137286' }
            @{ Name = 'Win11 24H2, .NET 4.8.1'; Build = 26100; Ubr = 10248; Release = 533509; Type = 'Client'; Expected = 'KB5143579', 'KB5137282' }
            @{ Name = 'Win11 25H2, .NET 4.8.1'; Build = 26200; Ubr = 10000; Release = 533509; Type = 'Client'; Expected = 'KB5143579', 'KB5137282' }
            @{ Name = 'Win11 26H2, .NET 4.8.1'; Build = 26300; Ubr = 10000; Release = 533509; Type = 'Client'; Expected = 'KB5143579', 'KB5137299' }
            @{ Name = 'Win11 26H1, .NET 4.8.1'; Build = 28000; Ubr = 3700; Release = 533509; Type = 'Client'; Expected = 'KB5143578', 'KB5137297' }
        ) {
            $Srv = New-Server -Build $Build -Ubr $Ubr -Release $Release -Web '4.7.0.0'
            if ($Type) { $Srv.Type = $Type }
            $r = Invoke-Run
            $Srv.Installed | Should -Be $Expected
            $r.Status | Should -Be "REBOOT REQUIRED: installed $($Expected -join ', '); run again after restart"
            $r.Code | Should -Be 0
        }
        It 'treats hotpatch build <Ubr> on <Type> <Build> as patched' -ForEach @(
            @{ Build = 26100; Ubr = 33922; Type = 'Server' }
            @{ Build = 26100; Ubr = 33923; Type = 'Server' }
            @{ Build = 26100; Ubr = 10187; Type = 'Client' }
            @{ Build = 26300; Ubr = 10191; Type = 'Client' }
        ) {
            $Srv = New-Server -Build $Build -Ubr $Ubr -Release 533509 -Web '4.8.9366.0'; $Srv.Type = $Type
            (Invoke-Run).Status | Should -BeLike '*: patched (build*'
            $Srv.Installed.Count | Should -Be 0
        }
        It 'does not take the standard build before the fix for a hotpatch (<Type> <Ubr>)' -ForEach @(
            @{ Ubr = 34029; Type = 'Server'; Kb = 'KB5143580' }
            @{ Ubr = 33917; Type = 'Server'; Kb = 'KB5143580' }
            @{ Ubr = 10248; Type = 'Client'; Kb = 'KB5143579' }
        ) {
            $Srv = New-Server -Build 26100 -Ubr $Ubr -Release 533509 -Web '4.8.9366.0'; $Srv.Type = $Type
            $null = Invoke-Run
            $Srv.Installed | Should -Be @($Kb)
        }
        It 'searches the catalog by client version and architecture' {
            $Srv = New-Server -Build 26200 -Ubr 10000 -Release 533509 -Web '4.8.9366.0'; $Srv.Type = 'Client'; $Srv.Version = '25H2'
            $env:PROCESSOR_ARCHITECTURE = 'ARM64'
            try { $null = Invoke-Run } finally { $env:PROCESSOR_ARCHITECTURE = $null }
            $script:Products[0] | Should -Be 'windows 1[01],? version 25H2\b.*arm64'
            $script:Products[-1] | Should -Be 'windows 1[01].*arm64'
        }
        It 'searches server titles on a server' {
            $Srv = New-Server
            $null = Invoke-Run
            $script:Products | Should -Be @('server.*x64')
        }
        It 'adds the separate .NET 3.5 update on 26H1 when 3.5 is on' {
            $Srv = New-Server -Build 28000 -Ubr 3782 -Release 533509 -Web '4.8.9366.0'; $Srv.Type = 'Client'; $Srv.Net35 = 1
            $null = Invoke-Run
            $Srv.Installed | Should -Be @('KB5138063')
        }
        It 'leaves .NET 3.5 alone on 26H1 when 3.5 is off or already updated' {
            $Srv = New-Server -Build 28000 -Ubr 3782 -Release 533509 -Web '4.8.9366.0'; $Srv.Type = 'Client'
            (Invoke-Run).Status | Should -BeLike '*: patched (build*'
            $Srv.Net35 = 1; $Srv.HotFixes = @('KB5138063')
            (Invoke-Run).Status | Should -BeLike '*: patched (build*'
            $Srv.Installed.Count | Should -Be 0
        }
        It 'fails on Windows 11 23H2 with IIS, which has no IIS update' {
            $Srv = New-Server -Build 22631 -Ubr 6000 -Release 533320 -Web '4.8.9366.0'; $Srv.Type = 'Client'; $Srv.Version = '23H2'
            $r = Invoke-Run
            $r.Status | Should -BeLike 'FAILED: IIS is installed but Microsoft has no IIS update*23H2*upgrade*'
            $r.Code | Should -Be 1
        }
        It 'reports Windows 11 23H2 without IIS as patched once .NET is' {
            $Srv = New-Server -Build 22631 -Ubr 6000 -Release 533320 -Web '4.8.9366.0'; $Srv.Type = 'Client'; $Srv.IIS = $false
            (Invoke-Run).Status | Should -BeLike 'OK: patched*'
        }
        It 'skips the SSU when it is already installed' {
            $Srv = New-Server -Build 14393 -Ubr 9000; $Srv.HotFixes = @('KB5134638')
            $null = Invoke-Run
            $Srv.Installed | Should -Not -Contain 'KB5134638'
        }
        It 'skips updates that are installed but not yet active' {
            $Srv = New-Server; $Srv.HotFixes = @('KB5143582', 'KB5137289'); $Srv.RebootPending = $true
            (Invoke-Run).Status | Should -Be 'REBOOT PENDING: restart, then run again'
            $Srv.Installed.Count | Should -Be 0
        }
    }

    Context 'Checks before installing' {
        It 'fails when wusa is already running' {
            $Srv = New-Server; $Srv.WusaRunning = $true
            $r = Invoke-Run
            $r.Status | Should -Be 'FAILED: wusa already running'
            $r.Code | Should -Be 1
        }
        It 'fails when servicing is busy' {
            $Srv = New-Server; $Srv.Busy = $true
            $r = Invoke-Run
            $r.Status | Should -BeLike 'FAILED: servicing in progress*'
            $r.Code | Should -Be 1
        }
        It 'stops with exit 0 when a restart is pending' {
            $Srv = New-Server; $Srv.RebootPending = $true
            $r = Invoke-Run
            $r.Status | Should -BeLike 'REBOOT PENDING: restart before installing*'
            $r.Code | Should -Be 0
            $Srv.Installed.Count | Should -Be 0
        }
        It 'fails with less than 10 GB free' {
            $Srv = New-Server; $Srv.FreeGB = 4
            $r = Invoke-Run
            $r.Status | Should -BeLike 'FAILED: only 4*GB free'
            $r.Code | Should -Be 1
        }
    }

    Context 'Installing' {
        It 'reports WHATIF and exit 0 with -WhatIf' {
            $Srv = New-Server
            $WhatIfPreference = $true
            $r = Invoke-Run
            $r.Status | Should -Be 'WHATIF: would install KB5143582, KB5137289'
            $r.Code | Should -Be 0
        }
        It 'continues when the SSU fails' {
            $Srv = New-Server -Build 14393 -Ubr 9000; $Srv.Fail = @('KB5134638')
            (Invoke-Run).Status | Should -BeLike 'REBOOT REQUIRED: installed KB5143581, KB5137295;*'
        }
        It 'notes a later failure after an earlier install' {
            $Srv = New-Server; $Srv.Fail = @('KB5137289')
            (Invoke-Run).Status | Should -Be 'REBOOT REQUIRED: installed KB5143582; KB5137289 not installed, run again after restart'
        }
        It 'still reports REBOOT REQUIRED when the work folder cannot be removed' {
            $Srv = New-Server
            Mock Remove-WorkDir { }
            $r = Invoke-Run
            $r.Status | Should -BeLike 'REBOOT REQUIRED*'
            $r.Code | Should -Be 0
            Should -Invoke Remove-WorkDir -Times 1
        }
        It 'fails when the first update fails' {
            $Srv = New-Server; $Srv.Fail = @('KB5143582')
            $r = Invoke-Run
            $r.Status | Should -Be 'FAILED: download failed for KB5143582'
            $r.Code | Should -Be 1
        }
    }

    Context 'Patched server' {
        BeforeEach { $Srv = New-Server -Ubr 9625 -Web '4.8.4813.0' }

        It 'reports KEYS NOT ROTATED (exit 1) on an IIS server whose keys were never rotated' {
            $r = Invoke-Run
            $r.Status | Should -Be 'KEYS NOT ROTATED: patched (build 17763.9625, System.Web 4.8.4813.0), machine keys never rotated by this script; run with -RotateKeys'
            $r.Code | Should -Be 1
            Should -Invoke Update-MachineKeys -Times 0
        }
        It 'reports KEYS NOT ROTATED when the last rotation is older than the update' {
            $Srv.HotFixes = @('KB5143582'); $Srv.InstalledOn = [datetime]'2026-12-15'; $Srv.Rotated = '2025-06-01T10:00:00'
            $r = Invoke-Run
            $r.Status | Should -BeLike 'KEYS NOT ROTATED:*last rotated 2025-06-01T10:00:00 (update installed 2026-12-15); run with -RotateKeys'
            $r.Code | Should -Be 1
        }
        It 'reports OK when the keys were rotated on or after the update day' {
            $Srv.HotFixes = @('KB5143582', 'KB5137289'); $Srv.InstalledOn = [datetime]'2026-12-15'; $Srv.Rotated = '2026-12-15T12:07:00'
            $r = Invoke-Run
            $r.Status | Should -Be 'OK: patched (build 17763.9625, System.Web 4.8.4813.0), keys rotated 2026-12-15T12:07:00 (update installed 2026-12-15)'
            $r.Code | Should -Be 0
        }
        It 'accepts a recorded rotation when no fix KB is listed (superseded by a later update)' {
            $Srv.Rotated = '2026-12-15T12:07:00'
            (Invoke-Run).Code | Should -Be 0
        }
        It 'reports OK without IIS, where there are no keys to rotate' {
            $Srv.IIS = $false; $IncludeNonIIS = $true
            $r = Invoke-Run
            $r.Status | Should -Be 'OK: patched (build 17763.9625, System.Web 4.8.4813.0)'
            $r.Code | Should -Be 0
        }
        It 'fails when System.Web is still old although the update is installed' {
            $Srv.Web = '4.8.4700.0'; $Srv.HotFixes = @('KB5137289')
            $r = Invoke-Run
            $r.Status | Should -BeLike 'FAILED: System.Web 4.8.4700.0 is below 4.8.4813.0*'
            $r.Code | Should -Be 1
        }
        It 'rotates keys with -RotateKeys' {
            $RotateKeys = $true
            (Invoke-Run).Status | Should -Be 'OK: patched, machine keys rotated for 2 site(s)/app(s)'
        }
        It 'does not rotate twice without -Force' {
            $RotateKeys = $true; $Srv.Rotated = '2026-12-15T12:07:00'
            (Invoke-Run).Status | Should -BeLike 'OK: patched, keys already rotated 2026-12-15T12:07:00*'
            Should -Invoke Update-MachineKeys -Times 0
        }
        It 'rotates again with -RotateKeys when the last rotation is older than the update' {
            $RotateKeys = $true; $Srv.HotFixes = @('KB5143582'); $Srv.InstalledOn = [datetime]'2026-12-15'; $Srv.Rotated = '2025-06-01T10:00:00'
            (Invoke-Run).Status | Should -Be 'OK: patched, machine keys rotated for 2 site(s)/app(s)'
            Should -Invoke Update-MachineKeys -Times 1
        }
        It 'rotates again with -Force' {
            $RotateKeys = $true; $Force = $true; $Srv.Rotated = '2026-12-15T12:07:00'
            (Invoke-Run).Status | Should -BeLike 'OK: patched, machine keys rotated*'
        }
        It 'reports KEYS NOT ROTATED (exit 1) when some sites were rotated and some skipped' {
            $RotateKeys = $true; $Srv.Rotatable = 3; $Srv.Problems = 2
            $r = Invoke-Run
            $r.Status | Should -Be 'KEYS NOT ROTATED: 3 site(s)/app(s) rotated, 2 site(s) skipped (path missing/pool missing), rotate them by hand'
            $r.Code | Should -Be 1
            $script:MarkerSet | Should -BeFalse
        }
        It 'does not record the marker or report OK when every managed site was skipped' {
            $RotateKeys = $true; $Srv.Rotatable = 0; $Srv.Problems = 1
            $r = Invoke-Run
            $r.Status | Should -BeLike 'KEYS NOT ROTATED: 0 site(s)/app(s) rotated, 1 site(s) skipped*'
            $r.Code | Should -Be 1
            $script:MarkerSet | Should -BeFalse
        }
        It 'mentions skipped sites in the -WhatIf result' {
            $RotateKeys = $true; $WhatIfPreference = $true; $Srv.Problems = 1
            (Invoke-Run).Status | Should -Be 'WHATIF: would rotate machine keys for 2 site(s)/app(s); 1 site(s) would be skipped (path missing/pool missing)'
        }
        It 'does not report zero rotated sites as rotated' {
            $RotateKeys = $true; $Srv.Rotatable = 0
            (Invoke-Run).Status | Should -BeLike 'OK: patched, no site uses a managed*'
            $script:MarkerSet | Should -BeTrue
        }
        It 'reports WHATIF for rotation with -WhatIf' {
            $RotateKeys = $true; $WhatIfPreference = $true
            (Invoke-Run).Status | Should -Be 'WHATIF: would rotate machine keys for 2 site(s)/app(s)'
        }
    }
}

Describe 'PowerShell 2.0 parsing (Server 2008 R2 must get a result line, not a parse error)' {
    BeforeAll {
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($ScriptPath, [ref]$null, [ref]$null)
    }
    It 'uses no -in or -notin (PowerShell 3.0 operators)' {
        $hits = $ast.FindAll({ param($n)
            $n -is [System.Management.Automation.Language.BinaryExpressionAst] -and
            @('In', 'NotIn') -contains $n.Operator.ToString() }, $true)
        @($hits).Count | Should -Be 0
    }
    It 'gives every named attribute argument a value (SupportsShouldProcess=$true)' {
        $hits = $ast.FindAll({ param($n)
            $n -is [System.Management.Automation.Language.NamedAttributeArgumentAst] -and $n.ExpressionOmitted }, $true)
        @($hits | ForEach-Object { $_.Extent.Text }) | Should -BeNullOrEmpty
    }
    It 'stops with FAILED and exit 1 before PowerShell 3.0 code runs' {
        $text = Get-Content $ScriptPath -Raw
        $text | Should -Match '(?s)PSVersion\.Major -lt 3\).*?FAILED: unsupported OS.*?exit 1'
        $text.IndexOf('PSVersion.Major -lt 3') | Should -BeLessThan $text.IndexOf('SecurityProtocolType]::Tls12')
    }
}

Describe 'Complete-Run (separate process, it calls exit)' {
    BeforeAll {
        function Invoke-CompleteRun {
            param([string]$Status, [int]$Code, [switch]$WhatIf, [switch]$NinjaFails)
            $out = Join-Path $TestDrive 'field.txt'
            Remove-Item $out -ErrorAction SilentlyContinue
            $ninja = if ($NinjaFails) { 'Write-Error "field not found"' } else { "Set-Content -LiteralPath '$out' -Value `$args[1]" }
            $cmd = @"
`$env:COMPUTERNAME = 'SRV01'
. '$ScriptPath' -CustomField testField
function Ninja-Property-Set { $ninja }
`$WhatIfPreference = `$$([bool]$WhatIf)
Complete-Run '$Status' $Code
"@
            $stdout = & pwsh -NoProfile -NonInteractive -Command $cmd 2>&1
            [pscustomobject]@{
                ExitCode = $LASTEXITCODE
                Output   = ($stdout | Out-String)
                Field    = if (Test-Path $out) { Get-Content $out -Raw } else { $null }
            }
        }
    }

    It 'prints the result line and exits with the code' {
        $r = Invoke-CompleteRun 'FAILED: test' 1
        $r.ExitCode | Should -Be 1
        $r.Output | Should -Match 'FAILED: test \| SRV01 \| \d\d:\d\d:\d\d'
    }
    It 'writes a dated line to the custom field' {
        $r = Invoke-CompleteRun 'OK: test' 0
        $r.ExitCode | Should -Be 0
        $r.Field | Should -Match '^\d{4}-\d\d-\d\d \d\d:\d\d OK: test \| SRV01 \| '
    }
    It 'writes the custom field during -WhatIf' {
        $r = Invoke-CompleteRun 'WHATIF: test' 0 -WhatIf
        $r.Field | Should -Match 'WHATIF: test'
    }
    It 'warns and keeps the exit code when the field cannot be written' {
        $r = Invoke-CompleteRun 'OK: test' 0 -NinjaFails
        $r.ExitCode | Should -Be 0
        $r.Output | Should -Match 'Could not set custom field testField'
    }
}
