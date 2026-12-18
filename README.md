<div align="center">

# iis-nemesiis-response

**Out-of-band IIS and .NET Framework remediation on Windows Server 2016–2025 and Windows 10/11**

A field report and a single idempotent script for patching, fallback installation
and ASP.NET machine-key rotation — December 2026.

![PowerShell](https://img.shields.io/badge/PowerShell-5.1%2B-5391FE?logo=powershell&logoColor=white)
![Windows Server](https://img.shields.io/badge/Windows%20Server-2016%20%7C%202019%20%7C%202022%20%7C%202025-0078D4?logo=windows&logoColor=white)
![Windows](https://img.shields.io/badge/Windows-10%20%7C%2011-0078D4?logo=windows&logoColor=white)
![CVE](https://img.shields.io/badge/CVE-2026--105519%20%7C%202026--142748-B60205)
![Status](https://img.shields.io/badge/status-field%20report-lightgrey)
![License](https://img.shields.io/badge/license-MIT-green)

[Abstract](#abstract) ·
[Quick start](#quick-start) ·
[Background](#1-background) ·
[Methods](#2-methods) ·
[Results](#3-results) ·
[Script](#4-the-script) ·
[Limitations](#5-limitations) ·
[References](#references)

</div>

---

## Abstract

In December 2026 Microsoft shipped an out-of-band (OOB) security update for an
actively exploited IIS vulnerability (CVE-2026-105519) two days after the regular
.NET Framework update for the ASP.NET code-injection flaw CVE-2026-142748
("NemesIIS"). We remediated four Windows Server hosts (two on 2019, two on 2016) through a
managed RMM platform. On Server 2016 the standard installer (`wusa.exe`) rejected
the package as *not applicable* although DISM accepted the same payload; the
fallback added roughly one hour of unattended installation per host. This report
records the observed behaviour, timings and verification criteria, and provides
one script that patches and, optionally, rotates ASP.NET machine keys.

> **Scope.** A practitioner report from n = 4 hosts in one environment. It is not
> a controlled study and makes no claim about prevalence or root cause.

## Quick start

```powershell
# 1. Dry run: shows what would be installed or rotated, changes nothing
.\scripts\Update-IISServer.ps1 -RotateKeys -WhatIf

# 2. Run. Installs what is missing and never restarts the server.
.\scripts\Update-IISServer.ps1 -RotateKeys

# 3. Restart when it says REBOOT REQUIRED, then run it again.
#    The second run verifies the fix and rotates the machine keys.
.\scripts\Update-IISServer.ps1 -RotateKeys
```

Run elevated. Test on one host first. See [Limitations](#5-limitations).

| Output prefix | Meaning |
|---|---|
| `OK:` | Patched. On a host with IIS also: machine keys rotated on or after the day the update was installed |
| `KEYS NOT ROTATED:` | Patched, but IIS runs with keys that predate the update; exit code 1. Run with `-RotateKeys`. Also when a managed site could not be rotated (path or app pool missing): the result line gives both counts, no marker is recorded, rotate the skipped sites by hand |
| `REBOOT REQUIRED:` | Packages installed; restart, then run again |
| `REBOOT PENDING:` | A restart is already waiting; exit 0 |
| `SKIPPED:` | Server without IIS (unless `-IncludeNonIIS`), or unsupported OS build, including Server 2012 and 2012 R2 and client releases out of servicing |
| `WHATIF:` | Dry-run result |
| `FAILED:` | See the message; exit code 1. Also Server 2008 R2 / Windows 7 (build 7600/7601) and older, which have no update |

An exit code of 0 does not mean the host is finished. Read the result line: only `OK:` means patched.

## 1. Background

| Item | Description |
|---|---|
| CVE-2026-105519 | IIS flaw exploited in the wild; fixed by an OOB cumulative update on 2026-12-10 |
| CVE-2026-142748 | ASP.NET runtime-compilation code injection in .NET Framework; fixed 2026-12-08 |
| Restart | The host is protected only after a restart; recycling IIS is not sufficient ([MSRC][msrc]) |
| Machine keys | Patching does not invalidate keys an attacker already obtained, so rotation is recommended after patching ([Huntress][huntress], [Unit 42][unit42]) |

**Acceptance criteria — fixed OS builds**

| OS | IIS update | Fixed build |
|---|---|---|
| Server 2016, Windows 10 1607 | KB5143581 | 14393.9784 |
| Server 2019, Windows 10 1809 | KB5143582 | 17763.9625 |
| Windows 10 21H2 / 22H2 | KB5143583 | 19044.7943 / 19045.7943 |
| Server 2022 | KB5143584 | 20348.6019 |
| Windows 11 23H2 | – (no IIS update listed) | – |
| Windows 11 24H2 / 25H2 / 26H2 | KB5143579 (hotpatch KB5143587) | 26100/26200/26300.10251 (hotpatch .10187) |
| Windows 11 26H1 | KB5143578 | 28000.3782 |
| Server 2025 | KB5143580 (hotpatch KB5143588) | 26100.34034 (hotpatch 26100.33922) |

A hotpatch build counts as patched from the build in brackets up to, but not
including, the December 8 standard build (26100.34029 on Server 2025, .10248 on
Windows 11); later hotpatches carry the fix too. The script recognises hotpatch
builds but installs the standard update where the fix is missing: it works on
hotpatch-enrolled devices too, and moves them off the hotpatch cadence until the
next baseline. Windows 11 23H2 gets only the .NET update; with IIS installed the
script fails and says to upgrade.

**Server 2012 and 2012 R2.** Microsoft lists no update for either release, and
neither appears among the affected platforms in Microsoft's CVE record; the vendor
has not said whether they are affected. Paid security updates for
2012 R2 ended in October 2026. The script skips them (`SKIPPED: unsupported OS`).
Treat internet-facing IIS on these hosts as unpatchable: isolate it behind a
firewall, VPN or reverse proxy, or migrate. Third-party micropatches exist but
were not evaluated here.

**Server 2008 R2 and older (PowerShell 2.0).** No Microsoft update exists for these
releases either. The script stops right after its parameters with
`FAILED: unsupported OS (<product>, PowerShell 2.0), no Microsoft update listed, isolate or migrate`
and exit code 1, so the job shows as failed. On 2008 R2 / Windows 7 with a newer
PowerShell installed (builds 7600 and 7601) the script runs but ends with the same
`FAILED: unsupported OS (<product>, build 7601), no Microsoft update listed, isolate or migrate`.
Earlier versions did not parse on
PowerShell 2.0: the job failed with a parser error before any code ran, and the
platform still reported it as successful. The same isolate-or-migrate advice applies.

The .NET Framework updates below are checked against Microsoft's
[December 2026 .NET Framework release notes][netnotes]. The fixed `System.Web.dll`
versions are checked against Microsoft's [CVE record][cverecord]: 4.7.4152.0 for
.NET 4.6.2–4.7.2, 4.8.4813.0 for 4.8 and 4.8.9366.0 for 4.8.1.

| OS | Combined update | .NET 4.6.2–4.7.2 | .NET 4.8 | .NET 4.8.1 |
|---|---|---|---|---|
| Server 2016, Windows 10 1607 | – | KB5134786 (the OS cumulative update) | KB5137295 | – |
| Server 2019, Windows 10 1809 | KB5139772 | KB5137290 | KB5137289 | – |
| Windows 10 21H2 / 22H2 | – | – | KB5137288 | KB5137285 |
| Server 2022 | KB5139776 | – | KB5137287 | KB5137284 |
| Windows 11 23H2 | – | – | – | KB5137286 |
| Windows 11 24H2 / 25H2, Server 2025 | – | – | – | KB5137282 |
| Windows 11 26H2 | – | – | – | KB5137299 |
| Windows 11 26H1 | – | – | – | KB5137297, plus KB5138063 for .NET 3.5 |

On Server 2016 the .NET 4.6.2–4.7.2 fix is part of the December 8 cumulative
update, KB5134786, which the out-of-band IIS update KB5143581 supersedes, so the
script queues no separate .NET update there ([Microsoft][msdefender]). The
combined updates only decide what Windows Update offers and are never listed as
installed; the script installs the per-version update. .NET 3.5 is also
affected and fixed by the same updates, but the script only checks the 4.x
`System.Web.dll`. The exception is Windows 11 26H1, where .NET 3.5 has its own
update, KB5138063: the script installs it when .NET 3.5 is turned on and the KB
is not listed as installed.

## 2. Methods

| Aspect | Detail |
|---|---|
| Hosts | Server 2019 (RDS, IIS); Server 2019 (line-of-business web app); Server 2016 (RDS, IIS, .NET 4.7.2); Server 2016 (database host with IIS, .NET 4.8). Names omitted. |
| Delivery | Packages from Microsoft Update Catalog, installed from an elevated RMM shell. No automatic restarts. |
| Success criteria | OS build (`UBR`) at or above the fixed build after restart; `System.Web.dll` version at or above the fixed version; for RD Web, file hashes compared with the copies in `WinSxS`. |
| Timing | From session timestamps; resolution about one minute. |

## 3. Results

| Host | Installer | Install time | Restarts | Time to verified |
|---|---|---|---|---|
| 2019, RDS | `wusa` | ≈ 20–25 min | 1 | ≈ 30 min |
| 2019, line-of-business web app | `wusa`, then `wusa` for .NET | IIS update was already present; .NET update ≈ 1 min | 1 | ≈ 15 min incl. troubleshooting |
| 2016, RDS | DISM (after `wusa` failure) | ≈ 55 min | 1 | ≈ 1 h 50 min incl. troubleshooting |
| 2016, DB + IIS | DISM (automatic fallback) | ≈ 55 min | 2 (IIS update, then .NET 4.8 update) | ≈ 1 h 20 min to IIS fix; .NET update < 5 min |

### 3.1 Observations on Server 2016

1. **`wusa` returned `0x80240017` (−2145124329, *not applicable*)** for both the
   servicing-stack update and the cumulative update. The host was at build
   14393.9612 and the package matched OS and architecture.
2. **`Add-WindowsPackage -Online` cannot install `.msu` files** (error
   `0x80070032`). The `.msu` must be expanded and the inner `.cab` passed to DISM.
3. **Expanding the `.cab` and running `dism /Online /Add-Package` succeeded** for
   the same payload. We did not establish why `wusa` rejected it. A
   servicing-stack applicability problem is one candidate; `CBS.log` also held
   `0x80070776` worker-session errors from the failed attempts.
4. **DISM progress is not a reliable indicator.** The bar sat at 1 % for more than
   10 minutes and then advanced in steps. `TiWorker` CPU time and fresh
   `CBS.log` entries were the dependable liveness signals (`DPX progress` is per
   package file and restarts at 0).
5. **A restart did not change the `wusa` result** on the affected host.

### 3.2 Observations from running the combined script

The script was exercised end to end on two Server 2019 hosts (IIS update already
installed, .NET update missing): `-WhatIf`, install, restart, verification and
rotation across six sites and applications completed, ending with
`OK: patched, machine keys rotated for 6 site(s)/app(s)`. The runs also exposed
five defects, all fixed in the repository:

1. **`-WhatIf` is inherited by every cmdlet in a `SupportsShouldProcess` script.**
   `ForEach-Object Value` returned nothing under `-WhatIf` (PowerShell asks
   permission to read the property), which made the catalog lookup fail. Use
   `ForEach-Object { $_.Value }`.
2. **`Import-Module` has no `-WhatIf` parameter in Windows PowerShell 5.1.**
   Passing `-WhatIf:$false` raised a binding error that the script reported as
   a missing module. Set `$WhatIfPreference` temporarily instead and surface the
   real exception.
3. **`Get-ItemProperty IIS:\AppPools\x -Name managedRuntimeVersion` returns the
   value, not an object.** Reading `.managedRuntimeVersion` on it yielded null,
   so every site was skipped as "no managed runtime" and the script still
   reported success. `(Get-Item IIS:\AppPools\x).managedRuntimeVersion` works.
4. **Success was reported with zero sites rotated**, and the marker and
   `iisreset` still ran. The marker and restart are now conditional on at least
   one rotation, and zero is reported explicitly.
5. **`wusa` can fail with `0x80240016` (install not allowed) and `0x80240009`
   (operation in progress)** when servicing is running or a restart is pending.
   The script now checks for a pending restart and for a *busy* `TiWorker`
   (CPU use over five seconds; an idle `TiWorker` lingers and must not block),
   and falls back to DISM on `0x80240016` as it already did for
   `0x80240017`.

A second Server 2019 host (RDS with RD Web Access and RD Gateway) went through
the same path after the installation had been completed by an earlier version of
the script: the final run verified build and `System.Web`, then rotated keys for
seven sites and applications (web root, RD Web and its `Pages`, `Feed` and
`FeedLogin` applications, and the two RPC applications) in 40 seconds,
ending with `OK: patched, machine keys rotated for 7 site(s)/app(s)`. The same
key pair was written everywhere.

An unrelated finding: the endpoint-management platform's own patch policy ran
on one host at the same time as the manual installation and produced
`0x80240016`. Coordinate manual patching with the policy's schedule, or pause it.

Killing `wusa` mid-installation was not harmless. `TiWorker` kept working, the
next installation was refused with `0x80240009`, a restart was required, and
the host spent roughly 15 minutes in "Getting Windows ready" before the build
number changed. Let a running installation finish.

### 3.3 ASP.NET machine keys

All RD Web applications on the examined host used `AutoGenerate`. Editing the XML
with `SelectSingleNode('//machineKey')` returned null because the file carries a
namespace; `local-name()` or the IIS configuration cmdlets
(`Set-WebConfigurationProperty`) worked. No ViewState MAC errors had been logged
since 2026-11-01, and the RD Web pages modified during patching were
hash-identical to the `WinSxS` originals. This is absence of evidence, not proof
that the host was never compromised.

### 3.4 Bulk run across the fleet

The script was also started from the RMM platform on several hosts at once. Hosts
without IIS returned `SKIPPED: no IIS | <host> | 00:00:00`, which the platform
records as a success because the exit code is 0. At least one of them was also
missing the .NET Framework update, so a skip is not a clean bill of health: the
default IIS check hides a missing .NET update on non-IIS hosts. Running with
`-IncludeNonIIS` removes the check; the OS and .NET updates are then evaluated
like on any other host, and key rotation is skipped when no managed site exists.
Read the result line, not the job status, and treat `SKIPPED` as "not evaluated".

### 3.5 Effects of rotating the machine keys

Rotation invalidates everything signed or encrypted with the old keys. For most
applications this means users are signed out and sign in again. Forms that were
open during the rotation can fail on submit with a ViewState MAC error until the
page is reloaded. The accompanying `iisreset` causes an outage of a few seconds.

Three cases need attention before rotating:

- **Web farms and load balancers.** All nodes must share the same keys. Rotating
  one node breaks sessions that land on another. Rotate all nodes together or set
  a common key pair.
- **Data encrypted with the machine key.** Stored values that the application
  encrypted with `machineKey` (for example Membership passwords in encrypted
  format or custom tokens) cannot be decrypted afterwards. Rare, but check
  custom and legacy applications.
- **Fixed keys required by the application.** Vendor products or integrations
  that depend on a specific key will stop validating tokens.

Rollback: restore the `web.config` backup written to the backup directory and run
`iisreset /restart`. Run rotation outside working hours.

### 3.6 Login failures after patching are not always the patch

After patching and key rotation, users of an RD Gateway host could not connect.
The Gateway service ran and the web side looked healthy, but connections never
passed authorization. The cause was a broken secure channel between the host and
the domain (`Test-ComputerSecureChannel` returned `False`, `nltest /sc_verify`
returned `ERROR_ACCESS_DENIED`), unrelated to the update. Gateway registration in
Active Directory had failed (event 402), and the NETLOGON and Group Policy logs
showed the same fault from about an hour earlier. The channel was repaired with
`Test-ComputerSecureChannel -Repair` and a domain account with the right to reset
computer accounts; after a Gateway restart, registration succeeded (event 401).
A local administrator account cannot do this. The cause of the break is unknown.
Check the secure channel before rolling back keys or patches.

## 4. The script

[`scripts/Update-IISServer.ps1`](scripts/Update-IISServer.ps1) merges what the
manual steps above converged on.

```mermaid
flowchart TD
    A[Start] --> B{OS supported, and IIS<br/>present or -IncludeNonIIS?}
    B -- no --> S[SKIPPED]
    B -- yes --> C[Compare OS build and<br/>System.Web version<br/>with fixed values]
    C --> D{Anything missing?}
    D -- yes --> E[Download from Update Catalog<br/>verify signature]
    E --> F[wusa]
    F -- not applicable / 0x80240016 --> G[Expand .cab, DISM /Add-Package]
    F -- hang: servicing idle 20 min<br/>or 120 min in total --> X[Stop wusa] --> G
    F -- ok --> H
    G --> H[REBOOT REQUIRED<br/>exit 0, no restart]
    D -- no --> I{Restart pending?}
    I -- yes --> J[REBOOT PENDING]
    I -- no --> K{-RotateKeys?}
    K -- no --> L{IIS and keys older<br/>than the update?}
    L -- no --> L2[OK: patched]
    L -- yes --> L3[KEYS NOT ROTATED<br/>exit 1]
    K -- yes --> M[Back up web.config<br/>write new machineKey<br/>to each managed site/app]
    M --> M2{Any managed site skipped<br/>path or pool missing?}
    M2 -- yes --> M3[iisreset, no marker<br/>KEYS NOT ROTATED, exit 1]
    M2 -- no --> N[iisreset, record marker<br/>OK: keys rotated]
```

1. Skips unsupported builds (2012 and 2012 R2 are `SKIPPED:`, 2008 R2 / Windows 7 is `FAILED:`) and, by default, servers without IIS. With `-IncludeNonIIS` the IIS check is bypassed, so the OS and .NET updates are also handled on servers without IIS. Clients always run, since the .NET flaw applies to every host.
2. Computes what is missing from the OS build and `System.Web.dll` version.
3. Downloads from Update Catalog, verifies Authenticode signatures (valid, and signed by Microsoft Corporation), installs with
   `wusa` and falls back to DISM on *not applicable*. It also falls back when `wusa` hangs:
   on 2016 its applicability search through the Windows Update agent can stall with
   nothing installing. After 20 minutes with servicing idle (no DISM, and `TiWorker`
   not using CPU) the script stops that `wusa`, which is safe because nothing is
   half-installed, and adds the `.cab` with DISM. A `wusa` with servicing at work is
   not stopped for being idle, but is stopped after 120 minutes in total. If `wusa` fails with `0x80073701` (damaged
   component store), it runs `DISM /RestoreHealth` once and retries. Servicing stack first on
   2016. Never restarts.
4. With `-RotateKeys`, and only when patched with no restart pending, writes new
   explicit `machineKey` values to every managed IIS site and application
   (Exchange and SharePoint skipped), backs up `web.config`, restarts IIS and
   records a marker so a second run does not rotate again (`-Force` overrides).
   App pools on the .NET 2.0 runtime get `SHA1` instead of `HMACSHA256`. A managed
   site whose path or app pool is missing is skipped with a warning; the run then ends
   with `KEYS NOT ROTATED:` (exit 1) and records no marker, so rotate those by hand.
5. On a patched host with IIS, compares that marker with the install date of the
   fix (`Get-HotFix ... InstalledOn`). The host is `OK:` only when the keys were
   rotated on or after that day; otherwise the run ends with `KEYS NOT ROTATED:`
   and exit code 1, also without `-RotateKeys`. Keys that leaked before the patch
   stay valid until they are replaced. A rotation older than the update is
   repeated by `-RotateKeys` without `-Force`. Hosts with no managed site record
   the marker too, so they report `OK:`.

Keys are never printed, only a four-byte fingerprint.

Servers without IIS are skipped by default (`SKIPPED: no IIS`) because the
exposed surface is the IIS/ASP.NET stack. The .NET Framework update is still
relevant on such hosts, so for a fleet-wide run use
`-IncludeNonIIS -RotateKeys`: hosts without IIS are patched and the rotation step
ends with `OK: patched, no site uses a managed (ASP.NET) app pool, nothing to rotate`.

| Parameter | Purpose |
|---|---|
| `-RotateKeys` | Rotate ASP.NET machine keys once patched |
| `-Force` | Rotate again although a rotation is recorded |
| `-IncludeNonIIS` | Also run on servers without IIS (patches OS and .NET; key rotation is skipped when no managed site exists) |
| `-NoIisReset` | Do not restart IIS after rotation |
| `-WorkDir`, `-BackupDir` | Download and backup folders. The work folder is removed after an install, but never when it resolves to a drive root or a very short path, and a locked file there does not fail the run |
| `-CustomField` | NinjaOne text field that receives the result line |
| `-WhatIf` | Dry run |

### 4.1 Running via an RMM

The script runs as System from an RMM automation. In NinjaOne:

- Add it to the script library (PowerShell, Windows, run as System). Parameters
  are strings; add presets instead of editing the script, for example
  `-IncludeNonIIS -RotateKeys -CustomField <field>` for live runs and the same
  with `-WhatIf` for dry runs.
- `-CustomField` writes `yyyy-MM-dd HH:mm STATUS | host | hh:mm:ss` (the last part is
  the run time) to a device text field through `Ninja-Property-Set`, cut to 199
  characters. The field needs Automation permission to write.
  Dry runs are written too (their line starts with `WHATIF:`).
- `SKIPPED:` and `REBOOT ...` exit with 0 and show as success in the platform.
  Read the result line, not the job status.
- Set the job timeout to at least 2 hours. On Server 2016 the hang path takes about
  20 minutes of waiting plus about 55 minutes of DISM installation.
- Run one instance per host. A second start while `wusa` is installing returns
  `FAILED: wusa already running`, and the platform's own patch policy can collide
  with manual installs. Wait for `REBOOT REQUIRED:`, restart, then run again.

### 4.2 Code review

After the first field runs, the script and its tests were reviewed line by line
for results that look right but are wrong. Fixed in that round:

| Before | Now |
|---|---|
| Every managed site skipped (path missing) gave `OK:` and recorded the marker, so the host stayed green with old keys | `KEYS NOT ROTATED:` with rotated and skipped counts, exit 1, no marker |
| A missing app pool stopped the run half way: some sites had new keys, no marker, no `iisreset`, and every rerun rotated again | The site is skipped as *pool missing* and counted as above |
| `HMACSHA256` written for every app pool, which the .NET 2.0 runtime does not know | `SHA1` for pools on the 2.0 runtime, `HMACSHA256` for 4.0 |
| A locked file in the work folder turned `REBOOT REQUIRED:` into `FAILED:` | Cleanup errors are ignored; the work folder is never removed when it is a drive root or a very short path |
| Server 2008 R2 with PowerShell 3.0 or later ended as `SKIPPED:`, exit 0 | `FAILED: … isolate or migrate`, exit 1, as with PowerShell 2.0 |
| `wusa` with an idle but lingering `TiWorker` or `TrustedInstaller` could wait without limit | Idle is measured by `TiWorker` CPU use, and `wusa` is stopped after 120 minutes in total |
| Any valid Authenticode signature was accepted | The signer must also be Microsoft Corporation |

The test suite grew from 95 to 118 tests, among them the Server 2025 install path,
which no test reached before. None of these fixes has run on a host yet.

## 5. Limitations

- n = 4 hosts, one environment, no control group.
- The combined script has been run end to end on **two** Server 2019 hosts. Its
  predecessors (separate patch scripts and one-liners for key rotation) were used
  on the Server 2016 hosts. The 2016, 2022 and 2025 paths of the combined script,
  and the .NET table for 2022 and 2025, are untested. The Windows 10 and 11
  paths are covered by Pester tests only and have not been run on a client.
  Use `-WhatIf` first.
- Rotation interrupts sessions and open forms. One new key pair is shared by all
  managed applications on the host.
- Rotation is not an intrusion investigation. If code execution is suspected,
  treat the host as compromised ([Talos][talos]).
- Server 2012 and 2012 R2 are not handled: no Microsoft update is listed for them.
- Sites whose path or app pool is missing are not rotated; the script reports them and leaves them to you.
- The key check only knows rotations made by this script (the registry marker).
  Keys rotated by hand show as `KEYS NOT ROTATED:` until the script has run once
  with `-RotateKeys`. `InstalledOn` has no time of day, so the comparison is by day,
  and when no fix KB is listed (superseded by a later update) any recorded
  rotation counts.
- The PowerShell 2.0 stop is covered by a parser test only and has not been run on a
  Server 2008 R2 host yet.
- The reason for the `wusa` failure on Server 2016 is unexplained.
- The hang fallback is covered by Pester tests. The manual version of it (stop the
  idle `wusa`, add the `.cab` with DISM) was used on a 2016 host and worked; the
  automatic path has not run on a host yet.
- The fixes from the code review (section 4.2), among them `SHA1` keys for .NET 2.0
  app pools and the 120-minute `wusa` limit, are covered by Pester tests only.

## 6. Recommendations

1. Verify by build number, not by the installer's exit code.
2. Budget about one hour per Server 2016 host and run hosts in parallel.
3. Patch, restart, confirm, then rotate keys — never the reverse.
4. Before rotating, check for web farms and for data encrypted with the machine key (section 3.5).
5. Keep the investigation in a separate ticket from the remediation.
6. Run one instance per host, and restart before the next run.

## Repository layout

```
.
├── README.md
├── LICENSE
├── .gitignore
├── scripts/
│   └── Update-IISServer.ps1
└── tests/
    └── Update-IISServer.Tests.ps1
```

The Pester tests (Pester 5 or later) run on any OS: Windows-only commands are
stubbed and nothing touches the machine.

```powershell
Invoke-Pester ./tests
```

## References

[msrc]: https://www.microsoft.com/en-us/msrc/blog/2026/12/customer-guidance-for-the-out-of-band-iis-security-update-cve-2026-105519
[huntress]: https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet
[unit42]: https://unit42.paloaltonetworks.com/nemesiis-cve-2026-142748/
[talos]: https://blog.talosintelligence.com/cve-2026-142748-nemesiis-exploitation/
[fieldeffect]: https://fieldeffect.com/blog/mass-exploitation-nemesiis-cve-2026-142748
[cfg]: https://computingforgeeks.com/nemesiis-cve-2026-142748/
[netnotes]: https://learn.microsoft.com/en-us/dotnet/framework/release-notes/2026/12-08-december-cumulative-update
[cverecord]: https://www.cve.org/CVERecord?id=CVE-2026-142748
[msdefender]: https://www.microsoft.com/en-us/security/blog/2026/12/11/critical-asp-net-iis-vulnerabilities-exploitation-mitigation-microsoft-defender-guidance/

1. Microsoft Security Response Center — [customer guidance for CVE-2026-105519][msrc]
2. Huntress — [exploitation of NemesIIS][huntress]
3. Palo Alto Networks Unit 42 — [NemesIIS analysis][unit42]
4. Cisco Talos — [CVE-2026-142748 and CVE-2026-145705][talos]
5. Field Effect — [mass exploitation of NemesIIS][fieldeffect]
6. computingforgeeks — [NemesIIS: check, patch and hunt][cfg]

## Disclaimer

Provided as is, without warranty. Test before production use and take a backup or
snapshot first. This is not a substitute for Microsoft's own guidance or for an
incident-response process.
