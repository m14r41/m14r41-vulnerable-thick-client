# M14R41 Vulnerable Thick Client (MVTC)

MVTC is an intentionally vulnerable Windows thick-client application built as a hands-on CTF lab for learning thick-client pentesting and defensive detection engineering. It ships with **51 planted vulnerabilities** across 11 categories, each wired to a built-in challenge, flag, and local scoreboard.



---

## Quick start

**Default credentials:** `m14r41` / `test@123` (pre-filled on the login screen).

Three other accounts (`admin`, `auditor`, `svc_backup`) are seeded but their credentials are *not* published — discover them during the assessment.

**Install options (v1.8.1 — latest):**

| Asset | Arch | Size | Install needed | Admin? | Challenges reachable |
|---|---|---|---|---|---|
| **[MVTC-v1.8.1-Setup-x64.msi](https://github.com/m14r41/m14r41-vulnerable-thick-client/releases/download/v1.8.1/MVTC-v1.8.1-Setup-x64.msi)** | x64 | 100.5 MB | Yes (to `Program Files`) | Yes | **All 51** |
| **[MVTC-v1.8.1-Setup-x86.msi](https://github.com/m14r41/m14r41-vulnerable-thick-client/releases/download/v1.8.1/MVTC-v1.8.1-Setup-x86.msi)** | x86 | 94.4 MB | Yes (to `Program Files`) | Yes | **All 51** |
| **[MVTC-v1.8.1-portable-win-x64.zip](https://github.com/m14r41/m14r41-vulnerable-thick-client/releases/download/v1.8.1/MVTC-v1.8.1-portable-win-x64.zip)** | x64 | 102.6 MB | No, just extract and run | No | 48 (excludes #6, #12, #37) |
| **[MVTC-v1.8.1-portable-win-x86.zip](https://github.com/m14r41/m14r41-vulnerable-thick-client/releases/download/v1.8.1/MVTC-v1.8.1-portable-win-x86.zip)** | x86 | 96 MB | No, just extract and run | No | 48 (excludes #6, #12, #37) |

Both MSIs install the `MVTCVaultSvc` Windows service (LocalSystem). Portable builds skip the service, so challenges #6 (token misuse), #12 (TOCTOU) and #37 (insecure IPC) can't be exercised from them.

Checksums: [checksums.sha256](https://github.com/m14r41/m14r41-vulnerable-thick-client/releases/download/v1.8.1/checksums.sha256) · all assets live on the [v1.8.1 release page](https://github.com/m14r41/m14r41-vulnerable-thick-client/releases/tag/v1.8.1) · older binaries: [v1.8](https://github.com/m14r41/m14r41-vulnerable-thick-client/releases/tag/v1.8) · [v1.7.4](https://github.com/m14r41/m14r41-vulnerable-thick-client/releases/tag/v1.7.4).

---

## Demo

<p align="center">
  <em>MVTA - Vulnerable Thick Client Demo</em>
</p>
<p align="left">
  <img src="assets/MVTA.gif" alt="Demo">
</p>



----

<details>
<summary><b>Threat model &amp; architecture diagram</b> &mdash; click to expand</summary>

<br/>

> **Context.** MVTC is an intentionally vulnerable standalone Windows thick
> client: a WPF app, a `LocalSystem` service, a localhost scoreboard, and
> some native DLLs. Every box below is **deliberately** weakened for
> training. The diagram shows what runs where, who holds which privileges,
> and how an attacker on the same box reaches each piece.

### Runtime architecture & trust boundaries

```mermaid
flowchart TB
    subgraph User["Low-priv local user &nbsp;&middot;&nbsp; ATTACKER"]
        PS["PowerShell / cmd.exe"]
        DBG["WinDbg &middot; x64dbg &middot; ProcMon &middot; Fiddler"]
    end

    subgraph App["MVTC.exe &nbsp;&mdash;&nbsp; Medium IL (user process)"]
        WPF["WPF UI<br/>LoginWindow &middot; ChallengesPanel &middot; CommsLab"]
        Core["MVTC.Core<br/>FlagGenerator &middot; ProgressStore &middot; Rank"]
        Score["ASP.NET Core Scoreboard<br/>127.0.0.1 only &middot; no auth<br/>/health&nbsp;/list&nbsp;/submit"]
        AppH["AppHelper.dll<br/>IAT / search-order hijack target"]
        Legacy["MVTC.LegacyModule.dll<br/>Stack BOF &middot; UaF &middot; Fmt-string &middot; Int-overflow"]
    end

    subgraph Sys["MVTCVaultSvc &nbsp;&mdash;&nbsp; LocalSystem (HIGH IL)"]
        Svc["Service binary<br/>unquoted path &middot; weak ACLs &middot; HKLM writer"]
    end

    subgraph Store["Local storage"]
        DB[("progress.db (SQLite)")]
        Reg[("Registry: HKLM + HKCU\\...\\Run")]
        Prog[("C:\\Program Files\\M14R41 Labs\\MVTC")]
    end

    PS -. "plant DLL" .-> AppH
    PS -. "exploit" .-> Legacy
    PS -. "forged HTTP" .-> Score
    PS -. "privesc chain" .-> Svc
    DBG -. "inspect memory" .-> Core
    DBG -. "intercept" .-> Score

    WPF --> Core
    WPF -- "IPC (named pipe / TCP)" --> Svc
    WPF -- "HTTP" --> Score
    Core --> DB
    Core --> Reg
    Svc ==> Prog
    Svc ==> Reg

    style User stroke:#d33,stroke-width:2px,stroke-dasharray: 5 5
    style App stroke:#c90,stroke-width:2px
    style Sys stroke:#c33,stroke-width:3px
    style Store stroke:#39c,stroke-width:1px
```

**Legend.**

| Element | What it means |
|:---|:---|
| `-->` &nbsp; solid arrow | Normal control / data flow |
| `==>` &nbsp; thick arrow | Writes by the privileged service (`MVTCVaultSvc`, LocalSystem) |
| `-. ... .->` &nbsp; dotted arrow | Attacker reach / tampering path |
| Dashed red box | Trust zone &mdash; low-priv local user (ATTACKER) |
| Yellow-bordered box | Trust zone &mdash; `MVTC.exe` (Medium IL, user process) |
| Thick red-bordered box | Trust zone &mdash; `MVTCVaultSvc` (LocalSystem, HIGH IL) |
| Blue-bordered box | Local storage &mdash; disk + registry |

Every attacker arrow crosses at least one trust-zone boundary.

### How each inventory bucket attacks the architecture

| Inventory bucket (see below) | STRIDE | Primary target in diagram |
|---|---|---|
| Install / Service misconfigurations | **E**levation of privilege | `MVTCVaultSvc` &middot; Program Files &middot; Registry |
| Logic privilege escalation | **E** | `MVTC.exe` &harr; `MVTCVaultSvc` IPC |
| Process / runtime injection | **T**ampering | `MVTC.exe` memory &middot; `AppHelper.dll` search order |
| Memory safety (native C++) | **T** / **D**oS | `MVTC.LegacyModule.dll` |
| Secrets / memory | **I**nformation disclosure | `MVTC.exe` process &middot; `progress.db` |
| File handling | **T** / **E** | Program Files &middot; `progress.db` &middot; workdir |
| Input handling | **T** / **D**oS | WPF inputs &middot; parsers |
| Comms / update tampering | **S**poofing / **T** | Scoreboard HTTP &middot; update channel |
| Logic / misc | **R**epudiation / **T** | Flag mechanics &middot; rank ladder |
| Realistic thick-client extras | *mixed* | whole surface |
| Account & API | **S** / **I** | Scoreboard `/submit` &middot; login flow |

### Safety

Both the MSI and portable builds write only to local disk and listen only on `127.0.0.1`. Still: **install only in an isolated, disposable VM.** The service runs as `LocalSystem`, some challenges deliberately flip `HKLM` ACLs, and some weaken DEP/ASLR on the loaded native module. Do **not** install on a networked or production host.

</details>

<details>
<summary><b>Recent fixes &amp; changes</b> &mdash; click to expand</summary>

<br/>

Last 10 user-facing changes on this branch, newest first.

| Date | Type | Change |
|:---|:---|:---|
| 2026-12-20 | **Improved** | README &mdash; Legend prose rewritten as an aligned two-column table under the threat model diagram |
| 2026-12-20 | **Added** | README &mdash; collapsible Threat model &amp; architecture diagram section (Mermaid, three trust zones, STRIDE mapping) |
| 2026-12-20 | **Fixed** | UI version strings still showed v1.7 &mdash; login page, top bar, Mission Control footer and AssemblyVersion now all `1.8.1` |
| 2026-12-20 | **Fixed** | v1.8's shipped "installer" was actually a self-contained EXE &mdash; now proper MSIs, with **x86** variants added alongside x64 for every artifact |
| 2026-10-31 | **Improved** | Shellcode-injection writeup &mdash; added mingw-w64 install command and worked examples |
| 2026-10-29 | **Added** | Challenge #51 &mdash; remote shellcode injection writeup (fileless, msfvenom-based) |
| 2026-10-29 | **Fixed** | Process-injection numbering (`#51` &rarr; `#20` as the eighth technique in the series) |
| 2026-10-29 | **Improved** | Process-injection writeups rewritten in plain English, step-by-step with masked flags |
| 2026-10-29 | **Added** | Process-injection writeups for challenges #13&ndash;#19 |
| 2026-10-24 | **Improved** | README demo section formatting |

For the full history, see the [commits page](https://github.com/m14r41/m14r41-vulnerable-thick-client/commits/main).

</details>

---

## Challenge inventory (51 total · 4,800 points)

### Install / Service misconfigurations (9 · 790 pts)

| # | Challenge | CWE | Tier | Pts |
|--:|:---|:---|:---|--:|
| 1 | DLL hijacking / search-order & sideloading | CWE-427 | MEDIUM | 90 |
| 2 | Unquoted service path | CWE-428 | MEDIUM | 90 |
| 3 | Weak service / file / registry ACLs | CWE-732 | EASY | 70 |
| 4 | Writable install directory | CWE-732 | EASY | 50 |
| 5 | Missing binary protections | CWE-693 | EASY | 50 |
| 6 | Token / privilege misuse (SYSTEM svc) | CWE-269 | HARD | 150 |
| 7 | DLL preloading from PATH / SxS | CWE-427 | MEDIUM | 100 |
| 8 | Writable persistence (Run key / Startup) | CWE-732 | EASY | 50 |
| 9 | Insecure COM / DCOM exposure | CWE-284 | HARD | 140 |

### Logic privilege escalation (3 · 270 pts)

| # | Challenge | CWE | Tier | Pts |
|--:|:---|:---|:---|--:|
| 10 | Privesc via registry role flip | CWE-250 | EASY | 60 |
| 11 | Client-side authorization bypass | CWE-602 | EASY | 60 |
| 12 | TOCTOU on privileged file op | CWE-367 | HARD | 150 |

### Process / runtime injection (8 · 910 pts)

| # | Challenge | CWE | Tier | Pts |
|--:|:---|:---|:---|--:|
| 13 | CreateRemoteThread + LoadLibrary | CWE-114 | MEDIUM | 100 |
| 14 | APC injection (QueueUserAPC) | CWE-114 | MEDIUM | 100 |
| 15 | Process hollowing | CWE-114 | HARD | 140 |
| 16 | Reflective / manual-map DLL | CWE-114 | HARD | 150 |
| 17 | .NET Assembly.Load / AppDomain | CWE-470 | MEDIUM | 100 |
| 18 | Thread hijacking (SetThreadContext) | CWE-114 | HARD | 140 |
| 19 | No anti-debug / no self-integrity | CWE-693 | EASY | 60 |
| 20 | Remote shellcode injection (fileless) | CWE-114 | MEDIUM | 120 |

### Memory safety (native C++) (4 · 540 pts)

| # | Challenge | CWE | Tier | Pts |
|--:|:---|:---|:---|--:|
| 21 | Format string vulnerability | CWE-134 | MEDIUM | 110 |
| 22 | Use-after-free / double free | CWE-416 | HARD | 140 |
| 23 | Integer overflow -> heap corruption | CWE-190 | HARD | 140 |
| 51 | Stack buffer overflow (SEH / RET) | CWE-121 | HARD | 150 |

### Secrets / memory (5 · 300 pts)

| # | Challenge | CWE | Tier | Pts |
|--:|:---|:---|:---|--:|
| 24 | Hardcoded keys / weak crypto (ECB, static IV) | CWE-327 | EASY | 60 |
| 25 | Plaintext stored credentials | CWE-312 | EASY | 50 |
| 26 | Secrets hardcoded in binary | CWE-798 | EASY | 50 |
| 27 | Credentials from process memory | CWE-316 | MEDIUM | 90 |
| 28 | Sensitive data in logs / temp / clipboard | CWE-532 | EASY | 50 |

### File handling (5 · 620 pts)

| # | Challenge | CWE | Tier | Pts |
|--:|:---|:---|:---|--:|
| 29 | Insecure file import -> autorun write | CWE-434 | HARD | 140 |
| 30 | Zip Slip | CWE-22 | MEDIUM | 100 |
| 31 | CHM file injection via in-app Help | CWE-74 | MEDIUM | 110 |
| 32 | Path traversal / arbitrary file read-write | CWE-22 | EASY | 70 |
| 33 | Insecure deserialization | CWE-502 | HARD | 150 |

### Input handling (3 · 280 pts)

| # | Challenge | CWE | Tier | Pts |
|--:|:---|:---|:---|--:|
| 34 | SQL injection against local DB | CWE-89 | MEDIUM | 110 |
| 35 | OS command injection | CWE-78 | EASY | 70 |
| 36 | XXE on imported XML | CWE-611 | MEDIUM | 100 |

### Comms / update tampering (3 · 360 pts)

| # | Challenge | CWE | Tier | Pts |
|--:|:---|:---|:---|--:|
| 37 | Insecure IPC (named pipe / WCF) | CWE-306 | HARD | 150 |
| 38 | Insecure auto-update | CWE-345 | HARD | 150 |
| 39 | Disabled TLS / cleartext | CWE-295 | EASY | 60 |

### Logic / misc (1 · 50 pts)

| # | Challenge | CWE | Tier | Pts |
|--:|:---|:---|:---|--:|
| 40 | Debug / diagnostic backdoor | CWE-489 | EASY | 50 |

### Realistic thick-client extras (5 · 400 pts)

| # | Challenge | CWE | Tier | Pts |
|--:|:---|:---|:---|--:|
| 41 | No account lockout (brute force) | CWE-307 | EASY | 70 |
| 42 | Password in command-line arguments | CWE-214 | MEDIUM | 90 |
| 43 | URL opener accepts any scheme (open redirect) | CWE-601 | EASY | 80 |
| 44 | Clipboard leakage of session token | CWE-732 | EASY | 60 |
| 45 | Telemetry SSRF — targets attacker-chosen URL | CWE-918 | MEDIUM | 100 |

### Account & API (5 · 500 pts)

| # | Challenge | CWE | Tier | Pts |
|--:|:---|:---|:---|--:|
| 46 | Predictable account-recovery token | CWE-640 | MEDIUM | 90 |
| 47 | IDOR on asset lookup | CWE-639 | EASY | 80 |
| 48 | Mass assignment on profile update | CWE-915 | MEDIUM | 90 |
| 49 | Weak PRNG for API key generation | CWE-338 | MEDIUM | 100 |
| 50 | Hardcoded JWT signing secret | CWE-321 | HARD | 140 |

---

## Rank ladder

| Points threshold | Rank |
|-----------------:|:---|
| 0 | Script Kiddie |
| 300 | Lab Rat |
| 800 | Reverser-in-Training |
| 1,400 | Pipe Dreamer |
| 2,100 | Vault Breaker |
| 3,000 | SYSTEM Whisperer |
| 3,950 | Thick Client Master |
| 4,800 | M14R41 Operator |

Max score is 4,800 — every one of the 51 challenges solved.

---

## Flag mechanics

- **Format:** `MVTC{v##_<slug>_<16-byte base32>}`
- **Random per-install** (except #26, which pins a known constant intentionally)
- **Hashes only** in `progress.db` — the scoreboard constant-time-compares; you can't grep flags from the DB
- **Scoreboard** is a loopback-only HTTP service; its port lives in `%APPDATA%\MVTC\scoreboard.port`
- **Attempts are counted** — use the Soft reset in Settings for a clean submission record

---

## Build from source

Requires **.NET 10 SDK** on **Windows**. For the MSI additionally: **WiX Toolset v4** (`dotnet tool install --global wix`) and **MSVC v143** (for the native modules).

```powershell
dotnet build M14R41.MVTC.sln -c Release
dotnet run --project src\MVTC.App
```

### Developing in VS Code

The repo ships with a `.vscode/` folder. Open the project folder and VS Code will prompt you to install the recommended extensions (**C# Dev Kit** is the one that matters).

- `F5` – launches `MVTC.App (Debug)` with the debugger attached
- `Ctrl+Shift+B` – builds the solution (default task)
- `Ctrl+Shift+P` → **Tasks: Run Task** → `build:release` / `publish:portable` / `test` / `clean`
- A `MVTC.App (silent-login as m14r41)` launch config is included so you can repro challenge **#42** (password-on-CLI) with one keypress

If you'd rather run everything from the terminal:

```powershell
dotnet build M14R41.MVTC.sln                    # debug build
dotnet test  tests/MVTC.Tests                    # run unit tests
dotnet publish src/MVTC.App -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true
```
