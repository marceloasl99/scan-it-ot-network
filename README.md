# scan-it-ot-network

> Read-only inventory, diagnostics and 2D topology mapping for **industrial and corporate networks (IT/OT)** — Cisco switches and FortiGate firewalls — powered by pure PowerShell.

[![PowerShell](https://img.shields.io/badge/PowerShell-5.1%2B-012456?logo=powershell&logoColor=white)](https://github.com/marceloasl99/scan-it-ot-network)
[![Platform](https://img.shields.io/badge/platform-Windows%20Server%202025-0078D4?logo=windows&logoColor=white)](https://github.com/marceloasl99/scan-it-ot-network)
[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![Cisco](https://img.shields.io/badge/target-Cisco%20IOS%2FIOS--XE-1BA0D7)](https://github.com/marceloasl99/scan-it-ot-network)
[![FortiGate](https://img.shields.io/badge/target-FortiGate%20CLI-orange)](https://github.com/marceloasl99/scan-it-ot-network)
[![Read--Only](https://img.shields.io/badge/mode-100%25%20read--only-red)](https://github.com/marceloasl99/scan-it-ot-network)

> **⚠️ Notice — Fictitious / Example Data Only:** All sample data in this repository — including IP addresses, hostnames, serial numbers, VLANs, topologies, screenshots, HTML/TXT reports (`docs/`, `tmp-cve-test/`) and site templates (`sites/EXAMPLE_A/`) — is **100% fictitious and created for demonstration purposes only**. It does not represent any real company, plant or production network.

## 🎯 Why this project exists

Mapping an industrial site's network is usually a manual, error-prone chore: someone has to SSH into dozens of switches one by one, copy-paste `show` commands, and then redraw the topology by hand in Visio or on a whiteboard. On OT environments that work is even more sensitive — every session must be strictly read-only, auditable, and must not install anything on the machine it runs on (jump hosts are often locked down by policy and monitored by EDR).

`scan-it-ot-network` automates the collection part of that job:

- **Discover** which IPs in a defined range are alive and accept SSH logins (ping + login test).
- **Collect** ~47 read-only `show` commands per switch — VLANs, trunks, EtherChannels, STP, CDP/LLDP neighbors, interfaces, errors, logs, hardware inventory, security and QoS — in parallel, 4 switches at a time.
- **Report** everything into a structured `Inventory_<SITE>.txt` (with executive device index) plus an executive diagnostic summary `Inventory_Summary_<SITE>.txt` (KPIs, Health Score, topology links, VLANs, alerts and CVEs).
- **Visualize** the result as an interactive, offline, bilingual 2D topology map (`NetworkMap_<SITE>.html`) with 11 filterable tabs, automated read-only diagnostics, Health Score, quick device search and SVG/CSV/TXT/PDF exports — ready to be handed to Copilot for refinement into a final 3D diagram.

It was built for environments where **you only have read permission**, **you cannot install software**, and **every action must be transparent** — no exploits, no third-party binaries, no obfuscation.

## 🌍 Languages & platform

| Component | Technology |
|---|---|
| Orchestration, SSH engine, parsing, CVE matching | **PowerShell 5.1+** (100% native on Windows Server 2025 / Windows 10-11, zero `.exe` compilation) |
| Password helper | **Windows Batch** (`SshPassHelper.cmd`, 3 lines, read-only integrity-verified, executed by Microsoft-signed `cmd.exe`) |
| SSH transport | **OpenSSH `ssh.exe`** — native Microsoft binary, Authenticode-verified |
| Reports | Structured `.txt` (`Inventory_<SITE>.txt` + `Inventory_Summary_<SITE>.txt`), `.csv` + self-contained offline `.html` (strict CSP) |

**Platforms:** Windows only (by design — it relies on native Windows binaries and stays fully auditable). **Targets:** Cisco IOS/IOS-XE switches, FortiGate firewalls (manual CLI collection).

## 📄 License

Released under the **MIT License** — see [LICENSE](LICENSE). Free to use, modify and distribute, including in corporate environments.

---

PowerShell toolkit for **read-only inventory, diagnostics and 2D topology mapping** of industrial and IT networks (IT/OT) across plants/sites, focused on **Cisco** switches and **FortiGate** firewalls.

Fully **read-only** and **installs nothing on Windows** — it uses only native Microsoft-signed binaries (`powershell.exe`, `ssh.exe`, `cmd.exe`, zero `csc.exe` compilation and zero unsigned `.exe` files) and generates:

- `Switches_Alive_<PLANT>.csv` — scan results (ping + SSH login check per IP)
- `Inventory_<SITE>.txt` — consolidated raw + indexed report organized per device
- `Inventory_Summary_<SITE>.txt` — executive diagnostic summary (KPIs, Health Score, topology links, VLANs, alerts, CVEs)
- `NetworkMap_<SITE>.html` — **interactive offline 2D map, bilingual (`PT-BR | EN`)** with 6 themes, 11 filterable tabs, Health Score, SVG/CSV/TXT/PDF export, device search locator, 2x mouse-over tooltip, and an embedded JSON topology graph (`#topo-data`) ready for **Copilot** to refine into a final 3D diagram.

---

## ⚙️ How it works

```
Run-Collection.bat
      │
      ▼
Collect-Network.ps1 ──► sites\<NAME>\config.ps1  (one per plant/site)
      │                    plant name · IP range · SSH port · optional IP subset & commands
      │
      ├── 🔎 STEP 1 — Scan (parallel):  ping + SSH login test per IP
      │              └──► Switches_Alive_<SITE>.csv
      │
      ├── 📥 STEP 2 — Collect (4 switches at a time):
      │              ~47 read-only 'show' commands per device
      │              └──► Inventory_<SITE>.txt
      │
      └── 🗺️  STEP 3 — Map:  Generate-NetworkMap.ps1
                     └──► NetworkMap_<SITE>.html  (offline, PT-BR/EN, 11 tabs)
```

Everything runs on **native Microsoft-signed Windows binaries only** (`ssh.exe` + `cmd.exe`, zero unsigned `.exe` files). The SSH password is asked **once**, kept only in memory, and wiped in a `finally` block. Each site gets its own folder with its own `known_hosts` — nothing touches `%USERPROFILE%\.ssh`.

### 🔐 SSH without installing anything (and zero Defender / ASR alerts)

The tricky part: native `ssh.exe` cannot take a password via CLI arguments, third-party DLLs (SSH.NET, Posh-SSH, plink) are forbidden, and compiling an unsigned `.exe` via `csc.exe` triggers Windows Defender ASR / WDAC / AppLocker / EDR heuristics (`MITRE T1027.004`). The solution uses OpenSSH's built-in `SSH_ASKPASS` mechanism with a static, integrity-verified 3-line `.cmd` helper:

1. `SshPassHelper.cmd` — a 3-line native batch helper (`@echo off` / `setlocal EnableDelayedExpansion` / `echo(!SN_SSH_PASS!`) whose exact contents are verified in read-only mode before use, alongside Microsoft's Authenticode signature on `ssh.exe` and `cmd.exe`.
2. Zero compilation (`csc.exe` is never invoked) and zero unsigned `.exe` binaries on disk.
3. Each `ssh.exe` call gets the password via per-process environment variables — nothing persisted, nothing installed.

> Full technical write-up (rejected alternatives, flags, validations): **[README-Detailed.md → section 5](README-Detailed.md#5-how-ssh-works-and-why-this-way)**

## 📦 What gets collected

**47 read-only `show` commands** per switch, grouped by category:

| Category | Examples |
|---|---|
| 🪪 Identity & version | `show version`, `show inventory`, `show boot`, `show license all`, `show redundancy` |
| 🌐 VLANs & IPs | `show vlan brief`, `show vlan`, `show ip interface brief`, `show ip route`, `show ip arp` |
| 🔌 Ports, trunks & EtherChannel | `show interfaces status`, `show interfaces trunk`, `show interfaces switchport`, `show etherchannel summary`, `show lacp neighbor` |
| 🌳 Spanning Tree | `show spanning-tree summary`, `show spanning-tree detail`, `show spanning-tree inconsistentports`, `show spanning-tree mst configuration` |
| 🕸️ Topology | `show cdp neighbors detail`, `show lldp neighbors detail` |
| 🩺 Health, logs & alarms | `show logging`, `show logging last 200`, `show environment`, `show environment temperature`, `show processes cpu/memory`, `show interfaces counters errors`, `show diagnostic result` |
| 🔒 Security | `show ip access-lists`, `show port-security`, `show dot1x summary`, `show aaa sessions`, `show ip ssh`, `show crypto pki certificates` |
| 🎚️ QoS | `show mls qos interface`, `show policy-map interface`, `show class-map`, `show policy-map` |

Commands that don't exist on a given IOS simply record an error in the TXT — collection never stops.

## 🖼️ Preview — Interactive 2D Map

> **[▶ Live demo on GitHub Pages](https://marceloasl99.github.io/scan-it-ot-network/)** — or open the file directly: [docs/NetworkMap_EXAMPLE_IT_OT.html](docs/NetworkMap_EXAMPLE_IT_OT.html) (works offline, just open in a browser).
>
> Screenshots generated from a fictitious example scenario (`2` FortiGates HA + `30` Cisco IT/OT switches + `15` VLANs + `36` port-to-port links).

### 1. Hierarchical overview — Dark Navy (NOC) theme
Automatic layers (`Firewalls/Gateways → Core → IT/OT Distribution → IT/OT Access → APs/Endpoints`), zero box overlap and fan-out port/cable anchoring.

![2D Map — Dark Navy NOC theme](docs/screenshots/01-mapa-2d-navy.png)

### 2. Link zoom (Port ↔ Port + VLAN) — Light theme
Each cable shows both normalized ports (`port1 ↔ Gi1/0/1`, `Te1/1/2 ↔ Te1/1/1`, `Po1`), mode (`TRUNK`/`ACCESS`), `Native VLAN` and allowed VLANs, with an anti-overlap label resolver.

![2D Map — Light theme with port and VLAN zoom](docs/screenshots/02-mapa-2d-light.png)

### 3. 2x tooltip on mouse-over — OLED dark theme
Ideal for **Fullscreen / F11** with the side panel hidden: hover any switch or cable to read model, serial, CPU/memory, all links and local ports/alerts.

![2x tooltip on mouse-over in OLED theme](docs/screenshots/03-tooltip-mouseover.png)

### 4. Errors & Alerts tab with filters and severity
Automatically consolidates `err-disabled` ports, error counters > 0 (CRC/FCS/Rcv), STP `Root Inconsistent`, hardware/environment failures (PSU/temperature), down EtherChannels and Cisco logs of severity 0–3.

![Errors and Alerts tab filtered](docs/screenshots/04-aba-erros-alertas.png)

---

## 📊 Interactive HTML & TXT Report features

- **Health Score (`0–100`) & Automated Read-Only Diagnostics:** automatically flags **Native VLAN Mismatch** across linked trunks, **Trunk VLAN Asymmetry**, active **Half-Duplex** ports, legacy **SSHv1**, `err-disabled` ports, CRC/FCS error counters, STP `Root Inconsistent`, PSU/temperature alarms and down EtherChannels.
- **Overlap-free 2D layout:** automatic hierarchical organization + geometric anti-collision (`enforceNoOverlap`, both backend and frontend) + fan-out anchors + exact Bezier-curve placement with `resolvePillOverlaps` for ports and VLANs. Supports duplicate default hostnames (`Switch (<IP>)`), multi-line trunks/EtherChannels and LLDP `Port Description` fallback.
- **Fluid navigation & search (focused on F11 / Fullscreen):**
  - **Quick device / IP locator** in the 2D toolbar (smoothly centers and inspects the device) + **"Locate on 2D Map"** button on device cards.
  - **Scroll-wheel zoom** anchored at the cursor position (`25%–280%`).
  - **Pan** by dragging the background + **Drag & Drop** of any individual switch/firewall.
  - **`Side Space (X)`** and **`Vertical Space (Y)`** sliders to expand the drawing in real time.
  - **`Hide Panel` / `×`** button to hide the right-side menu and use 100% of the screen.
  - **`Fullscreen`** button (native browser Fullscreen API).
- **Offline exports:** **Export `.TXT`** (executive summary), **Export `SVG`** (themed vector topology for Visio/Draw.io/PowerPoint), **Export `CSV`** on every filterable table (with Excel formula-injection protection) and **Print / PDF** (`@media print` stylesheet).
- **2x tooltip on mouse-over:** switch data, links (port ↔ neighbor + VLANs) and local ports/errors without opening panels.
- **VLAN path highlighting and zone filter:** filter `IT`, `OT`, `Core/FW`, click any row in the consolidated VLAN table to highlight its path on the 2D map, or filter device cards by zone/alerts/CVEs.
- **6 complete themes** (adapting page, map background, SVG boxes, badges and tooltip):
  `Dark Navy (NOC)` · `OLED Black` · `Graphite Dark Gray` · `Industrial OT Dark` · `Light White` · `Soft Light Gray`
- **Bilingual (`PT-BR | EN`):** instant language switch for the whole UI via the header selector (or `-Lang pt|en` parameter).
- **11 filterable tabs:**
  1. `2D Map & Links` (2D Canvas + Inspector + Port-to-Port Matrix + Cards)
  2. `Paths, Routes & STP` (`show ip route`, `spanning-tree root`, CDP/LLDP neighbors)
  3. `VLANs` (consolidated plant map + per-switch detail)
  4. `Trunks & EtherChannel` (merged trunk tables + LACP/PAgP)
  5. `Ports` (`show interfaces status` + `show interfaces description`)
  6. `Errors & Alerts` (`err-disabled`, CRC/FCS, inconsistent STP, PSU/temp, logs 0–3, SSH)
  7. `Logs` (Cisco severity 0–7, facility, deduplicated)
  8. `IPs, ARP & Security` (SVIs/L3, ARP table, SSH, port-security, ACLs, 802.1X, AAA)
  9. `Inventory & HW` (chassis, modules and SFPs with PID/VID/SN)
  10. `Known Vulnerabilities (CVEs)` (risk summary by device + detailed CVE table, sortable by risk/CVEs/CVSS/EPSS/location/zone/IP/firmware, filterable by IT/OT/Core/Firewall/AP/severity/KEV, plus a **Highlight CVEs** red toggle button on the 2D map)
  11. `Raw Data (show)` (all collected blocks, searchable)
- **CVE assessment:** optional and offline during report generation. Run `Update-CveDatabase.ps1` to download the NVD, CISA KEV and FIRST EPSS data into the gitignored `cve-db\` folder. The checked-in `CVEs-Cisco-Fortinet-2026-12-25.json` is a dated snapshot of the downloaded data. NVD keyword searches are not guaranteed exhaustive; the report's CPE/version matches are candidates, not proof that a specific model, enabled feature or configuration is affected. Cisco PSIRT and FortiGuard advisories are not queried directly.
- **Example:** [Interactive 2D IT/OT map with CVEs](docs/NetworkMap_EXAMPLE_IT_OT.html).
- **Copilot-ready (3D):** embedded `<script type="application/json" id="topo-data">` block with nodes, layers, IT/OT zones, ports and VLANs.

---

## 🚀 How to use (Quickstart)

### 🏭 Recommended flow: single collector (all sites)

```
scan-it-ot-network\
  Run-Collection.bat        <- double-click here
  Collect-Network.ps1       <- orchestrator (login once, 4 switches in parallel)
  SshHelper.ps1             <- native SSH engine + read-only guardrails
  SshPassHelper.cmd         <- static 3-line SSH_ASKPASS helper (zero .exe compilation)
  CveAnalyzer.ps1           <- 100% pure PowerShell offline CVE matcher
  Generate-NetworkMap.ps1   <- 2D interactive map + executive TXT summary generator
  FortiGate-CLI-Commands.txt<- pure read-only FortiOS 6.4/7.x CLI commands (manual)
  sites\
    EXAMPLE_A\config.ps1    <- template ($Habilitado = $false by default; copy per site)
    SITE_SP\config.ps1
```

1. Copy `sites\EXAMPLE_A\` to `sites\<SITE_NAME>\` and edit `config.ps1` (set `$Habilitado = $true`, `$Planta`, `$IpInicio`, `$IpFim`, `$SshPort`; optional `$IpsColetar` and `$Comandos`).
2. Double-click **`Run-Collection.bat`** (or run `powershell -ExecutionPolicy Bypass -File .\Collect-Network.ps1`).
3. Enter the SSH user (or pre-set `$SshUserPadrao` at the top of `Collect-Network.ps1`) and password **once**.
4. Open `sites\<SITE_NAME>\NetworkMap_<SITE>.html` in your browser.

### 🔧 Alternative flow: individual scripts

```powershell
powershell -ExecutionPolicy Bypass -File .\Scan-Switches.ps1       # Step 1 -> CSV
powershell -ExecutionPolicy Bypass -File .\Collect-SwitchInfo.ps1  # Step 2 -> TXT + HTML
```

### 🌐 Generate the HTML separately (including in English)

```powershell
powershell -File .\Generate-NetworkMap.ps1 -Planta "HQ" -TxtPath ".\sites\HQ\Inventory_HQ.txt" -Lang pt
powershell -File .\Generate-NetworkMap.ps1 -Planta "HQ" -TxtPath ".\sites\HQ\Inventory_HQ.txt" -Lang en
```

### 🛡️ Refresh the optional CVE database

```powershell
powershell -ExecutionPolicy Bypass -File .\Update-CveDatabase.ps1
powershell -File .\Generate-NetworkMap.ps1 -Planta "HQ" -TxtPath ".\sites\HQ\Inventory_HQ.txt" -Lang en
```

The database updater requires internet access. HTML generation and CVE matching use the local database and do not query or probe network devices.

### 🧱 FortiGate collection (manual)

In [FortiGate-CLI-Commands.txt](FortiGate-CLI-Commands.txt), **all explanatory text is at the top** and below the `COMANDOS` line there are **98 pure read-only commands** for FortiOS 6.4/7.x (`get`/`show`/`diagnose`, no `config`, no `set`, no `debug`, no comments or placeholders) — ready to copy/paste into the CLI with session logging enabled on the SSH client.

---

## 🛡️ Security, Read-Only and Windows Isolation

- **Nothing is installed and zero `.exe` files are compiled** — uses only native Microsoft binaries (`powershell.exe`, `ssh.exe`, `cmd.exe`) with **verified Authenticode signature** (`Test-MicrosoftSigned`) and read-only integrity check on `SshPassHelper.cmd`.
- **Strict read-only allowlist on switches:** `Test-ReadOnlyCommand` enforces case-sensitive `exit` or a single `show ...` without metacharacters (`;`, `|`, `&`, `` ` ``, `$`, `>`, `<`, line breaks, quotes) and blocks transfer/redirection keywords (`tftp:`, `ftp:`, `scp:`, `http:`, `flash:`, `nvram:`, `redirect`, `tee`, `append`).
- **47 default `show` commands** (identity, VLANs, ports, trunks, EtherChannel, STP root/inconsistent, CDP/LLDP, logs, environment, CPU/memory, interface errors, ACLs, port-security, 802.1X, AAA, SSH, QoS).
- **Strict input validation:** valid unicast IPv4 or CIDR `/16–/32` (`ConvertFrom-IpRange` with a 1024-IP cap), validated username (prevents SSH flag injection and rejects placeholder `seu_usuario`), port `1–65535`, timeout `1–300` and `--` separator.
- **Safe template & Windows PowerShell 5.1 reliability:** `sites/EXAMPLE_A/config.ps1` ships disabled (`$Habilitado = $false`) to prevent accidental scans; all `.ps1` scripts are pure ASCII (zero mojibake); `known_hosts` merges safely after parallel scans (no race condition); and `Test-MicrosoftSigned` loads the signed GAC security assembly cleanly on Windows 11 24H2 / Server 2025.
- **Windows isolation:**
  - Uses a `known_hosts` file **local to the site folder** (never touches `%USERPROFILE%\.ssh\known_hosts`).
  - `PubkeyAuthentication=no` (never reads the user's private keys) and `GlobalKnownHostsFile=NUL`.
  - No global/user/machine environment variables are modified.
  - Password is wiped from memory in a `try/finally` block.
- **100% offline and secure HTML:** `Content-Security-Policy` blocks any external connection (`default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline';`), `HtmlEncode` on all fields, safe JSON escaping and JS with no `innerHTML`/`outerHTML`/`document.write`/`eval`.
- **100% Windows Defender / WDAC / AppLocker compatible:** zero `csc.exe` execution, zero `Add-Type` C# compilation, zero unsigned `.exe` binaries on disk, zero obfuscation or encoded commands.

---

## 📁 Project files

| File | Purpose |
|---|---|
| [Run-Collection.bat](Run-Collection.bat) | Double-click launcher that runs the orchestrator |
| [Collect-Network.ps1](Collect-Network.ps1) | Orchestrator: site loop, single login, 4-way parallelism, 1024-IP cap, in-process HTML |
| [SshHelper.ps1](SshHelper.ps1) | Native SSH engine, Microsoft signature check, read-only allowlist, validations and TXT formatter |
| [SshPassHelper.cmd](SshPassHelper.cmd) | Static 3-line read-only `SSH_ASKPASS` helper (only prints `SN_SSH_PASS` via signed `cmd.exe`) |
| [CveAnalyzer.ps1](CveAnalyzer.ps1) | 100% pure PowerShell offline CVE matching engine (conservative CPE version matching, zero `.exe`) |
| [Update-CveDatabase.ps1](Update-CveDatabase.ps1) | Downloads public NVD, CISA KEV and FIRST EPSS data into `cve-db\` (pure data, zero `.exe`) |
| [Scan-Switches.ps1](Scan-Switches.ps1) | Individual Step 1: ping + SSH test → `Switches_Alive_<PLANT>.csv` |
| [Collect-SwitchInfo.ps1](Collect-SwitchInfo.ps1) | Individual Step 2: sequential collection → `Inventory_<SITE>.txt` + HTML |
| [Generate-NetworkMap.ps1](Generate-NetworkMap.ps1) | Offline interactive 2D map generator (`PT-BR / EN`, 6 themes, 11 tabs, 2x tooltip, optional offline CVE matching) |
| [FortiGate-CLI-Commands.txt](FortiGate-CLI-Commands.txt) | 98 pure read-only CLI commands for manual FortiOS 6.4/7.x collection |
| [sites/EXAMPLE_A/config.ps1](sites/EXAMPLE_A/config.ps1) | Per-site configuration template |
| [README-Detailed.md](README-Detailed.md) | Full technical documentation (14 sections: decisions, constraints, architecture, troubleshooting, roadmap) |
| [LICENSE](LICENSE) | MIT License |

---

## 📚 Full documentation

For all technical details, architectural decisions (e.g., why `SSH_ASKPASS` instead of Posh-SSH/SSH.NET/plink), the complete troubleshooting table, known limitations and roadmap, read **[README-Detailed.md](README-Detailed.md)**.
