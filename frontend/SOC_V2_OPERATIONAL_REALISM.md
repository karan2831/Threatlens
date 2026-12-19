# ThreatLens SOC Platform v2.4 — Live Operations Runbook

Welcome to **ThreatLens SOC v2.4**, upgraded from a basic static dashboard into a fully realistic, high-fidelity, and reactive Security Operations workflow platform.

This runbook documents the active operational features, keyboard interfaces, telemetry simulators, and incident response layers deployed across the system.

---

## ⌨️ 1. Cybernetic Keyboard Shortcuts (Operational Speed)
To facilitate split-second navigation during a active breach, the platform supports numeric hotkeys `1` to `8` that bypass mouse navigation completely. 

> [!NOTE]
> Keyboard hotkeys are disabled when your cursor is active inside form inputs (`<input>`, `<textarea>`, `<select>`) to prevent interference during documentation.

| Hotkey | Navigation Channel | Destination Target View |
| :---: | :--- | :--- |
| **`1`** | `CHANNEL_01` | **Dashboard HUD** (KPIs, Workloads, Status Widgets) |
| **`2`** | `CHANNEL_02` | **Alerts Center** (High-Density Multi-Action Table) |
| **`3`** | `CHANNEL_03` | **Incident Details** (MITRE Mapping, AI explanations, Owner sync) |
| **`4`** | `CHANNEL_04` | **Investigation Workspace** (Dynamic Relationship Canvas) |
| **`5`** | `CHANNEL_05` | **Threat Intelligence** (Global map, YARA deployment, CVE catalogues) |
| **`6`** | `CHANNEL_06` | **Assets Inventory** (Criticality tiering, Active OS distributions) |
| **`7`** | `CHANNEL_07` | **Security Reports** (PDF compilation simulations) |
| **`8`** | `CHANNEL_08` | **Console Settings** (Notification switches, team operations) |

Whenever a numerical shortcut triggers, a cybernetic HUD confirmation overlay flashes at the bottom-right corner of the interface (e.g., `CONSOLE_NAV: Teleporting to ALERTS [Channel: 02]`).

---

## 📡 2. Real-Time Telemetry & Alert Stream Simulator
The platform is equipped with an active log ingestion engine inside `src/data.js` that simulates a busy enterprise SOC environment.

- **Ingestion Loop**: Ticks every **12 seconds** with a **35% success curve**.
- **Dynamic Events**: Generates authentic anomaly alerts spanning:
  - **Kerberoasting Service Attacks** (`CVE-2022-33679` / `T1558.003` targeting `DC-PROD-01`)
  - **Docker Container Subprocess Escapes** (`CVE-2024-21626` / `T1611` targeting `SRV-WEB-PROXY`)
  - **DNS Sinkhole WAN Domain Violations** (`T1071.004` targeting `WS-FIN-22`)
  - **LSASS Dump Scrapes** (`CVE-2023-38606` / `T1003.001` targeting `WS-PETROV-104`)
- **Reactive UI updates**:
  - Live incident injection at the top of the **Dashboard** and **Alerts Center** table queue.
  - Active header notification drawer incrementing unread numbers.
  - Fluctuating Global risk scores adapting dynamically.

---

## 🦠 3. Incident Remediation Playbooks (Interactive)
The system supports interactive active response tools that trigger mock EDR orchestration and edge perimeter firewalls.

### 💻 A. Host-Quarantine (EDR Node Isolation)
1. Navigate to the **Investigation Workspace** (`Key: 4`) or search for an asset (`WS-PETROV-104`).
2. Click the asset node on the visual connection graph.
3. Click the red **Isolate Asset Network Socket** button inside the analyst panel.
4. EDR agent immediately restricts network interfaces (except secure SIEM tunneling), updating state variables dynamically.

### 🌐 B. Firewall Perimeter Outbound Block (C2 Mitigation)
1. Select a C2 beacon node (e.g., `45.22.110.12`) on the graph or in the **Threat Intel** tab.
2. Click **Block Network Outgress IP** inside the inspector.
3. Deploys automated edge firewall blocks to nullify persistent beacons.

---

## 🛡️ 4. MITRE ATT&CK & CVE Database Integration
- **Heat Matrix**: The Threat Intelligence panel (`Key: 5`) features a parsed heat matrix detailing target ATT&CK tactical techniques, phases, and active volume correlations.
- **CVE Feeds**: Toggling the *Vulnerabilities* sub-tab loads active CVE trackers matching mainstream critical exploits, CVSS vector scores, and threat descriptions.
