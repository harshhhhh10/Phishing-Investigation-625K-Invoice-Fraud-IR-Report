# PhishStrike — Spear-Phishing Forensics & Malware Triage

Full incident-response walkthrough of a spear-phishing campaign targeting educational faculty (`uptc.edu[.]co`) using a spoofed **$625,000** commercial invoice lure (CyberDefenders CyberRange). The investigation traces RFC 822 header spoofing, multi-payload delivery (**CoinMiner**, **BitRAT**, **AsyncRAT**), PowerShell sleep evasion, Telegram Bot API C2 exfiltration, and translates the findings into 3 draft Sigma rules.

Full technical write-up & complete IOC matrix: **[`report.md`](./report.md)**

---

## Attack Kill Chain

```mermaid
flowchart LR
    A["Spoofed Email<br/>18.208.22[.]104<br/>(SPF softfail / DMARC fail)"] --> B["Malicious Invoice Link<br/>107.175.247[.]199/loader/"]
    B --> C["BitRAT<br/>Base64 PS 50s Sleep<br/>HKCU\\Run Persistence"]
    B --> D["AsyncRAT<br/>Telegram Bot API C2<br/>api.telegram[.]org"]
    C --> E["C2 Server<br/>gh9st.mywire[.]org"]
```

| Attribute | Detail |
| :--- | :--- |
| **Lab** | PhishStrike (CyberDefenders CyberRange) |
| **Tactics** | Initial Access (`T1566`), Execution (`T1059.001`), Persistence (`T1547.001`), C2 (`T1102`) |
| **Lure** | Spoofed "Commercial Purchase Receipt" — fraudulent `$625,000` invoice |
| **Target** | Faculty member, `uptc.edu[.]co` |
| **Completion** | 11/11 investigation questions solved (100%) |

---

## Key Investigation Findings

- **Header & Authentication Failures:** Sender IP `18.208.22[.]104` failed authentication (**SPF:** softfail, **DKIM:** fail/neutral, **DMARC:** fail). The Return-Path (`erikajohana.lopez@uptc.edu[.]co`) did not align with the originating IP's rDNS (`inpost.tmes.trendmicro[.]com`), confirming sender spoofing.
- **Multi-Payload Hosting:** The lure URL resolved to `107.175.247[.]199`, hosting three distinct payloads under `/loader/` tagged **CoinMiner**, **BitRAT**, and **AsyncRAT** on URLhaus.
- **BitRAT (`bf762869...39`):** Drops to `C:\Users\admin\AppData\Roaming\Ozndzodb\Jzwvix.exe`, sets persistence under `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`, delays execution 50 seconds via Base64-encoded PowerShell (`Start-Sleep -Seconds 50`), and beacons to `gh9st.mywire[.]org`.
- **AsyncRAT (`5ca46870...91`):** Uses the **Telegram Bot API** (`bot5610920260`) over `api.telegram[.]org` for command-and-control polling.

---

## Draft Sigma Detection Rules

Translated sandbox behaviors into 3 draft Sigma rules as a detection-engineering exercise:

| Technique | Behavior Targeted | Rule File |
| :--- | :--- | :--- |
| `T1059.001` | Base64-encoded PowerShell sleep evasion | [`powershell_encoded_sleep_evasion.yml`](Detections/powershell_encoded_sleep_evasion.yml) |
| `T1547.001` | Suspicious `HKCU\Run` persistence from `AppData\Roaming` | [`registry_autorun_appdata_roaming.yml`](Detections/registry_autorun_appdata_roaming.yml) |
| `T1102` | Outbound Telegram Bot API C2 polling pattern | [`telegram_bot_api_c2_pattern.yml`](Detections/telegram_bot_api_c2_pattern.yml) |

---

## Key Evidence

### Email Header Authentication Failures (PhishTool)
![PhishTool Authentication Failures](screenshots/01_phishtool_authentication.png)

<details>
<summary><strong>View Sandbox Detonation Evidence (BitRAT Persistence & AsyncRAT Telegram C2)</strong></summary>

#### BitRAT Registry Run Key Persistence (ANY.RUN)
![BitRAT Registry Persistence](screenshots/10_anyrun_registry_persistence.png)

#### AsyncRAT Telegram Bot API C2 Traffic (tria.ge)
![AsyncRAT Telegram C2](screenshots/16_triage_telegram_c2.png)

</details>

---

## Tools Used

- **PhishTool** — RFC 822 header, SPF/DKIM/DMARC, and URL extraction
- **URLhaus & MalwareBazaar (abuse.ch)** — Payload history and sample metadata
- **VirusTotal** — File/network relations and detection ratios
- **ANY.RUN & tria.ge** — Dynamic malware detonation and C2 verification
- **CyberChef** — Base64 decoding of the PowerShell loader

## Repository Structure

```text
├── README.md        # Investigation overview
├── report.md        # Full incident response report & defanged IOC matrix
├── Detections/      # 3 draft Sigma rules (T1059.001, T1547.001, T1102)
└── screenshots/     # 16 captured evidence artifacts (01–16)
```

> [!NOTE]
> Produced for defensive security research as part of a controlled CyberDefenders lab. All IOCs are defanged; do not interact with listed domains, IPs, or URLs outside an isolated analysis environment.
