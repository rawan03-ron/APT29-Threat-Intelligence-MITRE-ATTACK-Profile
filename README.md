# 🕵️ Threat Intelligence Profile: APT29 (Cozy Bear / Midnight Blizzard)

**Analyst:** Rawan Semrin  
**Program:** NCSC — Masar Cybersecurity Training (Threat Intelligence & Threat Hunting)  
**Classification:** `TLP:WHITE` — Educational & Portfolio Research  
**Deliverables:** Full Intelligence Report & Impact-Scored MITRE ATT&CK Heatmap

---

## 1. APT Group Identity & Strategic Overview

| Attribute | Details |
| :--- | :--- |
| **Primary Designation** | `APT29` |
| **Aliases** | Cozy Bear, The Dukes, Midnight Blizzard, IRON HEMLOCK, NOBELIUM |
| **Suspected Attribution** | Russian Federation — SVR (Foreign Intelligence Service) |
| **Active Since** | ~2008 (Post-2018 operations covered in this profile) |
| **Primary Targets** | Government, Think Tanks, Healthcare, Technology, Defense Industrial Base |
| **Geographic Focus** | United States, Europe, NATO Members, Ukraine |
| **Motivation** | Strategic Espionage, Intelligence Collection, Political Influence |

**Strategic Overview:** APT29 is a disciplined, Tier-1 nation-state threat actor prioritizing stealth, long-term persistence, and intelligence collection over destructive actions. The group demonstrates exceptional OPSEC and continuously adapts its tradecraft to follow enterprise migrations toward cloud identity infrastructure `[S1]`.

---

## 2. Campaign Evolution: Comparative Analysis

### 2.1 Campaign A — SolarWinds Supply Chain Compromise (2020)
* **Timeframe (UTC):** `2019-10-01` to `2020-12-13` (Discovery Date)
* **Region:** United States & Global (`18,000+` organizations impacted)
* **Core Tradecraft:** Embedded the `SUNBURST` backdoor into a legitimately signed software update (`SolarWinds.Orion.Core.BusinessLayer.dll`) `[S2]`, remained dormant up to 14 days to bypass sandboxes, checked for security vendor processes (`T1562.001`), and communicated via encoded DNS subdomains (`avsvmcloud[.]com` — `T1071.004`) `[S3]`.

### 2.2 Campaign B — Microsoft 365 & Cloud Identity Operations (2023)
* **Timeframe (UTC):** `2023-01-01` to `2023-11-ongoing`
* **Region:** United States, United Kingdom, European Union
* **Core Tradecraft:** Pivoted from on-premises supply chain infiltration to identity-centric attacks—leveraging large-scale password spraying (`T1110.003`), rogue OAuth application registrations (`T1098.001`), OAuth token theft (`T1550.001`) `[S4, S5]`, and HTTPS C2 channels blending into legitimate Microsoft Graph API traffic (`T1102`) `[S4]`.

### 2.3 TTP Evolution Matrix (2020 vs. 2023)
![APT29 TTP Evolution Comparison](images/01-ttp-evolution-comparison.jpg.png)

---

## 3. Generalized Behavior Chain (MITRE ATT&CK Lifecycle)

1. **Initial Access:** Software Supply Chain Compromise (`T1195.002` — SolarWinds Orion) `[S2]` and large-scale M365 Password Spraying (`T1110.003`) `[S4]`.
2. **Execution:** In-memory PowerShell execution (`T1059.001` — `SUNSHUTTLE`, `RAINDROP`) `[S3]` and Windows Command Shell (`T1059.003`) `[S2]`.
3. **Persistence:** Registry Run Keys (`T1547.001` — early loaders) `[S1]` evolving to Azure Service Principal & OAuth credential additions (`T1098.001`) `[S5]`.
4. **Privilege Escalation:** Abuse of compromised Valid Accounts (`T1078`) `[S4]` and UAC bypass mechanisms (`T1548`) `[S3]`.
5. **Defense Evasion:** Signed binary masquerading (`T1036`) `[S2]`, custom XOR/Ored DNS encoding (`T1027`) `[S3]`, and security tool blocklisting (`T1562.001`) `[S2]`.
6. **Discovery:** System and domain profiling (`T1082`) `[S1]` alongside Active Directory account enumeration (`T1087`) `[S3]`.
7. **Lateral Movement:** Application Access Token replay across cloud tenants (`T1550.001`) `[S5]` and SMB/Admin Shares on-premises (`T1021.002`) `[S3]`.
8. **Command & Control:** DNS subdomain tunneling (`T1071.004`) `[S2]` transitioning to legitimate cloud Web Services via Microsoft Graph API (`T1102`) `[S4]`.
9. **Collection:** Remote Email Collection from senior government accounts (`T1114.002`) `[S2]` and SharePoint/OneDrive data harvesting (`T1530`) `[S5]`.
10. **Exfiltration & Impact:** Exfiltration over DNS and cloud HTTPS (`T1048`) `[S2, S4]` for long-term strategic espionage without ransomware or destructive payloads `[S1]`.

---

## 4. MITRE ATT&CK Navigator Mapping (Impact-Scored)

* **Impact Scoring & Color Legend:** `High (90) = #ff0000` | `Medium (60) = #ff9933` | `Low (30) = #8ec843`

![MITRE ATT&CK Navigator Heatmap](images/02-attack-navigator-matrix.jpg_n.png)

### Technique Evidence & Campaign Variants
![High and Medium Impact Techniques](images/03-attack-techniques-high-med.jpg_n.png)
![Medium Impact Techniques Continued](images/03b-attack-techniques-med.jpg.png)
![Low Impact Techniques](images/04-attack-techniques-low.jpg.png)

---

## 5. High-Confidence IoC Appendix

* **Durable:** Retains detection efficacy for months/years (file hashes, core C2 domains).
* **Ephemeral:** Short-lived infrastructure valid for days/weeks (rotating C2 IPs).
* **Poison-prone:** Shared with legitimate traffic; requires behavioral correlation.

![APT29 IoC Appendix](images/05-ioc-appendix.png.png)

---

## 6. Executive Risk Communication & GRC Hardening

### 6.1 Leadership Risk Summary
APT29's shift from perimeter supply chain compromises to **cloud identity abuse** means perimeter firewalls alone cannot detect or block intrusion. Organizations relying on single-factor authentication or unmonitored OAuth permissions face prolonged, silent intelligence exfiltration.

### 6.2 Governance & Hardening Recommendations (`ISO 27001` / `NIST CSF` Aligned)
* **Universal Phishing-Resistant MFA (`ISO 27001 A.8.5` / `NIST PR.AA-03`):** Enforce FIDO2/WebAuthn MFA across all accounts, prioritizing Global Administrators and external-facing cloud tenants.
* **OAuth & Service Principal Governance (`ISO 27001 A.5.15` / `A.8.2`):** Restrict user consent for third-party OAuth applications, enforce least-privilege API scopes, and audit Entra ID (Azure AD) service principal credential additions quarterly.
* **Conditional Access & Telemetry (`ISO 27001 A.8.16` / `NIST DE.CM-01`):** Restrict cloud resource access to compliant, managed devices and ingest Entra ID sign-in/audit logs into SIEM to detect password sprays and anomalous `Microsoft Graph API` user agents.
