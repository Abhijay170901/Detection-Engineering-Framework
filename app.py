import streamlit as st
import pandas as pd

# --- ARCHITECTURAL THEME & CONFIG ---
st.set_page_config(page_title="Advanced Detection & Engineering Framework", layout="wide", page_icon="🛡️")

st.markdown("""
    <style>
    .main { background: #0d1117; color: #c9d1d9; }
    h1, h2, h3 { color: #58a6ff; font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; }
    div[data-testid="stMetricValue"] { color: #3fb950; font-family: 'Courier New', Courier, monospace; font-size: 2rem;}
    .stCodeBlock { border: 1px solid #30363d; border-radius: 8px; background-color: #010409;}
    .css-1d391kg { background-color: #161b22; border: 1px solid #30363d; border-radius: 10px; padding: 20px;}
    </style>
    """, unsafe_allow_html=True)

# --- HEADER ---
st.title("🛡️ Autonomous Security Engineering & Response Framework")
st.markdown("### Architecture: Zero-Trust | Governance: NIST CSF 2.0 | Engine: Cross-Domain Correlation")

# --- CORE KPI DASHBOARD ---
m1, m2, m3, m4 = st.columns(4)
m1.metric("Framework Alignment", "NIST 800-53")
m2.metric("Telemetry Latency", "12ms (Optimized)")
m3.metric("SOAR Automation Rate", "98.4%")
m4.metric("Active Playbooks", "Tier-0 Isolation")

st.divider()

# --- THE 6 DIAGNOSTIC CODES MATRIX ---
st.header("🔑 Identity & Telemetry Diagnostic Matrix")
st.write("Engineered tracking of specific Entra ID (Azure AD) error codes and Windows OS Event IDs to map the adversary kill chain before payload execution.")

diagnostic_data = {
    "Kill Chain Stage": ["1. Reconnaissance", "2. Initial Access", "3. Execution", "4. Priv Escalation", "5. Defense Evasion", "6. Persistence"],
    "Diagnostic Code": ["Entra Error 50034", "Entra Error 50121", "Windows Event 4688", "Windows Event 4732", "Windows Event 1102", "Windows Event 4698"],
    "Code Definition": [
        "User account does not exist (Directory Enumeration)",
        "MFA Denied / Challenge Failed (Compromised Password)",
        "A new process has been created (LOLBIN execution)",
        "Member added to security-enabled group (Local Admin)",
        "The audit log was cleared (Anti-Forensics)",
        "A scheduled task was created (Survival over reboot)"
    ],
    "Automated Action": ["Log & Monitor", "Block IP via CA Policy", "Process Tree Analysis", "Entra Account Disable", "Isolate Host", "Quarantine Asset"]
}
st.table(pd.DataFrame(diagnostic_data))

st.divider()

# --- THE 6-SCENARIO ENGINEERING DEEP DIVE ---
st.header("🔬 Engineered Attack Lifecycle Simulation")
st.write("Click on the KQL expanders to view the underlying correlation logic.")

# SCENARIO 1
with st.container(border=True):
    st.subheader("1. Reconnaissance & Identity Enumeration (NIST ID.AM-1)")
    st.markdown("**MITRE:** TA0043 (Reconnaissance) | T1087 (Account Discovery)  |  **Diagnostic Trigger:** `Entra Error 50034` + `Entra Error 50126`")
    st.info("💡 **Engineering Logic:** Before reaching the endpoint, the attacker attempted to brute-force usernames, triggering 50034s. Once on the host, they ran `whoami` and `net user`, triggering process creation alerts.")
    with st.expander("💻 View Correlated KQL Query"):
        st.code("""
// Correlating Identity Recon with Endpoint Discovery
SigninLogs
| where ResultType in ("50034", "50126")
| summarize FailedAttempts = count() by IPAddress, UserPrincipalName
| join kind=inner (
    DeviceProcessEvents
    | where FileName in~ ("whoami.exe", "net.exe")
) on $left.UserPrincipalName == $right.AccountName
        """, language="sql")

# SCENARIO 2
with st.container(border=True):
    st.subheader("2. Initial Access & Payload Delivery (NIST PR.PT-4)")
    st.markdown("**MITRE:** TA0001 (Initial Access) | T1105 (Ingress Tool Transfer)  |  **Diagnostic Trigger:** `Entra Error 50121` (MFA Denied)")
    st.warning("⚠️ **Alert:** Attacker acquired a password but failed MFA (50121). They pivoted to a legacy endpoint and used `certutil.exe -urlcache` to bypass web filters.")
    with st.expander("💻 View Correlated KQL Query"):
        st.code("""
// Scheduled Query: LOLBIN Network Behavioral Catch
DeviceProcessEvents
| where FileName == "certutil.exe" 
| where ProcessCommandLine has_any ("urlcache", "split", "f")
| join kind=inner (DeviceNetworkEvents | where RemotePort == 443) on ProcessId
        """, language="sql")

# SCENARIO 3
with st.container(border=True):
    st.subheader("3. Execution & Process Anomalies (NIST DE.AE-2)")
    st.markdown("**MITRE:** TA0002 (Execution) | T1059.001 (PowerShell)  |  **Diagnostic Trigger:** `Windows Event 4688` (Process Creation)")
    st.markdown("**Context:** Identifying anomalous parent-child process relationships (e.g., `cmd.exe` spawning from `winword.exe` or hidden PowerShell windows).")
    with st.expander("💻 View Correlated KQL Query"):
        st.code("""
DeviceProcessEvents
| where FileName =~ "powershell.exe"
| where ProcessCommandLine contains "-WindowStyle Hidden" 
    or ProcessCommandLine contains "-ExecutionPolicy Bypass"
| project TimeGenerated, DeviceName, AccountName, ProcessCommandLine
        """, language="sql")

# SCENARIO 4
with st.container(border=True):
    st.subheader("4. Privilege Escalation (NIST PR.AC-4)")
    st.markdown("**MITRE:** TA0004 (Privilege Escalation) | T1078.003 (Local Accounts)  |  **Diagnostic Trigger:** `Windows Event 4732` / `Event 7045`")
    st.success("🤖 **SOAR Playbook:** `CDC-Disable-Compromised-Identity` triggered. Suspicious account added to Administrators group; Entra ID session instantly revoked.")
    with st.expander("💻 View Correlated KQL Query"):
        st.code("""
SecurityEvent
| where EventID == 4732
| where TargetUserName == "Administrators"
| project TimeGenerated, Computer, SubjectUserName, MemberName
        """, language="sql")

# SCENARIO 5
with st.container(border=True):
    st.subheader("5. Defense Evasion: Log Wiping (NIST PR.DS-1)")
    st.markdown("**MITRE:** TA0005 (Defense Evasion) | T1070.001 (Clear Windows Event Logs)  |  **Diagnostic Trigger:** `Windows Event 1102` (Audit Log Cleared)")
    st.error("🚨 **CRITICAL RULE:** Execution of `wevtutil cl Security`. High-fidelity indicator of compromise. Bypasses all standard triage queues.")
    with st.expander("💻 View Correlated KQL Query"):
        st.code("""
DeviceProcessEvents
| where FileName =~ "wevtutil.exe"
| where ProcessCommandLine has "cl" and ProcessCommandLine has "Security"
| project TimeGenerated, DeviceName, AccountName, ProcessCommandLine
        """, language="sql")

# SCENARIO 6
with st.container(border=True):
    st.subheader("6. Persistence & Automated Containment (NIST RS.MA-1)")
    st.markdown("**MITRE:** TA0003 (Persistence) | T1053.005 (Scheduled Task)  |  **Diagnostic Trigger:** `Windows Event 4698` (Task Created)")
    st.markdown("**SOAR Action:** API-driven Host Isolation executed to sever C2 callback while preserving RAM for forensic imaging.")
    with st.expander("💻 View Sentinel Playbook JSON"):
        st.code("""
// Sentinel Automation JSON Trigger Logic
{
  "AlertName": "CDC-Detection-LOLBIN-Behavioral",
  "Action": "IsolateDevice",
  "IsolationType": "Full",
  "Comment": "NIST Containment protocol engaged via SOAR."
}
        """, language="json")

st.divider()

# --- THE ENGINEERING DEEP DIVE ---
st.header("🛠️ Infrastructure & Data Engineering Log")
with st.expander("Case Study: Resolving Telemetry Ingestion Latency (Error 50121 Correlation)"):
    st.write("""
    **The Engineering Challenge:**
    During the deployment of the MDE sensor on Windows Server 2022, endpoint telemetry experienced a 20-minute indexing delay. Simultaneously, I needed to correlate this with Entra ID sign-in logs.

    **The Architecture Fix:**
    1. **Identity Layer:** Queried Entra ID for `Error 50121` (MFA Denied) to identify the specific compromised user identity.
    2. **Network Egress:** Verified MTU fragmentation and TLS 1.2 handshakes to `vortex-win.data.microsoft.com` via Port 443.
    3. **Service Triage:** Restarted the `DiagTrack` (Connected User Experiences and Telemetry) service to flush the local buffer.
    4. **Resolution:** Cross-domain visibility restored. Proven ability to correlate Identity failures (Entra) with Endpoint behaviors (Defender) using KQL inner joins.
    """)

st.caption("CONFIDENTIAL: This interface utilizes a simulated, NDA-compliant schema to demonstrate proprietary detection engineering, KQL correlation, and automated SOAR workflows.")