# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudheer Kumar
"""RAT Flea Cortex — reference data: assets, rules, frameworks, sample telemetry.

This mirrors the demo console so the backend and UI tell the same story.
In production these come from the asset graph (shared with RAT Flea OT-ASM),
the rule repository, and live collectors.
"""

# ------------------------------------------------------------------ assets
ASSETS = [
    {"name": "CORP-DC-01", "ip": "10.20.0.5", "level": 4, "role": "Domain controller", "zone": "Enterprise", "crit": 4, "vendor": "Microsoft", "fw": "2022", "exposed": False, "kev": 0, "cves": 2, "owner": "IT"},
    {"name": "CORP-LT-114", "ip": "10.20.4.31", "level": 4, "role": "Corporate laptop", "zone": "Enterprise", "crit": 2, "vendor": "Dell", "fw": "Win11", "exposed": False, "kev": 1, "cves": 5, "owner": "IT"},
    {"name": "DMZ-JUMP-01", "ip": "10.30.0.8", "level": 3.5, "role": "Jump host", "zone": "IT/OT DMZ", "crit": 3, "vendor": "Xona", "fw": "5.5", "exposed": True, "kev": 0, "cves": 1, "owner": "OT"},
    {"name": "HIST-01", "ip": "10.30.0.20", "level": 3.5, "role": "Historian", "zone": "IT/OT DMZ", "crit": 3, "vendor": "OSIsoft PI", "fw": "2023", "exposed": False, "kev": 0, "cves": 3, "owner": "OT"},
    {"name": "ENG-WS-01", "ip": "10.40.2.10", "level": 2, "role": "Engineering workstation", "zone": "Control", "crit": 4, "vendor": "Siemens TIA", "fw": "v18", "exposed": False, "kev": 0, "cves": 4, "owner": "OT"},
    {"name": "ENG-WS-02", "ip": "10.40.2.15", "level": 2, "role": "Engineering workstation", "zone": "Control", "crit": 4, "vendor": "Siemens TIA", "fw": "v18", "exposed": False, "kev": 1, "cves": 6, "owner": "OT"},
    {"name": "HMI-01", "ip": "10.40.2.30", "level": 2, "role": "HMI", "zone": "Control", "crit": 5, "vendor": "Wonderware", "fw": "2020R2", "exposed": True, "kev": 1, "cves": 7, "owner": "OT"},
    {"name": "PLC-BLR-01", "ip": "10.50.1.10", "level": 1, "role": "PLC - boiler", "zone": "Process", "crit": 5, "vendor": "Schneider M580", "fw": "3.20", "exposed": False, "kev": 0, "cves": 2, "owner": "OT", "envelope": {"BOILER1.PRESSURE_SP": [800, 1300]}},
    {"name": "PLC-PKG-02", "ip": "10.50.1.21", "level": 1, "role": "PLC - packaging", "zone": "Process", "crit": 4, "vendor": "Siemens S7-1500", "fw": "2.9", "exposed": False, "kev": 0, "cves": 1, "owner": "OT"},
    {"name": "RTU-SUB-07", "ip": "10.50.3.7", "level": 1, "role": "RTU - substation", "zone": "Process", "crit": 5, "vendor": "SEL-3530", "fw": "R4", "exposed": False, "kev": 0, "cves": 0, "owner": "OT"},
    {"name": "SIS-FG-01", "ip": "10.50.4.4", "level": 1, "role": "Safety controller", "zone": "Safety (SIS)", "crit": 5, "vendor": "Triconex", "fw": "11.3", "exposed": False, "kev": 0, "cves": 1, "owner": "Safety"},
    {"name": "PLANT-AP-3", "ip": "10.40.9.3", "level": 2, "role": "Wireless AP", "zone": "Control", "crit": 2, "vendor": "Cisco IW", "fw": "17.9", "exposed": False, "kev": 0, "cves": 1, "owner": "OT"},
    {"name": "IIOT-GW-04", "ip": "10.40.7.4", "level": 3, "role": "IIoT telemetry gateway", "zone": "IIoT edge", "crit": 3, "vendor": "HPE Edgeline", "fw": "2.4", "exposed": True, "kev": 1, "cves": 4, "owner": "OT", "cls": "IIoT"},
    {"name": "IOT-CAM-12", "ip": "10.40.8.12", "level": 2, "role": "IP camera", "zone": "IIoT edge", "crit": 2, "vendor": "Axis", "fw": "10.12", "exposed": True, "kev": 1, "cves": 6, "owner": "Facilities", "cls": "IoT"},
    {"name": "BMS-CTRL-2", "ip": "10.40.6.5", "level": 2, "role": "Building controller (BACnet)", "zone": "Building", "crit": 3, "vendor": "Honeywell", "fw": "7.2", "exposed": False, "kev": 0, "cves": 2, "owner": "Facilities", "cls": "IIoT"},
]
ENG_ALLOW = ["ENG-WS-01", "ENG-WS-02"]
READ_BASELINE = {"ENG-WS-01": 200, "HIST-01": 5000}
MAINT = {"day": 6, "from": 10, "to": 14}  # Python weekday(): Sunday == 6

# ------------------------------------------------------------- ATT&CK (ICS v19, subset)
TECH = {
    "T1110": ("Brute Force", "ent", ["Credential Access"]),
    "T1078": ("Valid Accounts", "ent", ["Initial Access"]),
    "T1003.001": ("LSASS Memory", "ent", ["Credential Access"]),
    "T1486": ("Data Encrypted for Impact", "ent", ["Impact"]),
    "T0855": ("Unauthorized Command Message", "ics", ["Impair Process Control"]),
    "T0843": ("Program Download", "ics", ["Lateral Movement"]),
    "T0857": ("System Firmware", "ics", ["Persistence"]),
    "T0858": ("Change Operating Mode", "ics", ["Execution"]),
    "T0836": ("Modify Parameter", "ics", ["Impair Process Control"]),
    "T0831": ("Manipulation of Control", "ics", ["Impact"]),
    "T0816": ("Device Restart/Shutdown", "ics", ["Inhibit Response Function"]),
    "T0848": ("Rogue Master", "ics", ["Initial Access"]),
    "T0846": ("Remote System Discovery", "ics", ["Discovery"]),
    "T0861": ("Point & Tag Identification", "ics", ["Collection"]),
    "T0883": ("Internet Accessible Device", "ics", ["Initial Access"]),
    "T0812": ("Default Credentials", "ics", ["Lateral Movement"]),
    "T0822": ("External Remote Services", "ics", ["Initial Access"]),
    "T0886": ("Remote Services", "ics", ["Lateral Movement"]),
    "T0828": ("Loss of Productivity", "ics", ["Impact"]),
    "T0880": ("Loss of Safety", "ics", ["Impact"]),
    "T0814": ("Denial of Service", "ics", ["Inhibit Response Function"]),
    "T0878": ("Alarm Suppression", "ics", ["Inhibit Response Function"]),
    "T0819": ("Exploit Public-Facing App", "ics", ["Initial Access"]),
    "T0869": ("Standard App Layer Protocol", "ics", ["Command and Control"]),
    "T0884": ("Connection Proxy", "ics", ["Command and Control"]),
    "T0856": ("Spoof Reporting Message", "ics", ["Evasion"]),
    "T0830": ("Adversary-in-the-Middle", "ics", ["Collection"]),
    "T0821": ("Modify Controller Tasking", "ics", ["Execution"]),
    "T0803": ("Block Command Message", "ics", ["Inhibit Response Function"]),
    "T0888": ("Remote System Information Discovery", "ics", ["Discovery"]),
    "T0842": ("Network Sniffing", "ics", ["Discovery"]),
    "T0859": ("Valid Accounts", "ics", ["Lateral Movement"]),
    "T0847": ("Replication Through Removable Media", "ics", ["Initial Access"]),
    "T0867": ("Lateral Tool Transfer", "ics", ["Lateral Movement"]),
    "T0860": ("Wireless Compromise", "ics", ["Initial Access"]),
    "T0813": ("Denial of Control", "ics", ["Impact"]),
    "T0840": ("Network Connection Enumeration", "ics", ["Discovery"]),
    # --- full ATT&CK-for-ICS matrix (completes the universe coverage is measured against) ---
    "T0817": ("Drive-by Compromise", "ics", ["Initial Access"]),
    "T0866": ("Exploitation of Remote Services", "ics", ["Initial Access"]),
    "T0865": ("Spearphishing Attachment", "ics", ["Initial Access"]),
    "T0862": ("Supply Chain Compromise", "ics", ["Initial Access"]),
    "T0864": ("Transient Cyber Asset", "ics", ["Initial Access"]),
    "T0807": ("Command-Line Interface", "ics", ["Execution"]),
    "T0871": ("Execution through API", "ics", ["Execution"]),
    "T0823": ("Graphical User Interface", "ics", ["Execution"]),
    "T0834": ("Native API", "ics", ["Execution"]),
    "T0853": ("Scripting", "ics", ["Execution"]),
    "T0863": ("User Execution", "ics", ["Execution"]),
    "T0891": ("Hardcoded Credentials", "ics", ["Persistence"]),
    "T0889": ("Modify Program", "ics", ["Persistence"]),
    "T0873": ("Project File Infection", "ics", ["Persistence"]),
    "T0839": ("Module Firmware", "ics", ["Persistence"]),
    "T0890": ("Exploitation for Privilege Escalation", "ics", ["Privilege Escalation"]),
    "T0874": ("Hooking", "ics", ["Privilege Escalation"]),
    "T0820": ("Exploitation for Evasion", "ics", ["Evasion"]),
    "T0872": ("Indicator Removal on Host", "ics", ["Evasion"]),
    "T0849": ("Masquerading", "ics", ["Evasion"]),
    "T0851": ("Rootkit", "ics", ["Evasion"]),
    "T0887": ("Wireless Sniffing", "ics", ["Discovery"]),
    "T0802": ("Automated Collection", "ics", ["Collection"]),
    "T0811": ("Data from Information Repositories", "ics", ["Collection"]),
    "T0893": ("Data from Local System", "ics", ["Collection"]),
    "T0868": ("Detect Operating Mode", "ics", ["Collection"]),
    "T0877": ("I/O Image", "ics", ["Collection"]),
    "T0801": ("Monitor Process State", "ics", ["Collection"]),
    "T0845": ("Program Upload", "ics", ["Collection"]),
    "T0852": ("Screen Capture", "ics", ["Collection"]),
    "T0885": ("Commonly Used Port", "ics", ["Command and Control"]),
    "T0800": ("Activate Firmware Update Mode", "ics", ["Inhibit Response Function"]),
    "T0804": ("Block Reporting Message", "ics", ["Inhibit Response Function"]),
    "T0805": ("Block Serial COM", "ics", ["Inhibit Response Function"]),
    "T0892": ("Change Credential", "ics", ["Inhibit Response Function"]),
    "T0809": ("Data Destruction", "ics", ["Inhibit Response Function"]),
    "T0835": ("Manipulate I/O Image", "ics", ["Inhibit Response Function"]),
    "T0838": ("Modify Alarm Settings", "ics", ["Inhibit Response Function"]),
    "T0881": ("Service Stop", "ics", ["Inhibit Response Function"]),
    "T0806": ("Brute Force I/O", "ics", ["Impair Process Control"]),
    "T0879": ("Damage to Property", "ics", ["Impact"]),
    "T0815": ("Denial of View", "ics", ["Impact"]),
    "T0826": ("Loss of Availability", "ics", ["Impact"]),
    "T0827": ("Loss of Control", "ics", ["Impact"]),
    "T0837": ("Loss of Protection", "ics", ["Impact"]),
    "T0829": ("Loss of View", "ics", ["Impact"]),
    "T0832": ("Manipulation of View", "ics", ["Impact"]),
    "T0882": ("Theft of Operational Information", "ics", ["Impact"]),
    "T1021.002": ("SMB/Admin Shares", "ent", ["Lateral Movement"]),
}
ICS_TACTICS = ["Initial Access", "Execution", "Persistence", "Evasion", "Discovery", "Lateral Movement",
               "Collection", "Command and Control", "Inhibit Response Function", "Impair Process Control", "Impact"]
SEVW = {"Low": 1, "Medium": 2, "High": 3, "Critical": 4}

# ------------------------------------------------------------- kill chain (ICS Cyber Kill Chain)
KC_PHASES = [
    {"k": "recon", "s": 1, "name": "Reconnaissance"},
    {"k": "delivery", "s": 1, "name": "Delivery & Exploit"},
    {"k": "install", "s": 1, "name": "Install / C2"},
    {"k": "act1", "s": 1, "name": "Act - IT Discovery"},
    {"k": "pivot", "s": 1, "name": "Pivot to OT"},
    {"k": "develop", "s": 2, "name": "ICS Recon & Develop"},
    {"k": "modify", "s": 2, "name": "Install / Modify ICS"},
    {"k": "execute", "s": 2, "name": "Execute ICS Attack"},
    {"k": "impact", "s": 2, "name": "Impact / Loss"},
]

# ------------------------------------------------------------- detection rules
RULES = [
    {"id": "CTX-P-01", "eng": "Protocol", "dom": "ot", "sev": "High", "name": "Controller write from non-engineering host", "tech": ["T0855"], "sr": ["SR 2.1"], "pb": "RX-G1", "kc": "execute"},
    {"id": "CTX-P-02", "eng": "Protocol", "dom": "ot", "sev": "Critical", "name": "Program download from non-engineering host", "tech": ["T0843"], "sr": ["SR 3.4"], "pb": "RX-G1", "kc": "modify"},
    {"id": "CTX-P-03", "eng": "Protocol", "dom": "ot", "sev": "Critical", "name": "Controller switched to STOP/PROGRAM", "tech": ["T0858"], "sr": ["SR 2.1"], "pb": "RX-G1", "kc": "execute"},
    {"id": "CTX-P-04", "eng": "Protocol", "dom": "ot", "sev": "Critical", "name": "Firmware transfer to controller", "tech": ["T0857"], "sr": ["SR 3.4"], "pb": "RX-G1", "kc": "modify"},
    {"id": "CTX-P-05", "eng": "Protocol", "dom": "ot", "sev": "High", "name": "Remote device restart command", "tech": ["T0816"], "sr": ["SR 7.1"], "pb": "RX-G1", "kc": "execute"},
    {"id": "CTX-P-06", "eng": "Protocol", "dom": "ot", "sev": "Critical", "name": "Breaker command from non-SCADA source (IEC 104)", "tech": ["T0855", "T0831"], "sr": ["SR 2.1"], "pb": "RX-E1", "kc": "impact"},
    {"id": "CTX-P-07", "eng": "Protocol", "dom": "ot", "sev": "High", "name": "IEC 61850 GOOSE from unknown publisher / stNum jump", "tech": ["T0856", "T0830"], "sr": ["SR 3.1"], "pb": "RX-E1", "kc": "execute"},
    {"id": "CTX-P-08", "eng": "Protocol", "dom": "ot", "sev": "High", "name": "CIP program download or mode change (EtherNet/IP)", "tech": ["T0843", "T0858"], "sr": ["SR 3.4"], "pb": "RX-G1", "kc": "modify"},
    {"id": "CTX-P-09", "eng": "Protocol", "dom": "ot", "sev": "High", "name": "OPC UA write/method call from unknown client", "tech": ["T0855"], "sr": ["SR 1.2"], "pb": "RX-G1", "kc": "execute"},
    {"id": "CTX-P-10", "eng": "Protocol", "dom": "ot", "sev": "Medium", "name": "Controller identification / enumeration scan", "tech": ["T0888", "T0846"], "sr": ["SR 6.2"], "pb": "RX-G2", "kc": "develop"},
    {"id": "CTX-P-11", "eng": "Protocol", "dom": "ot", "sev": "Critical", "name": "Safety controller program/mode change (TriStation)", "tech": ["T0880"], "sr": ["SR 3.4"], "pb": "RX-O1", "kc": "modify"},
    {"id": "CTX-P-12", "eng": "Protocol", "dom": "ot", "sev": "High", "name": "Modify controller tasking / logic block change", "tech": ["T0821"], "sr": ["SR 3.4"], "pb": "RX-G1", "kc": "modify"},
    {"id": "CTX-P-13", "eng": "Protocol", "dom": "ot", "sev": "High", "name": "Unknown device speaking industrial protocol", "tech": ["T0848"], "sr": ["SR 1.2"], "pb": "RX-G2", "kc": "develop"},
    {"id": "CTX-P-14", "eng": "Protocol", "dom": "ot", "sev": "Medium", "name": "Unauthorized time-sync / clock change to controller", "tech": ["T0856"], "sr": ["SR 3.1"], "pb": "RX-G1", "kc": "develop"},
    {"id": "CTX-P-15", "eng": "Protocol", "dom": "ot", "sev": "High", "name": "Block or suppress command/reporting message", "tech": ["T0803"], "sr": ["SR 7.1"], "pb": "RX-G1", "kc": "execute"},
    {"id": "CTX-P-16", "eng": "Protocol", "dom": "ot", "sev": "High", "name": "BACnet write to building controller from non-BMS host", "tech": ["T0855"], "sr": ["SR 2.1"], "pb": "RX-G2", "kc": "execute"},
    {"id": "CTX-F-01", "eng": "Physics", "dom": "ot", "sev": "Critical", "name": "Setpoint outside safe envelope", "tech": ["T0836"], "sr": ["SR 3.6"], "pb": "RX-G1", "kc": "impact"},
    {"id": "CTX-F-02", "eng": "Physics", "dom": "ot", "sev": "Critical", "name": "Sensor value / cross-tag physics mismatch", "tech": ["T0856"], "sr": ["SR 3.6"], "pb": "RX-G1", "kc": "impact"},
    {"id": "CTX-F-03", "eng": "Physics", "dom": "ot", "sev": "High", "name": "Setpoint step exceeds allowed rate of change", "tech": ["T0836"], "sr": ["SR 3.6"], "pb": "RX-G1", "kc": "execute"},
    {"id": "CTX-F-04", "eng": "Physics", "dom": "ot", "sev": "High", "name": "Alarm limit widened or shelved", "tech": ["T0878"], "sr": ["SR 6.2"], "pb": "RX-G1", "kc": "execute"},
    {"id": "CTX-F-05", "eng": "Physics", "dom": "ot", "sev": "Critical", "name": "Dosing/emission value beyond regulatory limit", "tech": ["T0836", "T0831"], "sr": ["SR 3.6"], "pb": "RX-G1", "kc": "impact"},
    {"id": "CTX-F-06", "eng": "Physics", "dom": "ot", "sev": "High", "name": "Sensor flatline / frozen value (loss of view)", "tech": ["T0856"], "sr": ["SR 3.6"], "pb": "RX-G1", "kc": "execute"},
    {"id": "CTX-F-07", "eng": "Physics", "dom": "ot", "sev": "Critical", "name": "Actuator command without expected feedback", "tech": ["T0831"], "sr": ["SR 3.6"], "pb": "RX-G1", "kc": "impact"},
    {"id": "CTX-F-08", "eng": "Physics", "dom": "ot", "sev": "Critical", "name": "Safety trip threshold modified", "tech": ["T0836", "T0880"], "sr": ["SR 3.6"], "pb": "RX-O1", "kc": "modify"},
    {"id": "CTX-B-01", "eng": "Baseline", "dom": "ot", "sev": "Medium", "name": "New communication pair at Level 0-2", "tech": ["T0886"], "sr": ["SR 5.1"], "pb": "RX-G2", "kc": "pivot"},
    {"id": "CTX-B-02", "eng": "Baseline", "dom": "ot", "sev": "Medium", "name": "Bulk tag reads above baseline", "tech": ["T0861"], "sr": ["SR 6.2"], "pb": "RX-G1", "kc": "develop"},
    {"id": "CTX-B-03", "eng": "Baseline", "dom": "ot", "sev": "High", "name": "Engineering change outside maintenance window", "tech": ["T0843"], "sr": ["SR 3.4"], "pb": "RX-G1", "kc": "modify"},
    {"id": "CTX-B-04", "eng": "Baseline", "dom": "ot", "sev": "Medium", "name": "Wireless de-authentication burst", "tech": ["T0814"], "sr": ["SR 7.1"], "pb": "RX-G2", "kc": "execute"},
    {"id": "CTX-B-05", "eng": "Baseline", "dom": "ot", "sev": "Medium", "name": "Periodic beaconing to a new external destination", "tech": ["T0869"], "sr": ["SR 5.2"], "pb": "RX-G2", "kc": "install"},
    {"id": "CTX-B-06", "eng": "Baseline", "dom": "ot", "sev": "Medium", "name": "Network sniffing / port-mirror anomaly", "tech": ["T0842"], "sr": ["SR 6.2"], "pb": "RX-G2", "kc": "develop"},
    {"id": "CTX-B-07", "eng": "Baseline", "dom": "x", "sev": "High", "name": "UEBA: engineering account anomalous activity", "tech": ["T0859"], "sr": ["SR 1.11"], "pb": "RX-G3", "kc": "act1"},
    {"id": "CTX-B-08", "eng": "Baseline", "dom": "ot", "sev": "Medium", "name": "Removable media connected to engineering workstation", "tech": ["T0847"], "sr": ["SR 3.2"], "pb": "RX-G3", "kc": "delivery"},
    {"id": "CTX-B-09", "eng": "Baseline", "dom": "ot", "sev": "Medium", "name": "Protocol function anomaly vs learned profile", "tech": ["T0830"], "sr": ["SR 3.1"], "pb": "RX-G1", "kc": "develop"},
    {"id": "CTX-B-10", "eng": "Baseline", "dom": "x", "sev": "High", "name": "Lateral tool transfer into the control zone", "tech": ["T0867"], "sr": ["SR 5.1"], "pb": "RX-G2", "kc": "pivot"},
    {"id": "CTX-G-01", "eng": "Boundary", "dom": "x", "sev": "High", "name": "Purdue conduit bypass (L4-5 to L0-2)", "tech": ["T0886"], "sr": ["SR 5.1"], "pb": "RX-G2", "kc": "pivot"},
    {"id": "CTX-G-02", "eng": "Boundary", "dom": "x", "sev": "Critical", "name": "Vendor session then controller change", "tech": ["T0822", "T0886"], "sr": ["SR 2.6"], "pb": "RX-O1", "kc": "pivot"},
    {"id": "CTX-G-03", "eng": "Boundary", "dom": "x", "sev": "High", "name": "Login to internet-exposed HMI", "tech": ["T0883"], "sr": ["SR 5.2"], "pb": "RX-G2", "kc": "delivery"},
    {"id": "CTX-G-04", "eng": "Boundary", "dom": "x", "sev": "Critical", "name": "Ransomware/wiper precursor on HMI or EWS", "tech": ["T1486", "T0828"], "sr": ["SR 7.3"], "pb": "RX-G3", "kc": "install"},
    {"id": "CTX-G-05", "eng": "Boundary", "dom": "x", "sev": "High", "name": "Default credentials used on HMI/controller", "tech": ["T0812"], "sr": ["SR 1.5"], "pb": "RX-G2", "kc": "delivery"},
    {"id": "CTX-G-06", "eng": "Boundary", "dom": "x", "sev": "High", "name": "Exploit against public-facing OT application", "tech": ["T0819"], "sr": ["SR 5.2"], "pb": "RX-G2", "kc": "delivery"},
    {"id": "CTX-G-07", "eng": "Boundary", "dom": "x", "sev": "Medium", "name": "New remote-access account created for OT", "tech": ["T0859"], "sr": ["SR 1.13"], "pb": "RX-G3", "kc": "install"},
    {"id": "CTX-G-08", "eng": "Boundary", "dom": "x", "sev": "High", "name": "Exploitation of remote services into DMZ", "tech": ["T0886"], "sr": ["SR 5.2"], "pb": "RX-G2", "kc": "pivot"},
    {"id": "CTX-G-09", "eng": "Boundary", "dom": "ot", "sev": "Medium", "name": "Replication through removable media (cross-zone)", "tech": ["T0847"], "sr": ["SR 3.2"], "pb": "RX-G3", "kc": "delivery"},
    {"id": "CTX-IT-01", "eng": "Boundary", "dom": "it", "sev": "Medium", "name": "Brute force then successful logon", "tech": ["T1110", "T1078"], "sr": ["SR 1.11"], "pb": "RX-G3", "kc": "delivery"},
    {"id": "CTX-IT-02", "eng": "Boundary", "dom": "it", "sev": "High", "name": "Credential dumping on boundary host", "tech": ["T1003.001"], "sr": ["SR 3.2"], "pb": "RX-G3", "kc": "act1"},
    {"id": "CTX-IT-03", "eng": "Boundary", "dom": "it", "sev": "High", "name": "Remote service creation over admin share (PsExec)", "tech": ["T1021.002"], "sr": ["SR 2.1"], "pb": "RX-G3", "kc": "act1"},
    {"id": "CTX-I-01", "eng": "IIoT/IoT", "dom": "ot", "sev": "High", "name": "IIoT gateway beaconing to unknown cloud endpoint", "tech": ["T0869", "T0884"], "sr": ["SR 5.2"], "pb": "RX-G2", "kc": "install"},
    {"id": "CTX-I-02", "eng": "IIoT/IoT", "dom": "ot", "sev": "High", "name": "IoT device exposed with default credentials", "tech": ["T0883", "T0812"], "sr": ["SR 1.5"], "pb": "RX-G2", "kc": "delivery"},
    {"id": "CTX-I-03", "eng": "IIoT/IoT", "dom": "ot", "sev": "High", "name": "IIoT/IoT firmware OTA from unapproved source", "tech": ["T0857"], "sr": ["SR 3.4"], "pb": "RX-G2", "kc": "modify"},
    {"id": "CTX-I-04", "eng": "IIoT/IoT", "dom": "ot", "sev": "Medium", "name": "Rogue BACnet/Modbus device on building network", "tech": ["T0848"], "sr": ["SR 1.2"], "pb": "RX-G2", "kc": "develop"},
    {"id": "CTX-I-05", "eng": "IIoT/IoT", "dom": "ot", "sev": "High", "name": "IP camera stream / credential exfiltration", "tech": ["T0869"], "sr": ["SR 5.2"], "pb": "RX-G2", "kc": "install"},
    {"id": "CTX-I-06", "eng": "IIoT/IoT", "dom": "ot", "sev": "Medium", "name": "IIoT cloud API key abuse / anomalous API use", "tech": ["T0884"], "sr": ["SR 5.2"], "pb": "RX-G2", "kc": "install"},
    {"id": "CTX-I-07", "eng": "IIoT/IoT", "dom": "ot", "sev": "High", "name": "IoT botnet behaviour (Mirai-class scan/DoS)", "tech": ["T0814"], "sr": ["SR 7.1"], "pb": "RX-G2", "kc": "execute"},
    {"id": "CTX-I-08", "eng": "IIoT/IoT", "dom": "ot", "sev": "Medium", "name": "Zigbee/BLE wireless protocol anomaly", "tech": ["T0860"], "sr": ["SR 7.1"], "pb": "RX-G2", "kc": "develop"},
    {"id": "CTX-S-01", "eng": "Sequence", "dom": "x", "sev": "Critical", "name": "Discovery then control command (same source, 24h)", "tech": ["T0846", "T0855"], "sr": ["SR 6.2"], "pb": "RX-G1", "kc": "execute"},
    {"id": "CTX-S-02", "eng": "Sequence", "dom": "x", "sev": "Critical", "name": "Exposure reported by OT-ASM used in attack", "tech": ["T0883", "T0819"], "sr": ["SR 5.2"], "pb": "RX-G2", "kc": "delivery"},
    {"id": "CTX-S-03", "eng": "Sequence", "dom": "x", "sev": "Critical", "name": "Safety-system tampering + process change (6h)", "tech": ["T0880"], "sr": ["SR 3.4"], "pb": "RX-O1", "kc": "impact"},
    {"id": "CTX-S-04", "eng": "Sequence", "dom": "x", "sev": "Critical", "name": "Breaker commands to 2+ devices within 5 min", "tech": ["T0831", "T0813"], "sr": ["SR 7.1"], "pb": "RX-E1", "kc": "impact"},
    {"id": "CTX-S-05", "eng": "Sequence", "dom": "x", "sev": "Critical", "name": "IT credential compromise then OT write (72h)", "tech": ["T1078", "T0855"], "sr": ["SR 2.1"], "pb": "RX-G1", "kc": "execute"},
    {"id": "CTX-S-06", "eng": "Sequence", "dom": "x", "sev": "Critical", "name": "Full ransomware chain reaching OT", "tech": ["T1486", "T0828"], "sr": ["SR 7.3"], "pb": "RX-G3", "kc": "impact"},
    {"id": "CTX-S-07", "eng": "Sequence", "dom": "x", "sev": "High", "name": "Vendor access then logic change then golden-image drift", "tech": ["T0822", "T0843"], "sr": ["SR 3.4"], "pb": "RX-O1", "kc": "modify"},
    {"id": "CTX-S-08", "eng": "Sequence", "dom": "x", "sev": "High", "name": "Reconnaissance sweep across multiple zones", "tech": ["T0846", "T0840"], "sr": ["SR 6.2"], "pb": "RX-G2", "kc": "develop"},
]

# ------------------------------------------------------------- Reflex playbooks
PLAYBOOKS = {
    "RX-G1": {"name": "Unauthorised controller change", "steps": [[0, "Capture logic diff, controller state and historian snapshot"], [2, "Block source at the IT/OT conduit firewall"], [3, "Lock controller key-switch to RUN and verify logic against golden image"], [3, "Move affected process to manual control"]]},
    "RX-G2": {"name": "Rogue device / exposed access", "steps": [[0, "Fingerprint and locate the device; snapshot flow"], [2, "Shut the switch port or close the exposed service"], [0, "Raise the OT-ASM exposure to active and open a fix ticket"]]},
    "RX-G3": {"name": "Credential / ransomware precursor", "steps": [[0, "Snapshot process tree and account activity"], [1, "Disable account and isolate boundary IT host"], [3, "Isolate HMI; operators move to local panels"]]},
    "RX-O1": {"name": "Safety-system / vendor-access event", "steps": [[0, "Capture session and SIS program checksum"], [2, "End the vendor session and block the EWS at the conduit"], [3, "SIS key-switch to RUN; process-safety decision on controlled shutdown"]]},
}
TIER_RULE = ["Autonomous", "Autonomous (1 analyst can override)", "SOC analyst + OT owner", "SOC lead + plant safety engineer - recommend only"]

# ------------------------------------------------------------- compliance
COMPLIANCE = [
    {"fw": "SOC 2 Type 2 (TSC)", "scope": "Trust Services Criteria CC1-CC9, A1, C1, PI1", "total": 61, "met": 52},
    {"fw": "IEC 62443-3-3", "scope": "System security requirements FR1-FR7", "total": 51, "met": 42},
    {"fw": "IEC 62443-2-1", "scope": "CSMS - security programme", "total": 20, "met": 16},
    {"fw": "NERC CIP", "scope": "CIP-005/007/010/015", "total": 38, "met": 33},
    {"fw": "NIST CSF 2.0", "scope": "GV ID PR DE RS RC", "total": 106, "met": 88},
    {"fw": "NIST SP 800-82r3", "scope": "OT security overlay", "total": 34, "met": 27},
    {"fw": "ISO/IEC 27001:2022", "scope": "Annex A (relevant subset)", "total": 40, "met": 35},
    {"fw": "NIS2", "scope": "Art.21 measures, Art.23 reporting", "total": 12, "met": 12},
    {"fw": "TSA SD (pipeline/rail)", "scope": "Security directive controls", "total": 14, "met": 11},
]
# compact control register (representative; full set lives in the GRC module)
CONTROLS = [
    {"fw": "SOC 2", "id": "CC6.6", "ctl": "Boundary protection of systems", "status": "Gap", "evidence": "HMI-01 reachable from internet (OT-ASM)", "owner": "OT"},
    {"fw": "SOC 2", "id": "CC7.1", "ctl": "Detection of security events", "status": "Met", "evidence": "261 detections across 8 engines", "owner": "OT SOC"},
    {"fw": "SOC 2", "id": "CC7.4", "ctl": "Incident response program", "status": "Met", "evidence": "Reflex playbooks for 5 scenarios", "owner": "OT SOC"},
    {"fw": "SOC 2", "id": "CC8.1", "ctl": "Change management", "status": "Met", "evidence": "ITSM change records with approvals", "owner": "OT SOC"},
    {"fw": "IEC 62443-3-3", "id": "SR 1.2", "ctl": "Software/device authentication", "status": "Gap", "evidence": "CTX-P-13 unknown device observed", "owner": "OT"},
    {"fw": "IEC 62443-3-3", "id": "SR 2.1", "ctl": "Authorization enforcement", "status": "Met", "evidence": "Engineering allow-list enforced", "owner": "OT"},
    {"fw": "IEC 62443-3-3", "id": "SR 3.4", "ctl": "Software & information integrity", "status": "Gap", "evidence": "Off-window download observed (CTX-B-03)", "owner": "OT"},
    {"fw": "IEC 62443-3-3", "id": "SR 5.1", "ctl": "Network segmentation", "status": "Gap", "evidence": "CTX-G-01 L4->L1 flow observed", "owner": "Network"},
    {"fw": "IEC 62443-3-3", "id": "SR 6.2", "ctl": "Continuous monitoring", "status": "Met", "evidence": "All Level 1-2 segments tapped", "owner": "OT SOC"},
    {"fw": "NERC CIP", "id": "CIP-007-6 R4", "ctl": "Security event monitoring/logging", "status": "Gap", "evidence": "RTU-SUB-07 not forwarding logs", "owner": "OT"},
    {"fw": "NERC CIP", "id": "CIP-015-1 R1", "ctl": "Internal network security monitoring", "status": "Met", "evidence": "Cortex INSM feed, 30-day retention", "owner": "OT SOC"},
    {"fw": "NIST CSF 2.0", "id": "DE.AE", "ctl": "Adverse event analysis", "status": "Met", "evidence": "Incident correlation + kill chain", "owner": "OT SOC"},
    {"fw": "NIST CSF 2.0", "id": "RS.MA", "ctl": "Incident management", "status": "Met", "evidence": "Reflex tiered playbooks", "owner": "OT SOC"},
    {"fw": "NIST 800-82r3", "id": "OT-AC", "ctl": "OT remote access control", "status": "Gap", "evidence": "Exposed HMI + vendor path", "owner": "OT"},
    {"fw": "ISO/IEC 27001", "id": "A.8.20", "ctl": "Networks security", "status": "Partial", "evidence": "Segmentation partial", "owner": "Network"},
    {"fw": "NIS2", "id": "Art.23", "ctl": "Incident reporting readiness", "status": "Met", "evidence": "24h/72h clocks on incidents", "owner": "GRC"},
]

SECTORS = [
    {"key": "water", "name": "Water & Wastewater", "active": True, "risk": 82, "fleet": "3,100 assets",
     "protocols": ["Modbus", "DNP3", "OPC UA", "MQTT"], "threats": ["BAUXITE", "CyberAv3ngers"],
     "malware": ["Unitronics campaign", "IOCONTROL"], "regs": ["EPA / state primacy", "AWWA", "IEC 62443"]},
    {"key": "energy", "name": "Energy (Grid & Generation)", "active": False, "risk": 88, "fleet": "9,400 assets",
     "protocols": ["IEC 60870-5-104", "IEC 61850", "DNP3"], "threats": ["VOLTZITE", "ELECTRUM", "SANDWORM"],
     "malware": ["Industroyer2", "FrostyGoop"], "regs": ["NERC CIP-015", "IEC 62351"]},
    {"key": "oilgas", "name": "Oil & Gas", "active": False, "risk": 85, "fleet": "6,800 assets",
     "protocols": ["Modbus", "DNP3", "TriStation"], "threats": ["BAUXITE", "KAMACITE"],
     "malware": ["TRITON/TRISIS", "PIPEDREAM"], "regs": ["TSA pipeline SD", "API 1164"]},
    {"key": "rail", "name": "Rail & Transport", "active": False, "risk": 76, "fleet": "4,200 assets",
     "protocols": ["IEC 60870-5-104", "Modbus", "PROFINET"], "threats": ["KAMACITE"],
     "malware": ["Signalling intrusion patterns"], "regs": ["TSA rail SD", "CENELEC TS 50701"]},
    {"key": "mfg", "name": "Manufacturing", "active": False, "risk": 71, "fleet": "12,500 assets",
     "protocols": ["S7comm", "EtherNet/IP", "OPC UA", "MQTT"], "threats": ["Ransomware affiliates"],
     "malware": ["Stuxnet (legacy)", "LockBit-class"], "regs": ["IEC 62443-2-1", "NIS2"]},
]

SAMPLE_LOGS = """2026-10-25T00:40:12Z RA vendor=acme-integrator user=v.support action=session_start target=ENG-WS-02 src=203.0.113.44
2026-10-25T01:58:02Z WIN host=CORP-LT-114 EventID=4625 user=j.rao src_ip=198.51.100.23 logon_type=10
2026-10-25T01:58:20Z WIN host=CORP-LT-114 EventID=4625 user=j.rao src_ip=198.51.100.23 logon_type=10
2026-10-25T01:58:41Z WIN host=CORP-LT-114 EventID=4625 user=j.rao src_ip=198.51.100.23 logon_type=10
2026-10-25T01:59:03Z WIN host=CORP-LT-114 EventID=4625 user=j.rao src_ip=198.51.100.23 logon_type=10
2026-10-25T01:59:30Z WIN host=CORP-LT-114 EventID=4625 user=j.rao src_ip=198.51.100.23 logon_type=10
2026-10-25T02:00:11Z WIN host=CORP-LT-114 EventID=4624 user=j.rao src_ip=198.51.100.23 logon_type=10
2026-10-25T02:14:02Z EDR host=CORP-LT-114 user=j.rao alert=credential_access target=lsass
2026-10-25T02:22:05Z WIN host=HMI-01 EventID=7045 user=j.rao service=remote_exec src_ip=10.20.4.31
2026-10-25T02:24:18Z FW action=allow src=10.20.4.31 dst=10.50.1.10 dport=502 proto=tcp
2026-10-25T02:26:40Z ICS proto=modbus src=10.20.4.31 dst=10.50.1.10 func=read count=940
2026-10-25T02:31:09Z ICS proto=modbus src=10.20.4.31 dst=10.50.1.10 func=write register=40012
2026-10-25T02:33:55Z HIST host=HIST-01 asset=PLC-BLR-01 tag=BOILER1.PRESSURE_SP old=1200 new=1450 unit=kPa by=10.20.4.31
2026-10-25T02:35:40Z HIST host=HIST-01 asset=PLC-BLR-01 tag=BOILER1.PRESSURE_ALARM_HI action=widened old=1300 new=1600
2026-10-25T02:38:21Z ICS proto=s7comm src=10.40.2.15 dst=10.50.1.21 func=download block=logic
2026-10-25T02:39:02Z ICS proto=s7comm src=10.40.2.15 dst=10.50.1.21 func=cpu_stop
2026-10-25T02:41:47Z ICS proto=s7comm src=10.40.2.15 dst=10.50.1.21 func=firmware_update module=CPU
2026-10-25T02:44:30Z ICS proto=dnp3 src=10.40.2.15 dst=10.50.3.7 func=cold_restart
2026-10-25T02:46:12Z ICS proto=modbus src=10.50.1.99 dst=10.50.1.10 func=device_id
2026-10-25T02:47:05Z WIFI sensor=PLANT-AP-3 type=deauth count=240
2026-10-25T02:48:30Z ICS proto=tristation src=10.40.2.15 dst=10.50.4.4 func=program_change
2026-10-25T02:50:44Z EDR host=HMI-01 user=j.rao alert=ransomware_precursor detail=shadow_copy_deletion
2026-10-25T02:52:10Z WIN host=HMI-01 EventID=1102 user=j.rao
2026-10-25T03:05:00Z AUTH host=HMI-01 result=success user=operator src_ip=203.0.113.90 note=internet_exposed
2026-10-25T02:55:00Z MQTT src=10.40.7.4 dst=185.220.101.9 broker=unknown topic=telemetry/pump count=12
2026-10-25T03:10:00Z IOT host=IOT-CAM-12 alert=default_credentials src_ip=45.134.0.9
2026-10-25T02:42:30Z ICS proto=enipcip src=10.20.4.31 dst=10.50.1.21 func=download block=PLC2
2026-10-25T02:43:10Z ICS proto=opcua src=10.50.1.99 dst=10.40.2.30 func=write node=Pump1.Cmd"""

# ------------------------------------------------------------- hyperautomation (Torq-class, OT-safe)
WORKFLOWS = [
    {"id": "WF-01", "name": "Exposed HMI login containment", "trigger": "Detection CTX-G-03", "tier": 2, "runs": 37, "autonomy": "Auto + 1 approval",
     "steps": ["Enrich with OT-ASM exposure", "Notify OT owner", "T2: close internet-facing port at edge firewall", "Open ITSM change"]},
    {"id": "WF-02", "name": "Unauthorised PLC program download", "trigger": "CTX-P-02 / CTX-B-03", "tier": 3, "runs": 12, "autonomy": "Recommend-only (T3)",
     "steps": ["Snapshot logic diff + historian", "T2: block source at conduit", "T3: recommend key-switch RUN + golden-image verify", "Page OT + safety"]},
    {"id": "WF-03", "name": "Vendor remote-access abuse", "trigger": "CTX-G-02", "tier": 2, "runs": 21, "autonomy": "Auto + 1 approval",
     "steps": ["Pull session recording", "T2: end session + suspend vendor account", "Notify contract owner"]},
    {"id": "WF-04", "name": "Ransomware precursor on OT host", "trigger": "CTX-G-04 / CTX-S-06", "tier": 3, "runs": 4, "autonomy": "Mixed tiers",
     "steps": ["Snapshot process tree", "T1: isolate IT hosts in chain", "T3: recommend HMI isolation, operators to local"]},
    {"id": "WF-05", "name": "IIoT gateway beaconing", "trigger": "CTX-I-01", "tier": 2, "runs": 9, "autonomy": "Auto + 1 approval",
     "steps": ["Resolve destination reputation", "T2: block egress at edge", "Raise OT-ASM exposure + ticket"]},
    {"id": "WF-06", "name": "Safety-system tampering", "trigger": "CTX-P-11 / CTX-S-03", "tier": 3, "runs": 2, "autonomy": "Recommend-only (T3)",
     "steps": ["Capture SIS checksum", "T2: block EWS at conduit", "T3: process-safety decision"]},
    {"id": "WF-07", "name": "Compliance gap to remediation", "trigger": "Control test = Gap", "tier": 0, "runs": 63, "autonomy": "Autonomous",
     "steps": ["Create remediation ticket", "Assign owner", "Track to SLA", "Evidence to audit trail"]},
    {"id": "WF-08", "name": "Scheduled executive report", "trigger": "Schedule", "tier": 0, "runs": 48, "autonomy": "Autonomous",
     "steps": ["Generate report", "Render signed PDF", "Deliver to recipients", "Log delivery"]},
]
TRIGGERS = [
    {"name": "Detection fired", "kind": "Event", "fires_on": "Any rule, filtered by severity / engine / asset"},
    {"name": "OT-ASM exposure change", "kind": "Integration", "fires_on": "New internet exposure or KEV on a monitored asset"},
    {"name": "New asset discovered", "kind": "Event", "fires_on": "Unknown device joins a monitored zone"},
    {"name": "Compliance control = Gap", "kind": "Event", "fires_on": "A control test fails in the GRC module"},
    {"name": "Case updated", "kind": "Case", "fires_on": "Status or field change on a case"},
    {"name": "Inbound webhook", "kind": "Integration", "fires_on": "A third-party tool posts an alert into Cortex"},
    {"name": "Scheduled", "kind": "Schedule", "fires_on": "Cron cadence for reports, hunts and attestations"},
    {"name": "Analyst action / Copilot", "kind": "User", "fires_on": "Manual run or natural-language command"},
]
INTEGRATIONS = {
    "OT / ICS sensors": ["Nozomi", "Claroty", "Dragos", "Tenable OT", "Forescout", "Cisco Cyber Vision"],
    "Firewalls / NAC": ["Palo Alto", "Fortinet", "Cisco ISE", "Check Point", "Zscaler"],
    "EDR / XDR": ["CrowdStrike", "Microsoft Defender", "SentinelOne", "Cortex XDR"],
    "Identity": ["Entra ID", "Active Directory", "Okta", "CyberArk"],
    "OT remote access": ["Claroty SRA", "Xona", "Cyolo", "Dispel"],
    "Ticketing / ITSM": ["ServiceNow", "Jira", "BMC Remedy"],
    "Comms / paging": ["Teams", "Slack", "PagerDuty", "Email / SMS"],
    "Cloud / IIoT": ["AWS IoT", "Azure IoT Hub", "MQTT broker", "Splunk", "Microsoft Sentinel"],
    "Threat intel": ["MISP", "OpenCTI", "Mandiant", "VirusTotal", "Dragos WorldView"],
}


# ------------------------------------------------------------- demo scenarios
SCENARIOS = {
    "water-intrusion": {"name": "Water & Power - cross-domain intrusion (default)", "logs": SAMPLE_LOGS},
    "energy-substation": {"name": "Energy - IEC-104 substation breaker attack", "logs": """2026-10-25T04:00:00Z ICS proto=iec104 src=10.60.9.9 dst=10.50.3.7 func=general_interrogation
2026-10-25T04:02:00Z ICS proto=goose src=10.60.9.9 dst=10.50.3.7 publisher=unknown stnum_jump=true
2026-10-25T04:05:00Z ICS proto=iec104 src=10.60.9.9 dst=10.50.3.7 func=single_command point=breaker1
2026-10-25T04:06:30Z ICS proto=iec104 src=10.60.9.9 dst=10.50.1.10 func=double_command point=breaker2
2026-10-25T04:08:00Z FW action=allow src=10.60.9.9 dst=10.50.3.7 dport=2404 proto=tcp"""},
    "oilgas-sis": {"name": "Oil & Gas - safety-system (SIS) tampering", "logs": """2026-10-25T05:00:00Z RA vendor=turbine-oem user=t.eng action=session_start target=ENG-WS-01 src=203.0.113.77
2026-10-25T05:10:00Z ICS proto=tristation src=10.40.2.10 dst=10.50.4.4 func=program_change
2026-10-25T05:12:00Z HIST host=HIST-01 asset=PLC-BLR-01 tag=COMP1.PRESSURE_SP old=600 new=950 unit=kPa by=10.40.2.10
2026-10-25T05:15:00Z ICS proto=s7comm src=10.40.2.10 dst=10.50.1.21 func=cpu_stop"""},
    "mfg-ransomware": {"name": "Manufacturing - ransomware to the line", "logs": """2026-10-25T06:00:00Z WIN host=CORP-LT-114 EventID=4625 user=m.lee src_ip=198.51.100.9 logon_type=10
2026-10-25T06:00:20Z WIN host=CORP-LT-114 EventID=4625 user=m.lee src_ip=198.51.100.9 logon_type=10
2026-10-25T06:00:41Z WIN host=CORP-LT-114 EventID=4625 user=m.lee src_ip=198.51.100.9 logon_type=10
2026-10-25T06:01:03Z WIN host=CORP-LT-114 EventID=4625 user=m.lee src_ip=198.51.100.9 logon_type=10
2026-10-25T06:01:30Z WIN host=CORP-LT-114 EventID=4625 user=m.lee src_ip=198.51.100.9 logon_type=10
2026-10-25T06:03:00Z WIN host=CORP-LT-114 EventID=4624 user=m.lee src_ip=198.51.100.9 logon_type=10
2026-10-25T06:05:00Z WIN host=ENG-WS-02 EventID=7045 user=m.lee service=remote_exec src_ip=10.20.4.31
2026-10-25T06:08:00Z ICS proto=s7comm src=10.40.2.15 dst=10.50.1.21 func=download block=logic
2026-10-25T06:09:00Z ICS proto=s7comm src=10.40.2.15 dst=10.50.1.21 func=cpu_stop
2026-10-25T06:12:00Z EDR host=HMI-01 user=m.lee alert=ransomware_precursor detail=shadow_copy_deletion
2026-10-25T06:13:00Z WIN host=HMI-01 EventID=1102 user=m.lee"""},
    "water-dosing": {"name": "Water - exposed HMI & unsafe chlorine dosing", "logs": """2026-10-25T07:00:00Z AUTH host=HMI-01 result=success user=operator src_ip=203.0.113.50 note=internet_exposed
2026-10-25T07:05:00Z ICS proto=modbus src=10.40.2.30 dst=10.50.1.10 func=write register=40020
2026-10-25T07:06:00Z HIST host=HIST-01 asset=PLC-BLR-01 tag=CL2.DOSE_SP old=2 new=9 unit=mg/L limit=4 by=10.40.2.30
2026-10-25T07:08:00Z HIST host=HIST-01 asset=PLC-BLR-01 tag=CL2.RESIDUAL_ALARM_HI action=widened old=4 new=12"""},
    "iiot-botnet": {"name": "IIoT/IoT - gateway beaconing & botnet", "logs": """2026-10-25T08:00:00Z MQTT src=10.40.7.4 dst=185.220.101.9 broker=unknown topic=telemetry/pump count=20
2026-10-25T08:02:00Z IOT host=IOT-CAM-12 alert=default_credentials src_ip=45.134.0.9
2026-10-25T08:04:00Z IOT host=IOT-CAM-12 alert=botnet_scan src_ip=45.134.0.9
2026-10-25T08:06:00Z WIFI sensor=PLANT-AP-3 type=deauth count=180"""},
}


# ------------------------------------------------------------- config source of truth
# The blocks above are seed defaults. The authoritative values live in /config
# (unified YAML, loaded by nerve_config). When config is present it wins, so
# a change there - by a person, nervectl, or an LLM via /api/engine/update -
# updates the engine here without touching code.
from . import nerve_config as _ncfg  # noqa: E402


PHYSICS = {}      # process-aware physics models (from config/engine/physics.yaml)
INTEL = {}        # threat-intel indicators + actor map (from config/intel/indicators.yaml)
SEGMENTATION = {} # segmentation assurance policy (from config/segmentation/policy.yaml)
PROTOCOLS = {}    # OT protocol function-code registry (from config/engine/protocols.yaml)
PROTOCOL_CATALOG = {}  # protocol recognition catalog (from config/engine/protocol_catalog.yaml)
BASELINES = {}    # learned-good baselines for first-seen (from config/engine/baselines.yaml)
FIELD_MAP = {}    # real decoder/syslog field normalization (from config/engine/field_map.yaml)


def apply_config():
    """Re-point engine data at the loaded config. Called at import and on reload."""
    global RULES, PLAYBOOKS, TIER_RULE, COMPLIANCE, CONTROLS, SCENARIOS, SAMPLE_LOGS
    global PHYSICS, INTEL, SEGMENTATION, PROTOCOLS, PROTOCOL_CATALOG, BASELINES, FIELD_MAP
    PHYSICS = getattr(_ncfg, "PHYSICS", {}) or {}
    INTEL = getattr(_ncfg, "INTEL", {}) or {}
    SEGMENTATION = getattr(_ncfg, "SEGMENTATION", {}) or {}
    PROTOCOLS = getattr(_ncfg, "PROTOCOLS", {}) or {}
    PROTOCOL_CATALOG = getattr(_ncfg, "PROTOCOL_CATALOG", {}) or {}
    BASELINES = getattr(_ncfg, "BASELINES", {}) or {}
    FIELD_MAP = getattr(_ncfg, "FIELD_MAP", {}) or {}
    if _ncfg.RULES:
        RULES = _ncfg.RULES
    if _ncfg.PLAYBOOKS:
        PLAYBOOKS = _ncfg.PLAYBOOKS
    if _ncfg.TIER_RULE:
        TIER_RULE = _ncfg.TIER_RULE
    if _ncfg.COMPLIANCE:
        COMPLIANCE = _ncfg.COMPLIANCE
    if _ncfg.CONTROLS:
        CONTROLS = _ncfg.CONTROLS
    if _ncfg.SCENARIOS:
        SCENARIOS = _ncfg.SCENARIOS
    if _ncfg.SAMPLE_LOGS:
        SAMPLE_LOGS = _ncfg.SAMPLE_LOGS


apply_config()
