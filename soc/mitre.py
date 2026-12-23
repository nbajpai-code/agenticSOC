from __future__ import annotations

from typing import Dict, List

MITRE_RULES: List[Dict[str, object]] = [
    {
        "id": "T1110",
        "name": "Brute Force",
        "tactic": "Credential Access",
        "keywords": ("failed login", "brute force", "multiple failures", "password spray", "credential stuffing"),
    },
    {
        "id": "T1078",
        "name": "Valid Accounts",
        "tactic": "Initial Access / Privilege Escalation",
        "keywords": ("admin", "followed by a success", "suspicious login", "compromised account"),
    },
    {
        "id": "T1046",
        "name": "Network Service Discovery",
        "tactic": "Discovery",
        "keywords": ("port scan", "port scanning", "nmap", "scanner"),
    },
    {
        "id": "T1071",
        "name": "Application Layer Protocol",
        "tactic": "Command and Control",
        "keywords": ("c2", "beacon", "command and control", "botnet"),
    },
    {
        "id": "T1486",
        "name": "Data Encrypted for Impact",
        "tactic": "Impact",
        "keywords": ("ransomware", "encrypted files", "ransom note"),
    },
    {
        "id": "T1059",
        "name": "Command and Scripting Interpreter",
        "tactic": "Execution",
        "keywords": ("powershell", "bash -c", "cmd.exe", "encoded command", "reverse shell"),
    },
    {
        "id": "T1566",
        "name": "Phishing",
        "tactic": "Initial Access",
        "keywords": ("phishing", "spearphish", "malicious attachment", "credential harvest"),
    },
    {
        "id": "T1041",
        "name": "Exfiltration Over C2 Channel",
        "tactic": "Exfiltration",
        "keywords": ("exfil", "data exfiltration", "large outbound transfer"),
    },
    {
        "id": "T1021",
        "name": "Remote Services",
        "tactic": "Lateral Movement",
        "keywords": ("rdp", "ssh lateral", "smb", "psexec", "winrm"),
    },
    {
        "id": "T1003",
        "name": "OS Credential Dumping",
        "tactic": "Credential Access",
        "keywords": ("mimikatz", "lsass", "credential dump", "/etc/shadow"),
    },
]


def map_text_to_mitre(text: str) -> List[Dict[str, str]]:
    """Map alert or investigation text to matching MITRE ATT&CK techniques."""
    lowered = text.lower()
    matched: List[Dict[str, str]] = []
    seen_ids = set()

    for rule in MITRE_RULES:
        keywords = rule["keywords"]
        if any(kw in lowered for kw in keywords):
            tech_id = str(rule["id"])
            if tech_id not in seen_ids:
                seen_ids.add(tech_id)
                matched.append(
                    {
                        "id": tech_id,
                        "name": str(rule["name"]),
                        "tactic": str(rule["tactic"]),
                    }
                )
    return matched


def format_mitre_mappings(techniques: List[Dict[str, str]]) -> str:
    """Format mapped MITRE ATT&CK techniques for console output or LLM prompts."""
    if not techniques:
        return "None identified"
    return "; ".join(f"{t['id']} {t['name']} ({t['tactic']})" for t in techniques)
