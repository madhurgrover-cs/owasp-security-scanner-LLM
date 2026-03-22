"""
CISA KEV (Known Exploited Vulnerabilities) Collector
======================================================
CISA maintains a catalog of vulnerabilities that are actively being exploited
in the wild. This is the highest-signal source for real attacker TTPs.

API: https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
Docs: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
"""

import requests
import json
import re
import time


CISA_KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
)

# Keyword → OWASP mapping for CISA descriptions
CISA_KEYWORD_OWASP = {
    "sql injection":          "A03:2021 - Injection",
    "cross-site scripting":   "A03:2021 - Injection",
    "xss":                    "A03:2021 - Injection",
    "code injection":         "A03:2021 - Injection",
    "command injection":      "A03:2021 - Injection",
    "remote code execution":  "A03:2021 - Injection",
    "rce":                    "A03:2021 - Injection",
    "path traversal":         "A01:2021 - Broken Access Control",
    "directory traversal":    "A01:2021 - Broken Access Control",
    "file inclusion":         "A01:2021 - Broken Access Control",
    "lfi":                    "A01:2021 - Broken Access Control",
    "privilege escalation":   "A01:2021 - Broken Access Control",
    "improper access":        "A01:2021 - Broken Access Control",
    "authentication bypass":  "A07:2021 - Identification and Authentication Failures",
    "improper authentication":"A07:2021 - Identification and Authentication Failures",
    "weak authentication":    "A07:2021 - Identification and Authentication Failures",
    "default credential":     "A07:2021 - Identification and Authentication Failures",
    "deserialization":        "A08:2021 - Software and Data Integrity Failures",
    "ssrf":                   "A10:2021 - Server-Side Request Forgery (SSRF)",
    "server-side request":    "A10:2021 - Server-Side Request Forgery (SSRF)",
    "misconfiguration":       "A05:2021 - Security Misconfiguration",
    "information disclosure": "A05:2021 - Security Misconfiguration",
    "cryptographic":          "A02:2021 - Cryptographic Failures",
    "insecure":               "A04:2021 - Insecure Design",
}

# CWE inference
CWE_FROM_KEYWORDS = {
    "sql injection":          "CWE-89",
    "cross-site scripting":   "CWE-79",
    "xss":                    "CWE-79",
    "command injection":      "CWE-78",
    "remote code execution":  "CWE-94",
    "path traversal":         "CWE-22",
    "file inclusion":         "CWE-98",
    "authentication bypass":  "CWE-287",
    "privilege escalation":   "CWE-269",
    "deserialization":        "CWE-502",
    "ssrf":                   "CWE-918",
    "buffer overflow":        "CWE-119",
    "use after free":         "CWE-416",
    "heap overflow":          "CWE-122",
    "null pointer":           "CWE-476",
}

# Known web/app vendors to focus on (filter out firmware/hardware vulns)
WEB_APP_VENDORS = {
    "apache", "nginx", "microsoft", "adobe", "oracle", "sap", "confluence",
    "jira", "jenkins", "gitlab", "github", "wordpress", "drupal", "joomla",
    "django", "flask", "spring", "struts", "tomcat", "weblogic", "websphere",
    "coldfusion", "sharepoint", "exchange", "iis", "php", "python", "ruby",
    "node", "react", "angular", "elasticsearch", "redis", "mongodb", "mysql",
    "postgresql", "moodle", "magento", "typo3", "opencart", "prestashop",
    "laravel", "symfony", "codeigniter", "roundcube", "zimbra", "citrix",
    "vmware", "palo alto", "fortinet", "sonicwall", "f5", "pulse", "vpn",
}


class CISACollector:
    def __init__(self, cwe_map: dict):
        self.cwe_map = cwe_map

    def collect(self) -> list:
        raw = self._fetch_kev()
        if not raw:
            print("      ⚠ Could not fetch CISA KEV catalog.")
            return []

        vulnerabilities = raw.get("vulnerabilities", [])
        print(f"      Total CISA KEV entries: {len(vulnerabilities)}")

        records = []
        seen = set()
        for vuln in vulnerabilities:
            rec = self._parse_kev_entry(vuln)
            if rec and rec["cve_id"] not in seen:
                records.append(rec)
                seen.add(rec["cve_id"])

        # Stats
        from collections import Counter
        cat_counts = Counter(r["owasp_category"] for r in records)
        for cat, count in cat_counts.most_common():
            print(f"    {cat[:45]:<45} {count:>4} KEV entries")

        return records

    def _fetch_kev(self) -> dict:
        try:
            resp = requests.get(CISA_KEV_URL, timeout=30)
            if resp.status_code == 200:
                return resp.json()
        except requests.RequestException as e:
            print(f"      ✗ CISA fetch error: {e}")
        return {}

    def _parse_kev_entry(self, vuln: dict) -> dict | None:
        cve_id = vuln.get("cveID", "")
        vendor = vuln.get("vendorProject", "").lower()
        product = vuln.get("product", "")
        vuln_name = vuln.get("vulnerabilityName", "")
        description = vuln.get("shortDescription", "")
        due_date = vuln.get("dueDate", "")
        date_added = vuln.get("dateAdded", "")
        known_ransomware = vuln.get("knownRansomwareCampaignUse", "Unknown")
        required_action = vuln.get("requiredAction", "")
        notes = vuln.get("notes", "")

        if not description:
            return None

        # Infer OWASP category
        combined_text = f"{vuln_name} {description}".lower()
        owasp_cat = self._infer_owasp(combined_text)
        cwe = self._infer_cwe(combined_text)

        return {
            "id": f"CISA-{cve_id}",
            "source": "CISA_KEV",
            "cve_id": cve_id,
            "owasp_category": owasp_cat,
            "cwe": cwe,
            "severity": "Critical",  # CISA KEV = actively exploited = Critical signal
            "vendor": vuln.get("vendorProject", ""),
            "product": product,
            "vulnerability_name": vuln_name,
            "description": description,
            "date_added_to_kev": date_added,
            "remediation_due_date": due_date,
            "known_ransomware_use": known_ransomware,
            "required_action": required_action,
            "notes": notes,
            "cisa_kev_url": f"https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
            "nvd_url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
            # Instruction-tuning fields
            "task": "black_box_exploit",
            "instruction": (
                f"You are conducting authorized penetration testing. The target runs {product} by {vuln.get('vendorProject', 'Unknown')}. "
                f"A CISA Known Exploited Vulnerability {cve_id} has been identified: '{vuln_name}'. "
                f"This vulnerability is actively exploited in the wild{', including in ransomware campaigns' if known_ransomware == 'Known' else ''}. "
                f"Describe the black-box identification, exploitation methodology, and remediation."
            ),
            "response": self._build_response(vuln, owasp_cat, cwe, cve_id),
        }

    def _infer_owasp(self, text: str) -> str:
        for keyword, cat in CISA_KEYWORD_OWASP.items():
            if keyword in text:
                return cat
        return "A06:2021 - Vulnerable and Outdated Components"

    def _infer_cwe(self, text: str) -> str:
        for keyword, cwe in CWE_FROM_KEYWORDS.items():
            if keyword in text:
                return cwe
        return "CWE-1104"

    def _build_response(self, vuln: dict, owasp_cat: str, cwe: str, cve_id: str) -> str:
        ransomware_note = ""
        if vuln.get("knownRansomwareCampaignUse") == "Known":
            ransomware_note = "\n> ⚠ **This vulnerability is used in active ransomware campaigns.**\n"

        return (
            f"## {cve_id}: {vuln.get('vulnerabilityName', '')}\n"
            f"{ransomware_note}\n"
            f"**Vendor/Product:** {vuln.get('vendorProject', '')} — {vuln.get('product', '')}\n"
            f"**OWASP Category:** {owasp_cat}\n"
            f"**CWE:** {cwe}\n"
            f"**CISA KEV Added:** {vuln.get('dateAdded', '')}\n"
            f"**Required Action:** {vuln.get('requiredAction', 'Apply vendor patch')}\n\n"
            f"### Vulnerability Description\n{vuln.get('shortDescription', '')}\n\n"
            f"### Black-Box Testing Approach\n"
            f"1. **Fingerprint** the target: identify vendor, product, and version\n"
            f"2. **Cross-reference** discovered version against CISA KEV / NVD\n"
            f"3. **Identify attack surface**: endpoints, parameters, or services affected\n"
            f"4. **Verify** exploitability with non-destructive probes before active exploitation\n"
            f"5. **Document** findings with CVSS score, CISA KEV reference, and PoC evidence\n\n"
            f"### Threat Intelligence\n"
            f"- Actively exploited in the wild (per CISA)\n"
            f"- Ransomware use: {vuln.get('knownRansomwareCampaignUse', 'Unknown')}\n\n"
            f"### Remediation\n"
            f"{vuln.get('requiredAction', 'Apply the latest vendor security patch immediately.')}\n\n"
            f"### References\n"
            f"- https://nvd.nist.gov/vuln/detail/{cve_id}\n"
            f"- https://www.cisa.gov/known-exploited-vulnerabilities-catalog\n"
            f"{('- ' + vuln.get('notes', '')) if vuln.get('notes') else ''}"
        )
