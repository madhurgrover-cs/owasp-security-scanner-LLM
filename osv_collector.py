"""
OSV (Open Source Vulnerabilities) Collector
============================================
Google's open vulnerability database — great for Python package vulnerabilities.
Contains real-world CVEs with severity, affected versions, and fix commits.

API Docs: https://osv.dev/docs/
Endpoint: https://api.osv.dev/v1/query
"""

import requests
import time
import json
import re


OSV_QUERY_URL   = "https://api.osv.dev/v1/query"
OSV_VULN_URL    = "https://api.osv.dev/v1/vulns/{id}"

# Python ecosystem packages mapped to OWASP categories
PYTHON_PACKAGE_OWASP = {
    # Web frameworks — likely A03, A05, A01
    "django":      ["A03:2021 - Injection", "A01:2021 - Broken Access Control", "A05:2021 - Security Misconfiguration"],
    "flask":       ["A03:2021 - Injection", "A05:2021 - Security Misconfiguration"],
    "fastapi":     ["A01:2021 - Broken Access Control", "A07:2021 - Identification and Authentication Failures"],
    "tornado":     ["A03:2021 - Injection"],
    "aiohttp":     ["A10:2021 - Server-Side Request Forgery (SSRF)"],
    "requests":    ["A02:2021 - Cryptographic Failures", "A10:2021 - Server-Side Request Forgery (SSRF)"],
    "urllib3":     ["A02:2021 - Cryptographic Failures"],
    "httpx":       ["A10:2021 - Server-Side Request Forgery (SSRF)"],
    # Auth/crypto
    "pyjwt":       ["A07:2021 - Identification and Authentication Failures", "A02:2021 - Cryptographic Failures"],
    "cryptography": ["A02:2021 - Cryptographic Failures"],
    "paramiko":    ["A02:2021 - Cryptographic Failures", "A07:2021 - Identification and Authentication Failures"],
    "pyopenssl":   ["A02:2021 - Cryptographic Failures"],
    # Serialization
    "pyyaml":      ["A08:2021 - Software and Data Integrity Failures"],
    "pickle":      ["A08:2021 - Software and Data Integrity Failures"],
    "xmltodict":   ["A03:2021 - Injection"],
    "lxml":        ["A03:2021 - Injection"],
    # ORM / DB
    "sqlalchemy":  ["A03:2021 - Injection"],
    "psycopg2":    ["A03:2021 - Injection"],
    "pymongo":     ["A03:2021 - Injection"],
    # Infrastructure
    "pillow":      ["A06:2021 - Vulnerable and Outdated Components"],
    "jinja2":      ["A03:2021 - Injection"],
    "werkzeug":    ["A05:2021 - Security Misconfiguration", "A01:2021 - Broken Access Control"],
    "celery":      ["A05:2021 - Security Misconfiguration"],
    "redis":       ["A05:2021 - Security Misconfiguration"],
}

# Severity string normalization
SEVERITY_NORM = {
    "CRITICAL": "Critical",
    "HIGH":     "High",
    "MEDIUM":   "Medium",
    "LOW":      "Low",
    "MODERATE": "Medium",
    "UNKNOWN":  "Unknown",
}

CWE_FROM_KEYWORDS = {
    "sql":          "CWE-89",
    "injection":    "CWE-74",
    "xss":          "CWE-79",
    "cross-site":   "CWE-79",
    "ssrf":         "CWE-918",
    "path traversal": "CWE-22",
    "directory traversal": "CWE-22",
    "deserialization": "CWE-502",
    "authentication": "CWE-287",
    "authorization": "CWE-284",
    "access control": "CWE-284",
    "cryptograph":  "CWE-327",
    "privilege":    "CWE-285",
    "csrf":         "CWE-352",
    "open redirect": "CWE-601",
    "command":      "CWE-78",
    "template":     "CWE-917",
    "xxe":          "CWE-611",
    "yaml":         "CWE-502",
}


class OSVCollector:
    def __init__(self, cwe_map: dict, packages: list = None, max_per_package: int = 50):
        self.cwe_map = cwe_map
        self.packages = packages or list(PYTHON_PACKAGE_OWASP.keys())
        self.max_per_package = max_per_package

    def collect(self) -> list:
        all_records = []
        seen = set()

        for package in self.packages:
            records = self._fetch_package_vulns(package)
            for rec in records:
                if rec["osv_id"] not in seen:
                    all_records.append(rec)
                    seen.add(rec["osv_id"])

        print(f"    Python ecosystem (PyPI) packages: {len(self.packages)} queried")
        return all_records

    def _fetch_package_vulns(self, package: str) -> list:
        payload = {
            "package": {
                "name": package,
                "ecosystem": "PyPI"
            }
        }
        try:
            resp = requests.post(OSV_QUERY_URL, json=payload, timeout=20)
            if resp.status_code != 200:
                return []
            data = resp.json()
            vulns = data.get("vulns", [])[:self.max_per_package]

            records = []
            for vuln in vulns:
                rec = self._parse_vuln(vuln, package)
                if rec:
                    records.append(rec)

            time.sleep(0.3)
            return records

        except requests.RequestException:
            return []

    def _parse_vuln(self, vuln: dict, package: str) -> dict | None:
        osv_id = vuln.get("id", "")
        summary = vuln.get("summary", "")
        details = vuln.get("details", "")
        description = summary or details[:300]

        if not description:
            return None

        # OWASP category
        owasp_cats = PYTHON_PACKAGE_OWASP.get(package, [])
        owasp_cat = self._infer_owasp_from_text(description, owasp_cats)

        # CWE
        cwe = self._infer_cwe(description)

        # Severity
        severity = "Unknown"
        for sev_obj in vuln.get("severity", []):
            score_str = sev_obj.get("score", "")
            severity = self._parse_severity(score_str)
            if severity != "Unknown":
                break

        # Affected versions
        affected = []
        for aff in vuln.get("affected", []):
            pkg = aff.get("package", {})
            if pkg.get("name", "").lower() == package.lower():
                for rng in aff.get("ranges", []):
                    for evt in rng.get("events", []):
                        if "introduced" in evt:
                            affected.append(f">={evt['introduced']}")
                        if "fixed" in evt:
                            affected.append(f"<{evt['fixed']} (fixed)")

        # References
        refs = [r.get("url", "") for r in vuln.get("references", [])[:5]]

        # CVE aliases
        cve_ids = [a for a in vuln.get("aliases", []) if a.startswith("CVE-")]

        # Published
        published = vuln.get("published", "")[:10]

        return {
            "id": f"OSV-{osv_id}",
            "source": "OSV",
            "osv_id": osv_id,
            "cve_ids": cve_ids,
            "package": package,
            "ecosystem": "PyPI",
            "owasp_category": owasp_cat,
            "cwe": cwe,
            "severity": severity,
            "published_date": published,
            "description": description,
            "details": details[:1000] if details else "",
            "affected_versions": affected[:6],
            "references": [r for r in refs if r],
            # Instruction-tuning fields
            "task": "black_box_exploit",
            "instruction": (
                f"The Python package '{package}' (PyPI) has a known vulnerability: {osv_id}. "
                f"Description: {description} "
                f"Explain this vulnerability from a black-box penetration testing perspective: "
                f"how to detect it, exploit it, and remediate it."
            ),
            "response": self._build_response(package, osv_id, cve_ids, owasp_cat, cwe, description, details, affected, refs),
        }

    def _infer_owasp_from_text(self, text: str, hints: list) -> str:
        text_lower = text.lower()
        # Try text-based inference first
        keyword_cat = {
            "sql injection":    "A03:2021 - Injection",
            "xss":              "A03:2021 - Injection",
            "cross-site scripting": "A03:2021 - Injection",
            "command injection": "A03:2021 - Injection",
            "path traversal":   "A01:2021 - Broken Access Control",
            "ssrf":             "A10:2021 - Server-Side Request Forgery (SSRF)",
            "deserialization":  "A08:2021 - Software and Data Integrity Failures",
            "authentication":   "A07:2021 - Identification and Authentication Failures",
            "cryptograph":      "A02:2021 - Cryptographic Failures",
            "access control":   "A01:2021 - Broken Access Control",
        }
        for keyword, cat in keyword_cat.items():
            if keyword in text_lower:
                return cat
        # Fall back to package hints
        if hints:
            return hints[0]
        return "A06:2021 - Vulnerable and Outdated Components"

    def _infer_cwe(self, text: str) -> str:
        text_lower = text.lower()
        for keyword, cwe in CWE_FROM_KEYWORDS.items():
            if keyword in text_lower:
                return cwe
        return "CWE-1104"

    def _parse_severity(self, score_str: str) -> str:
        """Parse CVSS vector string or severity label."""
        upper = score_str.upper()
        for label in SEVERITY_NORM:
            if label in upper:
                return SEVERITY_NORM[label]
        # Try numeric extraction from CVSS
        match = re.search(r"(\d+\.\d+)", score_str)
        if match:
            score = float(match.group(1))
            if score >= 9.0: return "Critical"
            if score >= 7.0: return "High"
            if score >= 4.0: return "Medium"
            return "Low"
        return "Unknown"

    def _build_response(self, package, osv_id, cve_ids, owasp_cat, cwe, description, details, affected, refs) -> str:
        cve_str = ", ".join(cve_ids) if cve_ids else "No CVE assigned"
        aff_str = ", ".join(affected[:3]) if affected else "See advisory"
        return (
            f"## {osv_id} — Python package: {package}\n\n"
            f"**OWASP Category:** {owasp_cat}\n"
            f"**CWE:** {cwe}\n"
            f"**CVE(s):** {cve_str}\n"
            f"**Affected versions:** {aff_str}\n\n"
            f"### Vulnerability Summary\n{description}\n\n"
            f"{('### Details\\n' + details[:500] + chr(10) + chr(10)) if details else ''}"
            f"### Black-Box Detection\n"
            f"1. Check `pip show {package}` or inspect `requirements.txt` for vulnerable versions\n"
            f"2. Run `pip audit` or `safety check` against the project dependencies\n"
            f"3. Look for vulnerability-specific behavioral indicators in the application\n"
            f"4. Use Semgrep or Bandit to scan for known vulnerable code patterns\n\n"
            f"### Remediation\n"
            f"Upgrade {package} to the patched version. Monitor {osv_id} for updates.\n\n"
            f"### References\n" + "\n".join(f"- {r}" for r in refs if r)
        )
