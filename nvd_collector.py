"""
NVD CVE Collector
=================
Fetches real CVEs from the National Vulnerability Database API v2.
Each CVE is mapped to an OWASP Top 10 category via its CWE ID.

API Docs: https://nvd.nist.gov/developers/vulnerabilities
Rate limits: 5 req/30s (no key), 50 req/30s (with key)
Free API key: https://nvd.nist.gov/developers/request-an-api-key
"""

import requests
import time
import json
from datetime import datetime


NVD_API_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"

# CVSS severity score thresholds
SEVERITY_MAP = {
    (9.0, 10.0): "Critical",
    (7.0, 8.9):  "High",
    (4.0, 6.9):  "Medium",
    (0.1, 3.9):  "Low",
}


class NVDCollector:
    def __init__(self, api_key: str, cwe_map: dict, results_per_category: int = 200):
        self.api_key = api_key
        self.cwe_map = cwe_map          # {owasp_category: [CWE-XX, ...]}
        self.results_per_category = results_per_category
        self.headers = {}
        if api_key:
            self.headers["apiKey"] = api_key
        # Delay between requests: 0.6s with key, 6s without
        self.delay = 0.7 if api_key else 6.1

    # ── Public ────────────────────────────────────────────────────────────

    def collect(self) -> list:
        """Collect CVEs for every OWASP category and return unified records."""
        all_records = []
        seen_cves = set()

        for owasp_cat, cwes in self.cwe_map.items():
            cat_records = []
            for cwe in cwes:
                if len(cat_records) >= self.results_per_category:
                    break
                records = self._fetch_by_cwe(cwe, owasp_cat, seen_cves)
                cat_records.extend(records)
                seen_cves.update(r["cve_id"] for r in records)

            print(f"    {owasp_cat[:45]:<45} {len(cat_records):>4} CVEs")
            all_records.extend(cat_records)

        return all_records

    # ── Private ───────────────────────────────────────────────────────────

    def _fetch_by_cwe(self, cwe_id: str, owasp_cat: str, seen: set) -> list:
        """Fetch CVEs matching a specific CWE ID from NVD."""
        records = []
        start_index = 0
        batch_size = 100  # NVD max per request

        while len(records) < self.results_per_category:
            params = {
                "cweId": cwe_id,
                "resultsPerPage": batch_size,
                "startIndex": start_index,
            }
            try:
                resp = requests.get(
                    NVD_API_BASE,
                    headers=self.headers,
                    params=params,
                    timeout=30,
                )
                if resp.status_code == 403:
                    print(f"      ⚠ Rate limited on {cwe_id}. Waiting 35s...")
                    time.sleep(35)
                    continue
                if resp.status_code != 200:
                    break

                data = resp.json()
                vulns = data.get("vulnerabilities", [])
                if not vulns:
                    break

                for item in vulns:
                    cve_data = item.get("cve", {})
                    cve_id = cve_data.get("id", "")
                    if cve_id in seen:
                        continue

                    record = self._parse_cve(cve_data, owasp_cat, cwe_id)
                    if record:
                        records.append(record)

                total = data.get("totalResults", 0)
                start_index += batch_size
                if start_index >= total:
                    break

                time.sleep(self.delay)

            except requests.RequestException as e:
                print(f"      ✗ NVD request error for {cwe_id}: {e}")
                time.sleep(5)
                break

        return records[:self.results_per_category]

    def _parse_cve(self, cve_data: dict, owasp_cat: str, cwe_id: str) -> dict | None:
        """Parse a single CVE item into a training record."""
        cve_id = cve_data.get("id", "")
        if not cve_id:
            return None

        # Description
        descriptions = cve_data.get("descriptions", [])
        description = next(
            (d["value"] for d in descriptions if d.get("lang") == "en"), ""
        )
        if not description or len(description) < 30:
            return None

        # CVSS score & severity
        score, severity, vector = self._extract_cvss(cve_data)

        # References
        refs = [
            r.get("url", "")
            for r in cve_data.get("references", [])[:5]
        ]

        # Published date
        published = cve_data.get("published", "")[:10]

        # Affected products
        products = self._extract_products(cve_data)

        # Build attack scenario for hacker-agent perspective
        attack_context = self._build_attack_context(description, owasp_cat, cwe_id)

        return {
            "id": f"NVD-{cve_id}",
            "source": "NVD",
            "cve_id": cve_id,
            "owasp_category": owasp_cat,
            "cwe": cwe_id,
            "severity": severity,
            "cvss_score": score,
            "cvss_vector": vector,
            "published_date": published,
            "description": description,
            "affected_products": products,
            "references": refs,
            "attack_context": attack_context,
            # Instruction-tuning fields
            "task": "black_box_exploit",
            "instruction": (
                f"You are a security researcher performing authorized penetration testing. "
                f"A target application is affected by {cve_id} ({cwe_id}). "
                f"Describe the vulnerability, how it would be identified from a black-box perspective, "
                f"the exploitation approach, and recommended remediation."
            ),
            "response": self._build_response(
                cve_id, owasp_cat, cwe_id, description, attack_context, refs
            ),
        }

    def _extract_cvss(self, cve_data: dict) -> tuple:
        """Extract CVSS v3.1 or v3.0 score from CVE metrics."""
        metrics = cve_data.get("metrics", {})

        for version_key in ["cvssMetricV31", "cvssMetricV30", "cvssMetricV2"]:
            metric_list = metrics.get(version_key, [])
            if not metric_list:
                continue
            metric = metric_list[0].get("cvssData", {})
            score = metric.get("baseScore", 0.0)
            vector = metric.get("vectorString", "")
            severity = self._score_to_severity(score)
            return score, severity, vector

        return 0.0, "Unknown", ""

    def _score_to_severity(self, score: float) -> str:
        for (low, high), label in SEVERITY_MAP.items():
            if low <= score <= high:
                return label
        return "Unknown"

    def _extract_products(self, cve_data: dict) -> list:
        """Extract affected product names from CPE configurations."""
        products = []
        configs = cve_data.get("configurations", [])
        for config in configs[:2]:
            for node in config.get("nodes", [])[:2]:
                for cpe in node.get("cpeMatch", [])[:3]:
                    cpe_name = cpe.get("criteria", "")
                    if cpe_name:
                        # Extract vendor:product from CPE URI
                        parts = cpe_name.split(":")
                        if len(parts) >= 5:
                            products.append(f"{parts[3]}:{parts[4]}")
        return list(set(products))[:5]

    def _build_attack_context(self, description: str, owasp_cat: str, cwe_id: str) -> dict:
        """Build a structured attack context for hacker-agent training."""
        # Map CWE to attack techniques
        attack_techniques = {
            "CWE-89":  {"technique": "SQL Injection", "tool": "sqlmap", "detection": "Error messages, boolean-based responses, time delays"},
            "CWE-79":  {"technique": "XSS", "tool": "XSStrike / Burp Suite", "detection": "Input reflection in responses, DOM inspection"},
            "CWE-78":  {"technique": "OS Command Injection", "tool": "commix", "detection": "Response timing, error messages, blind injection"},
            "CWE-22":  {"technique": "Path Traversal", "tool": "dotdotpwn", "detection": "Directory traversal sequences in parameters"},
            "CWE-502": {"technique": "Deserialization Attack", "tool": "ysoserial", "detection": "Serialized object headers in requests/cookies"},
            "CWE-918": {"technique": "SSRF", "tool": "SSRFmap / Burp Collaborator", "detection": "URL parameters, out-of-band DNS callbacks"},
            "CWE-284": {"technique": "Access Control Bypass", "tool": "Burp Suite / custom scripts", "detection": "Forced browsing, parameter manipulation"},
            "CWE-287": {"technique": "Authentication Bypass", "tool": "Hydra / custom scripts", "detection": "Response differences, JWT tampering"},
            "CWE-327": {"technique": "Cryptographic Attack", "tool": "hashcat / john", "detection": "Hash identification, cipher weakness analysis"},
            "CWE-352": {"technique": "CSRF", "tool": "Burp Suite CSRF PoC", "detection": "Missing tokens, SameSite cookie analysis"},
        }
        default = {"technique": "Generic Web Attack", "tool": "Burp Suite", "detection": "Manual testing, response analysis"}
        return attack_techniques.get(cwe_id, default)

    def _build_response(self, cve_id, owasp_cat, cwe_id, description, attack_ctx, refs) -> str:
        return (
            f"## Vulnerability: {cve_id}\n\n"
            f"**OWASP Category:** {owasp_cat}\n"
            f"**CWE:** {cwe_id}\n\n"
            f"### Description\n{description}\n\n"
            f"### Black-Box Identification\n"
            f"- **Technique:** {attack_ctx['technique']}\n"
            f"- **Detection signals:** {attack_ctx['detection']}\n"
            f"- **Recommended tool:** {attack_ctx['tool']}\n\n"
            f"### Exploitation Approach\n"
            f"1. Identify the vulnerable parameter or endpoint\n"
            f"2. Confirm vulnerability exists using non-destructive probes\n"
            f"3. Determine the attack surface scope\n"
            f"4. Execute controlled PoC to demonstrate impact\n"
            f"5. Document findings with evidence\n\n"
            f"### Remediation\n"
            f"Refer to OWASP {owasp_cat} guidance and apply appropriate controls "
            f"as specified in {cwe_id} mitigation strategies.\n\n"
            f"### References\n" + "\n".join(f"- {r}" for r in refs if r)
        )
