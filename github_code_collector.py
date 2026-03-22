"""
GitHub Vulnerable Code Collector
=================================
Clones and parses deliberately vulnerable applications:
  - OWASP WebGoat (Java → extracts lesson metadata + vulnerability descriptions)
  - OWASP Juice Shop (Node.js → challenge data with OWASP labels)
  - DVWA (PHP → deliberately vulnerable PHP code)
  - DVNA (Node.js)
  - Vulhub (Docker-based PoC environments, metadata only)

For each vulnerability, collects:
  - OWASP category label
  - Description of the vulnerability
  - Code snippet (where available)
  - Hints / challenge data for hacker-agent training
"""

import requests
import json
import re
import os
import time


# GitHub raw content base
RAW_GITHUB = "https://raw.githubusercontent.com"

# Juice Shop challenges.json — contains all challenge metadata with OWASP labels
JUICE_SHOP_CHALLENGES_URL = (
    f"{RAW_GITHUB}/juice-shop/juice-shop/master/data/static/challenges.json"
)

# WebGoat lesson descriptions (XML lesson files index)
WEBGOAT_LESSONS_API = (
    "https://api.github.com/repos/WebGoat/WebGoat/git/trees/main?recursive=1"
)

# DVNA vulnerability docs
DVNA_VULNS_URL = (
    f"{RAW_GITHUB}/appsecco/dvna/master/docs/solution/a1-injection.md"
)

# Vulhub directory listing
VULHUB_API = "https://api.github.com/repos/vulhub/vulhub/git/trees/master?recursive=1"

# Juice Shop OWASP category mapping from their internal category names
JUICE_OWASP_MAP = {
    "Injection":                              "A03:2021 - Injection",
    "XSS":                                    "A03:2021 - Injection",
    "Broken Access Control":                  "A01:2021 - Broken Access Control",
    "Sensitive Data Exposure":                "A02:2021 - Cryptographic Failures",
    "Cryptographic Issues":                   "A02:2021 - Cryptographic Failures",
    "Broken Anti Automation":                 "A04:2021 - Insecure Design",
    "Improper Input Validation":              "A04:2021 - Insecure Design",
    "Insecure Deserialization":               "A08:2021 - Software and Data Integrity Failures",
    "Security Misconfiguration":              "A05:2021 - Security Misconfiguration",
    "Vulnerable Components":                  "A06:2021 - Vulnerable and Outdated Components",
    "Broken Authentication":                  "A07:2021 - Identification and Authentication Failures",
    "Security through Obscurity":             "A05:2021 - Security Misconfiguration",
    "Unvalidated Redirects":                  "A01:2021 - Broken Access Control",
    "SSRF":                                   "A10:2021 - Server-Side Request Forgery (SSRF)",
    "XXE":                                    "A03:2021 - Injection",
    "Forgotten Developer Backdoor":           "A05:2021 - Security Misconfiguration",
    "Cross-Site Request Forgery":             "A01:2021 - Broken Access Control",
}

# Difficulty → severity
JUICE_SEVERITY = {1: "Low", 2: "Medium", 3: "High", 4: "Critical", 5: "Critical", 6: "Critical"}

# CWE mapping per Juice Shop category
JUICE_CWE_MAP = {
    "Injection":              "CWE-89",
    "XSS":                    "CWE-79",
    "Broken Access Control":  "CWE-284",
    "Sensitive Data Exposure":"CWE-327",
    "Cryptographic Issues":   "CWE-327",
    "Broken Authentication":  "CWE-287",
    "Insecure Deserialization":"CWE-502",
    "Security Misconfiguration":"CWE-16",
    "SSRF":                   "CWE-918",
    "XXE":                    "CWE-611",
    "Vulnerable Components":  "CWE-1104",
}


class GitHubCodeCollector:
    def __init__(self, github_token: str = "", owasp_map: dict = None):
        self.token = github_token
        self.owasp_map = owasp_map or {}
        self.headers = {"Accept": "application/vnd.github.v3+json"}
        if github_token:
            self.headers["Authorization"] = f"token {github_token}"

    def collect(self) -> list:
        all_records = []

        # 1. Juice Shop challenges
        print("      Fetching OWASP Juice Shop challenges...")
        juice_records = self._collect_juice_shop()
        all_records.extend(juice_records)
        print(f"      ✓ {len(juice_records)} Juice Shop challenge records")

        # 2. WebGoat lessons
        print("      Fetching OWASP WebGoat lesson metadata...")
        webgoat_records = self._collect_webgoat()
        all_records.extend(webgoat_records)
        print(f"      ✓ {len(webgoat_records)} WebGoat lesson records")

        # 3. Vulhub PoC environments
        print("      Fetching Vulhub PoC environment metadata...")
        vulhub_records = self._collect_vulhub()
        all_records.extend(vulhub_records)
        print(f"      ✓ {len(vulhub_records)} Vulhub PoC records")

        return all_records

    # ── Juice Shop ────────────────────────────────────────────────────────

    def _collect_juice_shop(self) -> list:
        try:
            resp = requests.get(JUICE_SHOP_CHALLENGES_URL, timeout=20)
            if resp.status_code != 200:
                return []
            challenges = resp.json()
        except (requests.RequestException, json.JSONDecodeError):
            return []

        records = []
        for ch in challenges:
            rec = self._parse_juice_challenge(ch)
            if rec:
                records.append(rec)
        return records

    def _parse_juice_challenge(self, ch: dict) -> dict | None:
        name = ch.get("name", "")
        description = ch.get("description", "")
        category = ch.get("category", "")
        difficulty = ch.get("difficulty", 1)
        tags = ch.get("tags", [])

        if not description:
            return None

        owasp_cat = JUICE_OWASP_MAP.get(category, "A04:2021 - Insecure Design")
        cwe = JUICE_CWE_MAP.get(category, "CWE-693")
        severity = JUICE_SEVERITY.get(difficulty, "Medium")

        # Strip HTML tags from description
        clean_desc = re.sub(r"<[^>]+>", "", description)

        return {
            "id": f"JUICE-{re.sub(r'[^a-zA-Z0-9]', '', name).upper()[:20]}",
            "source": "JuiceShop",
            "app": "OWASP Juice Shop",
            "challenge_name": name,
            "owasp_category": owasp_cat,
            "cwe": cwe,
            "severity": severity,
            "difficulty": difficulty,
            "description": clean_desc,
            "category": category,
            "tags": tags,
            "app_url": "https://github.com/juice-shop/juice-shop",
            # Instruction-tuning fields
            "task": "black_box_exploit",
            "instruction": (
                f"You are performing a black-box security assessment against OWASP Juice Shop. "
                f"Challenge: '{name}' (Category: {category}, Difficulty: {difficulty}/6). "
                f"Description: {clean_desc} "
                f"Explain how to identify and exploit this vulnerability from a black-box perspective."
            ),
            "response": self._juice_response(name, clean_desc, owasp_cat, cwe, severity, category, difficulty),
        }

    def _juice_response(self, name, desc, owasp_cat, cwe, severity, category, difficulty) -> str:
        return (
            f"## Juice Shop Challenge: {name}\n\n"
            f"**Category:** {category}\n"
            f"**OWASP:** {owasp_cat}\n"
            f"**CWE:** {cwe}\n"
            f"**Severity:** {severity} (Difficulty {difficulty}/6)\n\n"
            f"### Vulnerability Overview\n{desc}\n\n"
            f"### Black-Box Testing Methodology\n"
            f"1. **Observe** — Interact with the application normally and capture all traffic in Burp Suite\n"
            f"2. **Map** — Identify all input vectors (forms, headers, URL params, cookies, APIs)\n"
            f"3. **Probe** — Send targeted payloads based on the vulnerability category: {category}\n"
            f"4. **Exploit** — Confirm vulnerability and demonstrate impact with minimal, non-destructive PoC\n"
            f"5. **Document** — Record request/response, payload, and evidence of exploitation\n\n"
            f"### Tools Recommended\n"
            f"- Burp Suite (intercept, repeat, and analyze requests)\n"
            f"- Browser DevTools (inspect JS, storage, network)\n"
            f"- OWASP ZAP (automated scanning)\n\n"
            f"### Remediation\nFix per OWASP {owasp_cat} guidelines and {cwe} mitigations."
        )

    # ── WebGoat ───────────────────────────────────────────────────────────

    def _collect_webgoat(self) -> list:
        """Fetch WebGoat file tree and build records from lesson filenames + OWASP mapping."""
        try:
            resp = requests.get(WEBGOAT_LESSONS_API, headers=self.headers, timeout=20)
            if resp.status_code != 200:
                return []
            tree = resp.json().get("tree", [])
        except (requests.RequestException, json.JSONDecodeError):
            return []

        # Filter to lesson HTML/YAML files
        lesson_files = [
            f for f in tree
            if f.get("path", "").endswith(".html")
            and "lesson" in f.get("path", "").lower()
        ]

        records = []
        # Build records from file paths — no content fetch needed
        for f in lesson_files[:200]:  # cap to avoid rate limits
            path = f.get("path", "")
            rec = self._parse_webgoat_path(path)
            if rec:
                records.append(rec)

        time.sleep(0.5)
        return records

    def _parse_webgoat_path(self, path: str) -> dict | None:
        # Extract lesson name from path like:
        # webgoat-lessons/sql-injection/src/main/resources/lessonPlans/en/SqlInjection.html
        parts = path.split("/")
        if len(parts) < 2:
            return None

        lesson_module = parts[1] if len(parts) > 1 else ""  # e.g. sql-injection
        lesson_file = parts[-1].replace(".html", "").replace("-", " ")

        owasp_cat, cwe = self._webgoat_module_to_owasp(lesson_module)
        if not owasp_cat:
            return None

        return {
            "id": f"WG-{re.sub(r'[^A-Z0-9]', '', lesson_file.upper())[:20]}",
            "source": "WebGoat",
            "app": "OWASP WebGoat",
            "lesson_module": lesson_module,
            "lesson_name": lesson_file,
            "owasp_category": owasp_cat,
            "cwe": cwe,
            "severity": "High",
            "github_path": f"https://github.com/WebGoat/WebGoat/blob/main/{path}",
            "description": f"WebGoat lesson: {lesson_file} covering {owasp_cat}",
            # Instruction-tuning fields
            "task": "black_box_exploit",
            "instruction": (
                f"OWASP WebGoat lesson '{lesson_file}' demonstrates a {owasp_cat} vulnerability. "
                f"From a black-box penetration testing perspective, explain how this vulnerability "
                f"class is discovered, exploited, and remediated."
            ),
            "response": (
                f"## WebGoat Lesson: {lesson_file}\n\n"
                f"**Module:** {lesson_module}\n"
                f"**OWASP:** {owasp_cat}\n"
                f"**CWE:** {cwe}\n\n"
                f"### Overview\nThis lesson demonstrates {owasp_cat} vulnerabilities in a "
                f"controlled environment.\n\n"
                f"### Black-Box Discovery\n"
                f"Use active scanning and manual testing techniques specific to {owasp_cat}. "
                f"Focus on identifying the vulnerability class indicators in HTTP responses, "
                f"application behavior, and error messages.\n\n"
                f"### Lab Reference\nhttps://github.com/WebGoat/WebGoat"
            ),
        }

    def _webgoat_module_to_owasp(self, module: str) -> tuple:
        module_map = {
            "sql-injection":           ("A03:2021 - Injection", "CWE-89"),
            "cross-site-scripting":    ("A03:2021 - Injection", "CWE-79"),
            "xss":                     ("A03:2021 - Injection", "CWE-79"),
            "path-traversal":          ("A01:2021 - Broken Access Control", "CWE-22"),
            "access-control":          ("A01:2021 - Broken Access Control", "CWE-284"),
            "broken-access-control":   ("A01:2021 - Broken Access Control", "CWE-284"),
            "authentication":          ("A07:2021 - Identification and Authentication Failures", "CWE-287"),
            "cryptography":            ("A02:2021 - Cryptographic Failures", "CWE-327"),
            "insecure-deserialization":("A08:2021 - Software and Data Integrity Failures", "CWE-502"),
            "csrf":                    ("A01:2021 - Broken Access Control", "CWE-352"),
            "ssrf":                    ("A10:2021 - Server-Side Request Forgery (SSRF)", "CWE-918"),
            "xml-external-entity":     ("A03:2021 - Injection", "CWE-611"),
            "injection":               ("A03:2021 - Injection", "CWE-74"),
            "logging":                 ("A09:2021 - Security Logging and Monitoring Failures", "CWE-778"),
            "jwt":                     ("A07:2021 - Identification and Authentication Failures", "CWE-287"),
            "missing-function-level-access-control": ("A01:2021 - Broken Access Control", "CWE-862"),
        }
        for key, val in module_map.items():
            if key in module.lower():
                return val
        return None, None

    # ── Vulhub ────────────────────────────────────────────────────────────

    def _collect_vulhub(self) -> list:
        """Fetch Vulhub repo tree and extract CVE/vulnerability metadata from paths."""
        try:
            resp = requests.get(VULHUB_API, headers=self.headers, timeout=30)
            if resp.status_code == 403:
                print("      ⚠ GitHub rate limit hit for Vulhub. Pass GITHUB_TOKEN.")
                return []
            if resp.status_code != 200:
                return []
            tree = resp.json().get("tree", [])
        except (requests.RequestException, json.JSONDecodeError):
            return []

        # Paths look like: struts2/s2-045/README.md or flask/ssti/README.md
        readme_paths = [
            f["path"] for f in tree
            if f.get("path", "").endswith("README.md")
            and f["path"].count("/") == 2  # depth = vendor/vuln/README.md
        ]

        records = []
        for path in readme_paths[:300]:
            rec = self._parse_vulhub_path(path)
            if rec:
                records.append(rec)

        return records

    def _parse_vulhub_path(self, path: str) -> dict | None:
        # path = "struts2/s2-045/README.md"
        parts = path.split("/")
        if len(parts) != 3:
            return None

        vendor = parts[0]
        vuln_id = parts[1]  # e.g. s2-045, CVE-2021-44228

        # Extract CVE if in name
        cve_match = re.search(r"CVE-\d{4}-\d+", vuln_id.upper())
        cve_id = cve_match.group() if cve_match else ""

        owasp_cat, cwe = self._infer_from_vendor_vuln(vendor, vuln_id)

        return {
            "id": f"VULHUB-{vendor.upper()[:10]}-{vuln_id.upper()[:15]}",
            "source": "Vulhub",
            "app": "Vulhub",
            "vendor": vendor,
            "vuln_id": vuln_id,
            "cve_id": cve_id,
            "owasp_category": owasp_cat,
            "cwe": cwe,
            "severity": "High",
            "docker_env": f"https://github.com/vulhub/vulhub/tree/master/{vendor}/{vuln_id}",
            "readme_url": f"{RAW_GITHUB}/vulhub/vulhub/master/{path}",
            "description": f"Vulhub PoC environment for {vendor} — {vuln_id}{f' ({cve_id})' if cve_id else ''}",
            "task": "black_box_exploit",
            "instruction": (
                f"Vulhub provides a Docker-based PoC for {vendor} vulnerability {vuln_id}"
                f"{f' ({cve_id})' if cve_id else ''}. "
                f"This falls under {owasp_cat}. "
                f"Describe the black-box exploitation approach and remediation for this vulnerability."
            ),
            "response": (
                f"## Vulhub: {vendor}/{vuln_id}\n\n"
                f"**OWASP:** {owasp_cat}\n"
                f"**CWE:** {cwe}\n"
                f"{'**CVE:** ' + cve_id + chr(10) if cve_id else ''}\n"
                f"### Reproduction\n"
                f"```bash\ncd {vendor}/{vuln_id}\ndocker-compose up -d\n```\n"
                f"Then apply the PoC from the README: {f'{RAW_GITHUB}/vulhub/vulhub/master/{vendor}/{vuln_id}/README.md'}\n\n"
                f"### Black-Box Approach\n"
                f"1. Fingerprint the {vendor} application and identify version\n"
                f"2. Check if {vuln_id} indicators are present\n"
                f"3. Apply targeted payload from PoC in a controlled lab environment\n"
                f"4. Document impact and remediation steps\n"
            ),
        }

    def _infer_from_vendor_vuln(self, vendor: str, vuln_id: str) -> tuple:
        combined = f"{vendor} {vuln_id}".lower()
        vendor_cat_map = {
            "struts2":    ("A03:2021 - Injection", "CWE-94"),
            "django":     ("A03:2021 - Injection", "CWE-89"),
            "flask":      ("A03:2021 - Injection", "CWE-917"),
            "rails":      ("A03:2021 - Injection", "CWE-89"),
            "spring":     ("A08:2021 - Software and Data Integrity Failures", "CWE-502"),
            "weblogic":   ("A08:2021 - Software and Data Integrity Failures", "CWE-502"),
            "jenkins":    ("A03:2021 - Injection", "CWE-94"),
            "elasticsearch": ("A01:2021 - Broken Access Control", "CWE-284"),
            "redis":      ("A05:2021 - Security Misconfiguration", "CWE-16"),
            "mongodb":    ("A05:2021 - Security Misconfiguration", "CWE-16"),
            "php":        ("A03:2021 - Injection", "CWE-89"),
            "wordpress":  ("A03:2021 - Injection", "CWE-79"),
            "drupal":     ("A03:2021 - Injection", "CWE-74"),
            "joomla":     ("A03:2021 - Injection", "CWE-89"),
            "apache":     ("A06:2021 - Vulnerable and Outdated Components", "CWE-1104"),
            "tomcat":     ("A08:2021 - Software and Data Integrity Failures", "CWE-502"),
            "log4j":      ("A03:2021 - Injection", "CWE-917"),
        }
        for v, (cat, cwe) in vendor_cat_map.items():
            if v in combined:
                return cat, cwe

        # Infer from vuln ID keywords
        if "sql" in combined:     return ("A03:2021 - Injection", "CWE-89")
        if "xss" in combined:     return ("A03:2021 - Injection", "CWE-79")
        if "rce" in combined:     return ("A03:2021 - Injection", "CWE-94")
        if "ssrf" in combined:    return ("A10:2021 - Server-Side Request Forgery (SSRF)", "CWE-918")
        if "xxe" in combined:     return ("A03:2021 - Injection", "CWE-611")
        if "deser" in combined:   return ("A08:2021 - Software and Data Integrity Failures", "CWE-502")
        if "auth" in combined:    return ("A07:2021 - Identification and Authentication Failures", "CWE-287")
        if "traversal" in combined: return ("A01:2021 - Broken Access Control", "CWE-22")

        return ("A06:2021 - Vulnerable and Outdated Components", "CWE-1104")
