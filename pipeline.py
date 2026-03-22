"""
OWASP Top 10 Hacker-Agent Dataset Pipeline
===========================================
Collects real vulnerability data from:
  1. NVD (National Vulnerability Database) API
  2. Exploit-DB CSV archive
  3. OSV (Open Source Vulnerabilities) API - Google
  4. CISA KEV (Known Exploited Vulnerabilities)
  5. OWASP WebGoat GitHub (vulnerable code)
  6. OWASP Juice Shop GitHub (vulnerable code)
  7. DVWA / DVNA GitHub (vulnerable code)

Output: A unified dataset of real CVEs, exploits, and vulnerable code
labeled by OWASP Top 10 category — formatted for black-box hacker agent training.

Usage:
    pip install requests beautifulsoup4 tqdm python-dateutil PyGithub
    python pipeline.py

    # Or run individual collectors:
    python collectors/nvd_collector.py
    python collectors/exploitdb_collector.py
    python collectors/osv_collector.py
    python collectors/cisa_collector.py
    python collectors/github_code_collector.py
"""

import json
import os
import sys
from datetime import datetime

# Add collectors dir to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "collectors"))

from nvd_collector       import NVDCollector
from exploitdb_collector import ExploitDBCollector
from osv_collector       import OSVCollector
from cisa_collector      import CISACollector
from github_code_collector import GitHubCodeCollector
from dataset_builder     import DatasetBuilder

# ── Config ────────────────────────────────────────────────────────────────────

CONFIG = {
    # NVD API key (free at https://nvd.nist.gov/developers/request-an-api-key)
    # Without a key: 5 req/30s. With key: 50 req/30s
    "nvd_api_key": os.environ.get("NVD_API_KEY", ""),

    # GitHub token for higher rate limits (free at github.com/settings/tokens)
    "github_token": os.environ.get("GITHUB_TOKEN", ""),

    # How many CVEs to fetch per OWASP category from NVD
    "nvd_results_per_category": 200,   # max 2000 per category

    # Output paths
    "output_dir": "dataset_output",

    # Whether to include PoC exploit code (from Exploit-DB)
    "include_exploits": True,

    # Whether to clone and parse WebGoat / Juice Shop source
    "include_github_code": True,
}

# ── OWASP → CWE Mapping ───────────────────────────────────────────────────────

OWASP_CWE_MAP = {
    "A01:2021 - Broken Access Control": [
        "CWE-22",   # Path Traversal
        "CWE-284",  # Improper Access Control
        "CWE-285",  # Improper Authorization
        "CWE-352",  # CSRF
        "CWE-639",  # IDOR
        "CWE-862",  # Missing Authorization
        "CWE-863",  # Incorrect Authorization
    ],
    "A02:2021 - Cryptographic Failures": [
        "CWE-261",  # Weak encoding
        "CWE-310",  # Cryptographic Issues
        "CWE-319",  # Cleartext Transmission
        "CWE-326",  # Inadequate Encryption Strength
        "CWE-327",  # Broken Crypto Algorithm
        "CWE-328",  # Weak Hash
        "CWE-916",  # Insufficient Password Hashing
    ],
    "A03:2021 - Injection": [
        "CWE-20",   # Improper Input Validation
        "CWE-74",   # Injection
        "CWE-77",   # Command Injection
        "CWE-78",   # OS Command Injection
        "CWE-79",   # XSS
        "CWE-89",   # SQL Injection
        "CWE-90",   # LDAP Injection
        "CWE-917",  # Expression Language Injection
    ],
    "A04:2021 - Insecure Design": [
        "CWE-73",   # External Control of File Name
        "CWE-183",  # Permissive Allowlist
        "CWE-209",  # Error Message Info Exposure
        "CWE-565",  # Reliance on Cookies without Validation
        "CWE-640",  # Weak Password Recovery
        "CWE-693",  # Protection Mechanism Failure
    ],
    "A05:2021 - Security Misconfiguration": [
        "CWE-2",    # 7PK Environment
        "CWE-11",   # ASP.NET Misconfiguration
        "CWE-13",   # ASP.NET Misconfiguration: Password in Config
        "CWE-15",   # External Control of System Setting
        "CWE-16",   # Configuration
        "CWE-260",  # Password in Config File
        "CWE-315",  # Cleartext Storage in Cookie
    ],
    "A06:2021 - Vulnerable and Outdated Components": [
        "CWE-937",  # OWASP Top Ten 2013/A9
        "CWE-1104", # Use of Unmaintained Third Party Components
    ],
    "A07:2021 - Identification and Authentication Failures": [
        "CWE-255",  # Credentials Management
        "CWE-259",  # Use of Hard-coded Password
        "CWE-287",  # Improper Authentication
        "CWE-288",  # Auth Bypass
        "CWE-290",  # Auth Bypass by Spoofing
        "CWE-294",  # Auth Bypass by Capture-replay
        "CWE-307",  # Brute Force
        "CWE-521",  # Weak Password Requirements
        "CWE-522",  # Insufficiently Protected Credentials
        "CWE-613",  # Insufficient Session Expiration
    ],
    "A08:2021 - Software and Data Integrity Failures": [
        "CWE-345",  # Insufficient Verification of Data Authenticity
        "CWE-346",  # Origin Validation Error
        "CWE-353",  # Missing Support for Integrity Check
        "CWE-426",  # Untrusted Search Path
        "CWE-494",  # Download Without Integrity Check
        "CWE-502",  # Deserialization of Untrusted Data
        "CWE-829",  # Inclusion of Functionality from Untrusted Control Sphere
    ],
    "A09:2021 - Security Logging and Monitoring Failures": [
        "CWE-117",  # Improper Output Neutralization for Logs
        "CWE-223",  # Omission of Security-relevant Info
        "CWE-532",  # Insertion of Sensitive Information into Log File
        "CWE-778",  # Insufficient Logging
    ],
    "A10:2021 - Server-Side Request Forgery (SSRF)": [
        "CWE-918",  # SSRF
    ],
}


def main():
    os.makedirs(CONFIG["output_dir"], exist_ok=True)
    builder = DatasetBuilder(OWASP_CWE_MAP, CONFIG["output_dir"])

    print("=" * 60)
    print("  OWASP Top 10 Hacker-Agent Dataset Pipeline")
    print(f"  Started: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("=" * 60)

    # ── 1. NVD CVE Collection ─────────────────────────────────────────────
    print("\n[1/5] Collecting from NVD CVE API...")
    nvd = NVDCollector(
        api_key=CONFIG["nvd_api_key"],
        cwe_map=OWASP_CWE_MAP,
        results_per_category=CONFIG["nvd_results_per_category"],
    )
    nvd_records = nvd.collect()
    builder.add_records(nvd_records, source="NVD")
    print(f"      ✓ {len(nvd_records)} CVE records collected")

    # ── 2. Exploit-DB Collection ──────────────────────────────────────────
    if CONFIG["include_exploits"]:
        print("\n[2/5] Collecting from Exploit-DB...")
        edb = ExploitDBCollector(cwe_map=OWASP_CWE_MAP)
        edb_records = edb.collect()
        builder.add_records(edb_records, source="ExploitDB")
        print(f"      ✓ {len(edb_records)} exploit records collected")

    # ── 3. OSV Collection ─────────────────────────────────────────────────
    print("\n[3/5] Collecting from OSV (Google Open Source Vulnerabilities)...")
    osv = OSVCollector(cwe_map=OWASP_CWE_MAP)
    osv_records = osv.collect()
    builder.add_records(osv_records, source="OSV")
    print(f"      ✓ {len(osv_records)} OSV records collected")

    # ── 4. CISA KEV Collection ────────────────────────────────────────────
    print("\n[4/5] Collecting from CISA Known Exploited Vulnerabilities...")
    cisa = CISACollector(cwe_map=OWASP_CWE_MAP)
    cisa_records = cisa.collect()
    builder.add_records(cisa_records, source="CISA_KEV")
    print(f"      ✓ {len(cisa_records)} CISA KEV records collected")

    # ── 5. GitHub Vulnerable Code ─────────────────────────────────────────
    if CONFIG["include_github_code"]:
        print("\n[5/5] Collecting vulnerable code from GitHub (WebGoat, Juice Shop, DVWA)...")
        gh = GitHubCodeCollector(
            github_token=CONFIG["github_token"],
            owasp_map=OWASP_CWE_MAP,
        )
        gh_records = gh.collect()
        builder.add_records(gh_records, source="GitHub")
        print(f"      ✓ {len(gh_records)} code snippet records collected")

    # ── Build & Export ────────────────────────────────────────────────────
    print("\n[Final] Building unified dataset...")
    builder.build_and_export()

    print("\n✅ Pipeline complete!")
    print(f"   Output directory: {CONFIG['output_dir']}/")


if __name__ == "__main__":
    main()
