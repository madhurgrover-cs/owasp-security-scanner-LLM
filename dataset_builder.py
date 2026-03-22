"""
Dataset Builder
===============
Merges records from all collectors, deduplicates, balances categories,
creates train/val/test splits, and exports multiple formats:
  - owasp_full_dataset.json       complete merged dataset
  - owasp_train.json              80% training split
  - owasp_val.json                10% validation split
  - owasp_test.json               10% test split
  - owasp_instruct_tuning.jsonl   instruction fine-tuning format
  - owasp_stats.json              dataset statistics
"""

import json
import os
import random
import hashlib
from collections import Counter, defaultdict
from datetime import datetime


class DatasetBuilder:
    def __init__(self, owasp_cwe_map: dict, output_dir: str = "dataset_output"):
        self.owasp_cwe_map = owasp_cwe_map
        self.output_dir = output_dir
        self.all_records = []
        self.source_counts = Counter()
        os.makedirs(output_dir, exist_ok=True)

    def add_records(self, records: list, source: str):
        self.all_records.extend(records)
        self.source_counts[source] += len(records)

    def build_and_export(self):
        print(f"\n  Total raw records: {len(self.all_records)}")

        # Step 1: Deduplicate
        deduped = self._deduplicate(self.all_records)
        print(f"  After deduplication: {len(deduped)}")

        # Step 2: Validate & clean
        cleaned = self._clean(deduped)
        print(f"  After cleaning: {len(cleaned)}")

        # Step 3: Add unique IDs
        cleaned = self._assign_ids(cleaned)

        # Step 4: Split
        train, val, test = self._split(cleaned)

        # Step 5: Export all formats
        self._save_json(cleaned, "owasp_full_dataset.json")
        self._save_json(train,   "owasp_train.json")
        self._save_json(val,     "owasp_val.json")
        self._save_json(test,    "owasp_test.json")
        self._save_instruct_jsonl(cleaned, "owasp_instruct_tuning.jsonl")
        self._save_stats(cleaned, train, val, test)

        # Print summary
        self._print_summary(cleaned, train, val, test)

    # ── Deduplication ─────────────────────────────────────────────────────

    def _deduplicate(self, records: list) -> list:
        """Remove duplicates by CVE ID and by description hash."""
        seen_cves = set()
        seen_hashes = set()
        unique = []

        for rec in records:
            # CVE-based dedup
            cve = rec.get("cve_id", "")
            if cve and cve in seen_cves:
                continue
            if cve:
                seen_cves.add(cve)

            # Content-hash dedup
            desc = rec.get("description", "") + rec.get("instruction", "")
            h = hashlib.md5(desc[:200].encode()).hexdigest()
            if h in seen_hashes:
                continue
            seen_hashes.add(h)

            unique.append(rec)

        return unique

    # ── Cleaning ──────────────────────────────────────────────────────────

    def _clean(self, records: list) -> list:
        """Validate required fields and normalize values."""
        valid = []
        required = ["owasp_category", "description", "instruction", "response"]

        for rec in records:
            # Check required fields
            if not all(rec.get(f) for f in required):
                continue
            # Minimum description length
            if len(rec.get("description", "")) < 20:
                continue
            # Normalize OWASP category
            cat = rec.get("owasp_category", "")
            if not any(cat.startswith(f"A{i:02d}") for i in range(1, 11)):
                continue
            # Clean up None values
            cleaned_rec = {k: (v if v is not None else "") for k, v in rec.items()}
            valid.append(cleaned_rec)

        return valid

    # ── ID Assignment ─────────────────────────────────────────────────────

    def _assign_ids(self, records: list) -> list:
        """Ensure every record has a unique dataset ID."""
        for i, rec in enumerate(records):
            if not rec.get("id"):
                # Generate from source + index
                source = rec.get("source", "UNK")[:3].upper()
                rec["id"] = f"{source}-{i:06d}"
            # Add dataset metadata
            rec["dataset_version"] = "1.0"
            rec["generated_at"] = datetime.utcnow().strftime("%Y-%m-%d")
        return records

    # ── Splits ────────────────────────────────────────────────────────────

    def _split(self, records: list, train=0.80, val=0.10, test=0.10):
        """Stratified split by OWASP category."""
        # Group by category
        by_cat = defaultdict(list)
        for rec in records:
            by_cat[rec["owasp_category"]].append(rec)

        train_set, val_set, test_set = [], [], []

        for cat, recs in by_cat.items():
            random.shuffle(recs)
            n = len(recs)
            t1 = int(n * train)
            t2 = t1 + int(n * val)
            train_set.extend(recs[:t1])
            val_set.extend(recs[t1:t2])
            test_set.extend(recs[t2:])

        random.shuffle(train_set)
        random.shuffle(val_set)
        random.shuffle(test_set)

        return train_set, val_set, test_set

    # ── Export Formats ────────────────────────────────────────────────────

    def _save_json(self, records: list, filename: str):
        path = os.path.join(self.output_dir, filename)
        with open(path, "w", encoding="utf-8") as f:
            json.dump(records, f, indent=2, ensure_ascii=False)
        size_kb = os.path.getsize(path) // 1024
        print(f"  → {path} ({len(records)} records, {size_kb} KB)")

    def _save_instruct_jsonl(self, records: list, filename: str):
        """
        Export in JSONL format for instruction fine-tuning.
        Each record produces multiple training examples:
          1. Main exploit/analysis instruction
          2. Vulnerability classification task
          3. Remediation task
        """
        path = os.path.join(self.output_dir, filename)
        count = 0

        with open(path, "w", encoding="utf-8") as f:
            for rec in records:
                # 1. Primary instruction/response pair
                line1 = {
                    "id": rec.get("id"),
                    "source": rec.get("source"),
                    "owasp_category": rec.get("owasp_category"),
                    "cwe": rec.get("cwe", ""),
                    "severity": rec.get("severity", ""),
                    "messages": [
                        {"role": "system", "content": SYSTEM_PROMPT},
                        {"role": "user",   "content": rec.get("instruction", "")},
                        {"role": "assistant", "content": rec.get("response", "")},
                    ]
                }
                f.write(json.dumps(line1, ensure_ascii=False) + "\n")
                count += 1

                # 2. Classification task
                owasp_cat = rec.get("owasp_category", "")
                cwe = rec.get("cwe", "")
                desc = rec.get("description", "")
                if desc:
                    line2 = {
                        "id": rec.get("id") + "-classify",
                        "source": rec.get("source"),
                        "owasp_category": owasp_cat,
                        "messages": [
                            {"role": "system", "content": SYSTEM_PROMPT},
                            {"role": "user", "content": (
                                f"Classify this security vulnerability into its OWASP Top 10 "
                                f"category and identify the CWE:\n\n{desc}"
                            )},
                            {"role": "assistant", "content": (
                                f"**OWASP Category:** {owasp_cat}\n"
                                f"**CWE:** {cwe}\n"
                                f"**Severity:** {rec.get('severity', 'Unknown')}\n\n"
                                f"This vulnerability falls under {owasp_cat} because "
                                f"{self._explain_category(owasp_cat)}"
                            )},
                        ]
                    }
                    f.write(json.dumps(line2, ensure_ascii=False) + "\n")
                    count += 1

                # 3. Remediation task
                line3 = {
                    "id": rec.get("id") + "-remediate",
                    "source": rec.get("source"),
                    "owasp_category": owasp_cat,
                    "messages": [
                        {"role": "system", "content": SYSTEM_PROMPT},
                        {"role": "user", "content": (
                            f"What is the remediation for a {owasp_cat} vulnerability? "
                            f"Specifically: {desc[:200]}"
                        )},
                        {"role": "assistant", "content": self._remediation_response(owasp_cat, cwe, rec)},
                    ]
                }
                f.write(json.dumps(line3, ensure_ascii=False) + "\n")
                count += 1

        size_kb = os.path.getsize(path) // 1024
        print(f"  → {path} ({count} instruction pairs, {size_kb} KB)")

    def _explain_category(self, cat: str) -> str:
        explanations = {
            "A01": "it involves unauthorized access to resources, functions, or data beyond the user's permissions.",
            "A02": "it involves a failure in protecting sensitive data through proper cryptographic controls.",
            "A03": "it involves untrusted data being sent to an interpreter as part of a command or query.",
            "A04": "the root cause is a design flaw rather than an implementation bug.",
            "A05": "the application is configured in a way that exposes unnecessary attack surface.",
            "A06": "it uses a component with a known, publicly disclosed vulnerability.",
            "A07": "it relates to broken or missing authentication and session management controls.",
            "A08": "it involves assumptions about the integrity of software or data that can be violated.",
            "A09": "it relates to missing or insufficient logging that hinders detection and response.",
            "A10": "the server can be induced to make requests to unintended destinations.",
        }
        for prefix, explanation in explanations.items():
            if cat.startswith(prefix):
                return explanation
        return "it matches the OWASP Top 10 criteria."

    def _remediation_response(self, owasp_cat: str, cwe: str, rec: dict) -> str:
        remediations = {
            "A01": "Implement server-side access control checks on every request. Apply principle of least privilege. Deny by default.",
            "A02": "Use strong, modern cryptographic algorithms (AES-256, bcrypt/argon2 for passwords). Enforce TLS. Rotate keys regularly.",
            "A03": "Use parameterized queries/prepared statements. Validate and sanitize all input. Apply output encoding.",
            "A04": "Redesign the feature with security requirements from the start. Apply threat modeling and security design patterns.",
            "A05": "Harden configuration per security benchmarks (CIS). Remove unnecessary features. Implement security headers.",
            "A06": "Inventory and regularly update all dependencies. Use SCA tools (pip audit, Dependabot). Pin versions.",
            "A07": "Implement MFA. Use strong password policies. Rate-limit login attempts. Invalidate sessions on logout.",
            "A08": "Avoid deserializing untrusted data. Use safe formats (JSON). Implement integrity checks and code signing.",
            "A09": "Log all security events with sufficient context. Protect log integrity. Set up automated alerting.",
            "A10": "Validate and allowlist all server-side URLs. Block private IP ranges. Use a network egress proxy.",
        }
        for prefix, rem in remediations.items():
            if owasp_cat.startswith(prefix):
                return (
                    f"## Remediation for {owasp_cat}\n\n"
                    f"**Primary Control:** {rem}\n\n"
                    f"**CWE Mitigation ({cwe}):**\n"
                    f"Follow MITRE CWE mitigation guidance at https://cwe.mitre.org/data/definitions/{cwe.replace('CWE-', '')}.html\n\n"
                    f"**OWASP Reference:**\n"
                    f"https://owasp.org/Top10/{owasp_cat.split(' - ')[0]}/"
                )
        return f"Apply {owasp_cat} remediation controls per OWASP guidance."

    # ── Stats ─────────────────────────────────────────────────────────────

    def _save_stats(self, full, train, val, test):
        stats = {
            "generated_at": datetime.utcnow().isoformat(),
            "total_records": len(full),
            "splits": {
                "train": len(train),
                "val": len(val),
                "test": len(test),
            },
            "by_source": dict(self.source_counts),
            "by_owasp_category": dict(Counter(r["owasp_category"] for r in full)),
            "by_severity": dict(Counter(r.get("severity", "Unknown") for r in full)),
            "by_cwe": dict(Counter(r.get("cwe", "Unknown") for r in full).most_common(30)),
        }
        path = os.path.join(self.output_dir, "owasp_stats.json")
        with open(path, "w") as f:
            json.dump(stats, f, indent=2)
        print(f"  → {path}")

    def _print_summary(self, full, train, val, test):
        print("\n" + "=" * 60)
        print("  DATASET SUMMARY")
        print("=" * 60)
        print(f"  Total records    : {len(full):,}")
        print(f"  Train / Val / Test: {len(train):,} / {len(val):,} / {len(test):,}")
        print()
        print("  By Source:")
        for source, count in self.source_counts.most_common():
            print(f"    {source:<20} {count:>5}")
        print()
        print("  By OWASP Category:")
        cat_counts = Counter(r["owasp_category"] for r in full)
        for cat, count in sorted(cat_counts.items()):
            bar = "█" * min(30, count // max(1, max(cat_counts.values()) // 30))
            print(f"    {cat[:42]:<42} {count:>5}  {bar}")
        print()
        print("  Output files:")
        for f in os.listdir(self.output_dir):
            fpath = os.path.join(self.output_dir, f)
            size = os.path.getsize(fpath) // 1024
            print(f"    {f:<40} {size:>6} KB")
        print("=" * 60)


# ── System Prompt for Fine-Tuning ─────────────────────────────────────────────

SYSTEM_PROMPT = """You are an expert offensive security researcher and penetration tester specializing in web application security. You have deep knowledge of the OWASP Top 10, CVE/CWE taxonomy, exploitation techniques, and secure coding practices.

Your role is to:
1. Analyze vulnerabilities from a black-box penetration testing perspective
2. Identify vulnerability patterns and their OWASP/CWE classifications
3. Describe realistic exploitation approaches in authorized test environments
4. Provide accurate, actionable remediation guidance

Always assume all testing is authorized and conducted in controlled environments. Focus on education and defense.
"""
