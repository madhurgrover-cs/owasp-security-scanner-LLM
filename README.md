# OWASP Security Scanner LLM

A fine-tuned Large Language Model trained on real vulnerability data for automated security analysis.

## What it does
- Detects and explains OWASP Top 10 vulnerabilities
- Classifies vulnerabilities by category and severity
- Suggests remediation steps for identified vulnerabilities

## Dataset
- 23,556 real CVE records collected from 5 sources
- 70,668 instruction tuning conversations
- Sources: NVD, ExploitDB, CISA KEV, OSV, GitHub

## Model
- Base: Qwen2.5-1.5B-Instruct
- Fine-tuned using LoRA (PEFT)
- Final validation loss: 0.2921
- Trained on 3 tasks: exploit, classify, remediate

## Tech Stack
- Python, PyTorch, HuggingFace Transformers
- PEFT / LoRA fine-tuning
- Kaggle GPU (Tesla P100)
- NVD API, GitHub API

## Data Sources
- NVD: https://nvd.nist.gov
- ExploitDB: https://exploit-db.com
- CISA KEV: https://cisa.gov
- OSV: https://osv.dev
- GitHub: WebGoat, Juice Shop, Vulhub
