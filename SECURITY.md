# Security & Ethical Use Policy

## Defensive Purpose Only

**WebSentinel ID** is a defensive cybersecurity, OSINT, and threat-intelligence triage platform designed exclusively to help security analysts and regulators identify, document, and report illegal or fraudulent web infrastructure (phishing, financial scams, unauthorized lending, and illegal online wagering portals) through official takedown channels.

## Strict Operational Boundaries

1. **Passive Collection Only**: Fetchers (including dual-profile `Desktop` vs `Mobile + Google Referer` cloaking checks and Certificate Transparency stream listeners) perform strictly read-only `HTTP GET` / public log reads on accessible web resources. The system never submits forms, authenticates into target sites, scans for vulnerabilities, or performs active exploitation/denial-of-service.
2. **Human-in-the-Loop & Institutional Safety**: The platform generates structured evidence packages (`PDF`, `CSV`, `JSON`) for review by human analysts and does not automate external portal submissions. For compromised institutional subpaths (`.go.id`, `.ac.id`, `.sch.id`, `.mil.id`, `.desa.id`, `.or.id`), it generates CSIRT cleanup notifications explicitly warning against root-domain blocking.
3. **SSRF & Evidence Isolation**: Outbound fetchers enforce private-IP/SSRF validation with IP pinning on every redirect hop. Captured HTML snapshots are served strictly as `text/plain` with `X-Content-Type-Options: nosniff` and SHA-256 integrity hashes.
4. **No Live Secrets or Collected Evidence in Git**: `.env`, `evidence/`, and generated evaluation artifacts are excluded via `.gitignore`.

## Reporting a Security Issue

If you discover a vulnerability in this codebase (such as an SSRF bypass, XSS in the evidence viewer, or authentication flaw), please open a private security advisory on GitHub or contact the maintainer before public disclosure.
