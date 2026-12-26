# CVE Research


[![Self-Hosted Git](https://img.shields.io/badge/Self--Hosted-Gitea-green?style=flat-square\&logo=gitea\&logoColor=white)](https://git.w4nn4d13.tech/0x5t4l1n/CVE)


A collection of CVE disclosures and security patches by **Stalin S**.

- **Reported CVEs** — vulnerabilities discovered and reported by Stalin S.
- **Security Advisories** — advisories reported by Stalin S. that have no CVE ID (for example GHSA).
- **Patched** — security issues where Stalin S coordinated and applied the fix.

The tables below are generated automatically; see [docs/adding-reports.md](docs/adding-reports.md) for how to add an entry.

---

## Reported CVEs

CVEs that were discovered and reported by Stalin S.

<!-- AUTO-INDEX:REPORTED:START -->
| CVE | Description | Severity |
|-----|-------------|----------|
| [CVE-2026-150447](reported/CVE-2026-150447.md) | Denial of Service via Large Array Indices (parse-nested-form-data) | High |
| [CVE-2026-117425](reported/CVE-2026-117425.md) | Windows Path Traversal in `mkdocs serve` Live-Reload Server (MkDocs) | High (7.5) |
| [CVE-2026-59924](reported/CVE-2026-59924.md) | Arbitrary File Read via Path Traversal (Mistune) | Medium (5.9) |
| [CVE-2026-55062](reported/CVE-2026-55062.md) | uniget CLI Path Traversal via Hook Filename | Moderate |
| [CVE-2026-55061](reported/CVE-2026-55061.md) | uniget CLI Command Injection via EDITOR Environment Variable | Moderate |
| [CVE-2026-45152](reported/CVE-2026-45152.md) | uniget Command Injection via Unsafe `tool.Check` Execution | High |
| [CVE-2026-42290](reported/CVE-2026-42290.md) | protobufjs `pbts` Command Injection via Unsanitized File Paths | High |
| [CVE-2026-41039](reported/CVE-2026-41039.md) | Information Disclosure (Quantum Networks Router) | High (8.7) |
| [CVE-2026-41037](reported/CVE-2026-41037.md) | Missing Rate Limiting (Quantum Networks Router) | High (8.7) |
| [CVE-2026-30081](reported/CVE-2026-30081.md) | Quantum Networks QN-I-470 Cleartext Credential Transmission | Pending |
| [CVE-2026-29905](reported/CVE-2026-29905.md) | Kirby CMS Persistent DoS via Malformed Image Upload | Medium |
| [CVE-2026-19412](reported/CVE-2026-19412.md) | Hardcoded Credentials Vulnerability (CP Plus CP-XR-DE21-S Router) | High |
| [CVE-2026-9506](reported/CVE-2026-9506.md) | Path Traversal Vulnerability (Webkul Bagisto) | High (8.7) |
<!-- AUTO-INDEX:REPORTED:END -->

---

## Security Advisories

Public security advisories reported by Stalin S. that do not have a CVE ID (GHSA, vendor advisories, and similar).

<!-- AUTO-INDEX:ADVISORIES:START -->
| Advisory | Description | Severity |
|-----|-------------|----------|
| [GHSA-x55v-6j96-wqwx](advisories/GHSA-x55v-6j96-wqwx.md) | SumatraPDF Heap Out-of-Bounds Read in the Bundled HEIC/AVIF Decoder (`box_iter_next`) | Low |
| [GHSA-p5g3-j7jh-pm7r](advisories/GHSA-p5g3-j7jh-pm7r.md) | Rufus Denial of Service via Unbounded PE Offsets in `efi_image_parse()` and `FindResourceRva()` | Low (CVSS 3.3) |
<!-- AUTO-INDEX:ADVISORIES:END -->

---

## Patched

CVEs where Stalin S fixed the security issue.

<!-- AUTO-INDEX:PATCHED:START -->
| CVE | Description | Severity |
|-----|-------------|----------|
| [CVE-2026-48098](patches/CVE-2026-48098.md) | Unsafe Use of sudo and shell=True in NexTOR IP Changer | High |
| [CVE-2026-48097](patches/CVE-2026-48097.md) | PATH Injection Leading to Arbitrary Command Execution in NexTOR IP Changer | High |
| [CVE-2026-44720](patches/CVE-2026-44720.md) | Authentication Bypass via JWT Signature Verification Disabled (OpenLearnX) | Moderate |
| [CVE-2026-41900](patches/CVE-2026-41900.md) | RCE via Sandbox Escape (OpenLearnX) | High |
| [CVE-2026-41575](patches/CVE-2026-41575.md) | DOM-Based XSS (IP Reputation Checker) | Moderate |
| [CVE-2026-32138](patches/CVE-2026-32138.md) | API Key Exposure (Nexulean Website) | High |
<!-- AUTO-INDEX:PATCHED:END -->








