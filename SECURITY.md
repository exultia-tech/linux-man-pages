# Security Policy & Coordinated Vulnerability Disclosure

## Reporting a Vulnerability

**Exultia Technologies, PBC** (maintainer: William S. Strika, `@wstrika`) welcomes responsible security research across this repository and its verification artifacts.

- **Preferred Channel (Private):** [GitHub Private Vulnerability Reporting](https://github.com/exultia-tech/linux-man-pages/security/advisories/new)
- **Email Contact:** `info@exultia.tech`
- **Portal:** https://obol.exultia.tech/man

Please include:
1. Affected file path(s) or commit SHA.
2. Clear reproduction steps or minimal proof-of-concept (e.g., roff macro, C test/probe, scanner script, or workflow issue).
3. Assessment of security impact.

We aim to acknowledge reports within **48 hours** and coordinate remediation before public disclosure.

## Active Automated Security Scanning

This repository is kept public specifically to enable continuous native GitHub security checks:
- **GitHub CodeQL** (`c-cpp`, `python`, `actions`) — `.github/workflows/codeql.yml`
- **Exultia Security Scan (SARIF v2.1.0)** — `.github/workflows/security-scan.yml` (`gcc -fanalyzer -Wall -Wextra -Werror`, `cppcheck`, column-0 unsafe roff macro auditing outside `.EX/.EE`, `proof.json` SHA-256 integrity checks, `groff`/`mandoc` lint, `shellcheck`, and checksum-verified MIT `gitleaks`)
- **Dependabot** alerts and automated weekly security updates (`.github/dependabot.yml`)
- **GitHub Secret Scanning** with Push Protection

## Scope

Security issues in documentation content, C verification tests/probes, toolchain scripts, historical archive ingestion, or CI workflows in `exultia-tech/linux-man-pages` are in scope. Vulnerabilities in the Linux kernel or glibc themselves should also be reported upstream to their respective security teams.
