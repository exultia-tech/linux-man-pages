# Exultia Linux `man-pages`

[![CodeQL](https://github.com/exultia-tech/linux-man-pages/actions/workflows/codeql.yml/badge.svg)](https://github.com/exultia-tech/linux-man-pages/actions/workflows/codeql.yml)
[![Security Scan](https://github.com/exultia-tech/linux-man-pages/actions/workflows/security-scan.yml/badge.svg)](https://github.com/exultia-tech/linux-man-pages/actions/workflows/security-scan.yml)
[![Update Wiki](https://github.com/exultia-tech/linux-man-pages/actions/workflows/update-wiki.yml/badge.svg)](https://github.com/exultia-tech/linux-man-pages/actions/workflows/update-wiki.yml)

Public, test-verified continuation of Linux kernel and glibc manual pages maintained by **William S. Strika (`@wstrika`) — Exultia Technologies, PBC** (`info@exultia.tech`).

- **Wiki Catalog (browsable index of all current & historical pages):** https://github.com/exultia-tech/linux-man-pages/wiki
- **Live Portal (inline previews, chronology, direct `.deb`/`.tar.xz`):** https://obol.exultia.tech/man
- **Organization:** https://exultia.tech
- **Issues & PRs:** https://github.com/exultia-tech/linux-man-pages/issues
- **Security Policy:** [SECURITY.md](SECURITY.md)
- **Contributing & AI Policy:** [CONTRIBUTING](CONTRIBUTING) and [CONTRIBUTING.d/ai](CONTRIBUTING.d/ai)

## Verification Contract (6 Deterministic Gates)
Every new or updated manual page added by Exultia passes all 6 automated gates before merge:
1. `groff_mandoc_lint` — clean `groff -t -man -ww` and `mandoc -man -Tlint`
2. `uapi_header_verify` — compile-time probes against Linux `v7.4` UAPI / `glibc-2.44` headers
3. `git_provenance` — verified upstream commit hash and release tag
4. `test_compile` — standalone C test built with `-O2 -Wall -Wextra -Werror -fanalyzer`
5. `qemu_vm_exec` — executed inside a live KVM microVM (Linux `v7.4` kernel; dynamic `glibc-2.44` sysroot for glibc symbols)
6. `anti_hallucination_audit` — every added API constant, errno macro, and embedded `.EX/.EE` C example verified against headers and `gcc`

## Repository Layout
- `man/**` — current Linux & glibc manual pages (drop-in compatible with `man-pages`)
- `historical-archive/{kernel-tarballs,man-pages-git,linux-1.0}/` + `manifest.json` — deduplicated historical extracted manual pages archived for chronology, auditing, and security scanning
- `verified/<symbol>/test.c` — standalone executable C verification test
- `verified/<symbol>/proof.json` — upstream provenance, compiler/toolchain SHA-256 digests, 6-gate verdicts, timings, and live QEMU execution log
- `verified/matrix-probes/*.c` + `matrix-results.json` — cross-era 4-kernel KVM matrix C probes and recorded results
- `verified/toolchain/` — `toolchain-manifest.json`, kernel `.config` snapshots, `init_harness.c`, build scripts, `ci-glibc-2.44-compat.h`, and `security_scan.py`

## Security & Code Scanning
This public repository runs GitHub CodeQL (`c-cpp`, `python`, `actions`), native SARIF uploads (`gcc -fanalyzer`, `cppcheck`, roff unsafe-macro auditing, `proof.json` SHA-256 integrity, `groff`/`mandoc` lint), checksum-verified MIT `gitleaks`, Dependabot updates, Secret Scanning with Push Protection, and Private Vulnerability Reporting. See [SECURITY.md](SECURITY.md) for disclosure instructions.

## Historical Attribution
See [AUTHORS](AUTHORS) for the verbatim historical contributor list of upstream Linux `man-pages` (1993–2026, through `man-pages-6.21`), preserved as an archival record. Newly authored manual pages and `verified/` tests/probes are licensed under **`BSD-3-Clause`** (Copyright © 2026 William S. Strika / Exultia Technologies, PBC); inherited and updated upstream pages retain their per-file SPDX licenses in [LICENSES/](LICENSES/) with Exultia copyright attribution. See [COPYING](COPYING).
