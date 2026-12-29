# Exultia Linux man-pages Continuation Fork

This repository is an automated, test-verified continuation fork of Linux `man-pages`,
built and maintained by **Exultia Nomos** (`exultia-tech/nomos`).

Unlike upstream's manual email-only workflow, every new or updated manual page added
on top of the upstream baseline is backed by:
- Exact Linux kernel or glibc commit/version provenance
- Clean `groff -t -man -ww` and `mandoc -man -Tlint` validation
- Compile-time UAPI / glibc-2.44 header verification
- Anti-hallucination constant / errno / `.EX`/`.EE` example audit
- A standalone C verification test compiled with `-Wall -Wextra -Werror -fanalyzer` and **executed inside a live KVM microVM** (Linux `v7.4` kernel, plus `glibc-2.44` dynamic runtime for glibc symbols)
- Automated private-repo GitHub Actions security scanning (`.github/workflows/security-scan.yml`) producing SARIF v2.1.0 & JSON artifacts

## Layout
- `man/**` — current Linux & glibc manual pages (drop-in compatible with `man-pages`)
- `historical-archive/{kernel-tarballs,man-pages-git,linux-1.0}/` + `manifest.json` — deduplicated historical extracted manual pages archived for auditing and security scanning
- `nomos-verified/<symbol>/test.c` — executable verification test
- `nomos-verified/<symbol>/proof.json` — provenance, compiler/toolchain digests, 6-gate verdicts, timings, and live QEMU execution log
- `nomos-verified/matrix-probes/*.c` + `matrix-results.json` — cross-era 4-kernel KVM matrix C probes and recorded results
- `nomos-verified/toolchain/` — `toolchain-manifest.json`, kernel `.config` snapshots, `init_harness.c`, build scripts, `ci-glibc-2.44-compat.h`, and `security_scan.py`
