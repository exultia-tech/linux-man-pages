# Exultia Linux man-pages Continuation

Maintained by **William S. Strika (`@wstrika`) — Exultia Technologies, PBC** (`info@exultia.tech`).
See [README.md](README.md) for the full project overview, live portal link (https://obol.exultia.tech/nomos), 6-gate KVM verification contract, repository layout, and security scanning details.

Every new or updated manual page added on top of the pre-fork upstream baseline (`man-pages-6.21`) is backed by:
- Exact Linux kernel or glibc commit/version provenance
- Clean `groff -t -man -ww` and `mandoc -man -Tlint` validation
- Compile-time UAPI / `glibc-2.44` header verification
- Anti-hallucination constant / errno / `.EX`/`.EE` example audit
- A standalone C verification test compiled with `-Wall -Wextra -Werror -fanalyzer` and **executed inside a live KVM microVM** (Linux `v7.4` kernel, plus `glibc-2.44` dynamic runtime for glibc symbols)
- Automated GitHub CodeQL (`c-cpp`, `python`, `actions`), SARIF v2.1.0 (`gcc -fanalyzer`, `cppcheck`, roff auditing, `proof.json` SHA-256 checks), MIT `gitleaks`, Dependabot, and Secret Scanning with Push Protection

Historical upstream contributors (1993–2026) are preserved verbatim in [AUTHORS](AUTHORS).
