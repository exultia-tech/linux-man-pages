# Exultia Linux man-pages Continuation Fork

This repository is an automated, test-verified continuation fork of Linux `man-pages`,
built and maintained by **man-pages-forge** (`exultia-tech/man-pages-forge`).

Unlike upstream's manual email-only workflow, every new or updated manual page added
on top of the upstream baseline is backed by:
- Exact Linux kernel commit SHA and release provenance (`git describe --contains`)
- Clean `groff -t -man -ww` and `mandoc -man -Tlint` validation
- Compile-time UAPI header verification against the target kernel headers
- Anti-hallucination constant / errno / `.EX`/`.EE` example audit
- A standalone static C test compiled with `-Wall -Wextra -Werror` and **executed inside a live KVM microVM on the target Linux kernel**

## Layout
- `man/**` — manual pages (drop-in compatible with `man-pages`)
- `forge-verified/<symbol>/test.c` — executable verification test
- `forge-verified/<symbol>/proof.json` — commit provenance, 6-gate verdicts, timings, and live QEMU execution log
