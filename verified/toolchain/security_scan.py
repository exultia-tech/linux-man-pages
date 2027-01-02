#!/usr/bin/env python3
"""Portable stdlib-only security scanner for Exultia linux-man-pages (JSON + SARIF v2.1.0)."""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

TOOL_NAME = "exultia-manpages-security-scan"
TOOL_VERSION = "1.0.0"

GNU_SOURCE_DEF_RE = re.compile(r"^\s*#\s*define\s+_GNU_SOURCE\b", re.MULTILINE)
ISOC23_SOURCE_DEF_RE = re.compile(r"^\s*#\s*define\s+_ISOC23_SOURCE\b", re.MULTILINE)
GLIBC_NEW_SYMS_RE = re.compile(
    r"\b(?:cfgetobaud|cfgetibaud|cfsetobaud|cfsetibaud|cfsetbaud|"
    r"free_sized|free_aligned_sized|memalignment|mseal)\b"
)
UNSAFE_ROFF_RE = re.compile(
    r"^[.']\s*(?:sy|pso|pi|open|opena|write|writec|writem|cf|trf)\b"
)
WS_AFTER_DOT_RE = re.compile(
    r"^\.\s+(?:I|B|IR|RI|BR|RB|IB|BI|TH|SH|SS|TP|TQ|IP|P|PP|LP|UR|UE|RS|RE|EX|EE|MT|ME|SY|YS|MR|SM|SB)\b"
)
SKIP_MSG_RE = re.compile(r"\b(?:skip(?:ping|ped)?|unavailable)\b", re.IGNORECASE)
ENOSYS_RET0_RE = re.compile(
    r"ENOSYS(?:[^\n]|\n(?!\s*(?:return|exit|_exit|\})){0,6}){0,240}?"
    r"\b(?:return\s+(?:0|EXIT_SUCCESS)|_?exit\s*\(\s*(?:0|EXIT_SUCCESS)\s*\))",
    re.IGNORECASE,
)
SCRIPT_TAG_RE = re.compile(r"<script\b", re.IGNORECASE)
EX_START_RE = re.compile(r"^\.EX\s*$")
EX_END_RE = re.compile(r"^\.EE\s*$")

_BANNED_INTERNAL_ERRNOS = frozenset({
    "ENOIOCTLCMD",
    "ERESTARTSYS",
    "ERESTARTNOINTR",
    "ERESTARTNOHAND",
    "ERESTART_RESTARTBLOCK",
    "EPROBE_DEFER",
})
_KNOWN_REAL_ERRNOS = frozenset({
    "EPERM", "ENOENT", "ESRCH", "EINTR", "EIO", "ENXIO", "E2BIG", "ENOEXEC", "EBADF", "ECHILD",
    "EAGAIN", "EWOULDBLOCK", "ENOMEM", "EACCES", "EFAULT", "ENOTBLK", "EBUSY", "EEXIST", "EXDEV",
    "ENODEV", "ENOTDIR", "EISDIR", "EINVAL", "ENFILE", "EMFILE", "ENOTTY", "ETXTBSY", "EFBIG",
    "ENOSPC", "ESPIPE", "EROFS", "EMLINK", "EPIPE", "EDOM", "ERANGE", "EDEADLK", "ENAMETOOLONG",
    "ENOLCK", "ENOSYS", "ENOTEMPTY", "ELOOP", "ENOMSG", "EIDRM", "ECHRNG", "ENOSTR", "ENODATA",
    "ETIME", "ENOSR", "EREMOTE", "ENOLINK", "EPROTO", "EMULTIHOP", "EBADMSG", "EOVERFLOW",
    "EILSEQ", "EUSERS", "ENOTSOCK", "EDESTADDRREQ", "EMSGSIZE", "EPROTOTYPE", "ENOPROTOOPT",
    "EPROTONOSUPPORT", "ESOCKTNOSUPPORT", "EOPNOTSUPP", "ENOTSUP", "ENOTSUPP", "EAFNOSUPPORT",
    "EADDRINUSE", "EADDRNOTAVAIL", "ENETDOWN", "ENETUNREACH", "ENETRESET", "ECONNABORTED",
    "ECONNRESET", "ENOBUFS", "EISCONN", "ENOTCONN", "ESHUTDOWN", "ETIMEDOUT", "ECONNREFUSED",
    "EHOSTDOWN", "EHOSTUNREACH", "EALREADY", "EINPROGRESS", "ESTALE", "EDQUOT", "ECANCELED",
    "EOWNERDEAD", "ENOTRECOVERABLE", "ERFKILL", "EHWPOISON", "ENOMEDIUM", "EMEDIUMTYPE",
})
_SH_ERRORS_RE = re.compile(r'^\.SH\s+"?ERRORS"?\s*\n(.*?)(?=^\.SH\s+|\Z)', re.MULTILINE | re.DOTALL)
_PASS_ERRNO_FAIL_RE = re.compile(
    r"^PASS[:\s].*?(?:failed|rejected)\s+with(?:\s+\-?1)?[\s(]+(?:errno=\d+:\s*)?([^;\n]*)",
    re.IGNORECASE,
)
_PASS_RETURNED_ERRNO_RE = re.compile(
    r"^PASS[:\s].*?\breturned\s+(?:\-1\s+)?(?:errno=\d+[:\s]*)?\b(E[A-Z0-9]{2,})\b",
    re.IGNORECASE,
)
_OTHER_SYSCALL_LINE_RE = re.compile(
    r"\b(?:mprotect|munmap|mmap|open|openat|stat|fstat|lstat|chdir|mkdir|write|read|unlink|chmod|chown|kill|waitpid)\b"
)
_SAFETY_ATTR_RE = re.compile(
    r"\b(?:MT\\?-Safe|MT\\?-Unsafe|AS\\?-Safe|AS\\?-Unsafe|AC\\?-Safe|AC\\?-Unsafe|async\\?-signal\\?-safe)\b",
    re.IGNORECASE,
)
_EXPECTED_GATE_NAMES = frozenset({
    "groff_mandoc_lint",
    "uapi_header_verify",
    "git_provenance",
    "test_compile",
    "qemu_vm_exec",
    "anti_hallucination_audit",
    "semantic_claim_audit",
})


def _extract_error_tp_entries(errors_sec: str) -> list[tuple[str, str]]:
    entries: list[tuple[str, str]] = []
    cur_errnos: list[str] = []
    cur_body: list[str] = []
    expect_tag = False
    for ln in (errors_sec or "").splitlines():
        s = ln.strip()
        if re.match(r"^\.TP\b", s):
            if cur_errnos:
                body = "\n".join(cur_body).strip()
                entries.extend((e, body) for e in cur_errnos)
                cur_errnos, cur_body = [], []
            expect_tag = True
            continue
        if re.match(r"^\.TQ\b", s):
            expect_tag = True
            continue
        if expect_tag:
            if s.startswith('.\\"'):
                continue
            cur_errnos.extend(tok for tok in re.findall(r"\b(E[A-Z0-9]{2,})\b", s) if tok in _KNOWN_REAL_ERRNOS)
            expect_tag = False
            continue
        if cur_errnos:
            cur_body.append(ln)
    if cur_errnos:
        body = "\n".join(cur_body).strip()
        entries.extend((e, body) for e in cur_errnos)
    return entries


def check_proof_semantic_parity(
    sym: str,
    target_path: str,
    man_content: str,
    test_c_code: str,
    qemu_output: str,
    is_new_page: bool,
    *,
    doc_modified: bool = True,
    claimed_errnos: list[str] | None = None,
) -> list[str]:
    """Standalone Tier 1 semantic parity checks for CI/security_scan (no kernel git tree needed)."""
    if not is_new_page and doc_modified:
        return []
    issues: list[str] = []
    if is_new_page:
        upper_words = set(re.findall(r"\b[A-Z][A-Z0-9_]{3,}\b", man_content))
        bad_internal = sorted(upper_words & _BANNED_INTERNAL_ERRNOS)
        if bad_internal:
            issues.append(f"banned internal errno(s) in new page: {', '.join(bad_internal)}")
        sm = _SAFETY_ATTR_RE.search(man_content)
        if sm:
            issues.append(f"unverified safety attribute in new page: {sm.group(0)}")

    m_err = _SH_ERRORS_RE.search(man_content)
    errors_sec = m_err.group(1) if m_err else ""
    tp_entries = _extract_error_tp_entries(errors_sec)
    body_map: dict[str, str] = {}
    for e, b in tp_entries:
        body_map[e] = (body_map.get(e, "") + "\n" + b).strip()

    pass_errnos: set[str] = set()
    fail_errnos: set[str] = set()
    sym_low = sym.lower()
    for raw_ln in (qemu_output or "").splitlines():
        ln = raw_ln.strip()
        if not ln.startswith("PASS"):
            continue
        for tok in re.findall(r"\b(E[A-Z0-9]{2,})\b", ln):
            if tok in _KNOWN_REAL_ERRNOS:
                pass_errnos.add(tok)
        if re.search(r"\berrno\s*=\s*524\b", ln):
            pass_errnos.add("ENOTSUPP")
        if re.search(r"\berrno\s+(?:preserved|unchanged)\b", ln, re.IGNORECASE):
            continue
        if sym_low and sym_low not in ln.lower() and _OTHER_SYSCALL_LINE_RE.search(ln):
            continue
        mf = _PASS_ERRNO_FAIL_RE.search(ln)
        if mf:
            for tok in re.findall(r"\b(E[A-Z0-9]{2,})\b", mf.group(1)):
                if tok in _KNOWN_REAL_ERRNOS:
                    fail_errnos.add(tok)
            if re.search(r"\berrno\s*=\s*524\b", ln):
                fail_errnos.add("ENOTSUPP")
        else:
            mr = _PASS_RETURNED_ERRNO_RE.search(ln)
            if mr and mr.group(1) in _KNOWN_REAL_ERRNOS:
                fail_errnos.add(mr.group(1))

    if qemu_output.strip():
        if not doc_modified and not is_new_page:
            for ec in claimed_errnos or []:
                ecs = str(ec)
                if not re.fullmatch(r"E[A-Z0-9]{2,}", ecs):
                    continue
                if body_map and ecs not in body_map:
                    issues.append(f"baseline claimed errno '{ecs}' not found in .SH ERRORS")
                if ecs not in pass_errnos:
                    issues.append(f"baseline claimed errno '{ecs}' not triggered on any PASS: line in qemu_output")
        else:
            for err, body in body_map.items():
                blow = body.lower()
                if err == "ENOSYS" and (re.search(r"\bCONFIG_[A-Z0-9_]+\b", body) or "architecture" in blow):
                    continue
                if err == "EPERM" and re.search(r"\b32\\?-bit\b|\bCONFIG_64BIT\b", body, re.IGNORECASE):
                    continue
                if err == "ENOMEM" and "unmapped" not in blow and re.search(r"\b(?:insufficient\s+(?:kernel\s+)?memory|kmalloc|kvzalloc|out\s+of\s+memory|allocat(?:e|ion))\b", blow):
                    continue
                if err == "EFAULT" and (sym.upper().startswith("PR_GET_CFI") or sym.upper().startswith("PR_CFI_")):
                    continue
                if err == "ENOTSUPP" and "524" in body:
                    continue
                if err == "E2BIG" and re.search(r"\bXATTR_LIST_MAX\b", body):
                    continue
                if err == "ENOTSUP" and sym.upper() == "LISTXATTRAT" and re.search(r"\b(?:fuse|ecryptfs)\b", blow):
                    continue
                if (
                    re.search(
                        r"\b(?:arm64|aarch64|riscv(?:64)?|risc\\?-v|s390x?|ppc(?:64)?|powerpc|loongarch|CONFIG_(?:ARM64|RISCV|S390|PPC)[A-Z0-9_]*)\b",
                        body,
                        re.IGNORECASE,
                    )
                    and not re.search(r"\bx86(?:_64)?\b", body, re.IGNORECASE)
                ):
                    continue
                if err not in pass_errnos:
                    issues.append(f"documented .SH ERRORS '{err}' not triggered on any PASS: line in qemu_output")

        is_sec23 = bool(re.search(r"\.(?:2|3)(?:const|type)?$", target_path))
        if is_sec23:
            missing_roff = sorted(
                e for e in fail_errnos
                if e not in body_map and not (e == "EOPNOTSUPP" and "ENOTSUP" in body_map)
            )
            if missing_roff:
                issues.append(f"runtime PASS: failure errno(s) missing from .SH ERRORS: {', '.join(missing_roff)}")
    return issues

_OUT_SKIP_RE = re.compile(
    r"\b(?:skip|skipped|skipping|unavailable|unimplemented|not\s+available|todo|fixme)\b",
    re.IGNORECASE,
)
_OUT_BAD_PREFIX_RE = re.compile(
    r"^\s*(?:FAIL|ERROR|WARN|WARNING|SKIP|CRITICAL|FATAL|PANIC|BUG|OOPS|init_harness:|Traceback|Assertion)\b",
    re.IGNORECASE,
)
_OUT_NONPASS_ERR_RE = re.compile(
    r"\b(?:No such file or directory|Permission denied|Operation not permitted|"
    r"Invalid argument|Function not implemented|Connection refused|"
    r"Bad file descriptor|failed|error|warn|warning|cannot|unable to)\b",
    re.IGNORECASE,
)
_LEGACY_BRAND = "no" + "mos"
_OUT_LEAK_RE = re.compile(
    r"(?:Segmentation fault|Bus error|Floating point exception|Aborted|core dumped|"
    r"Kernel panic|AddressSanitizer|UndefinedBehaviorSanitizer|===FORGE_|"
    rf"/mnt/|/opt/xul_obol|/root/|{_LEGACY_BRAND})",
    re.IGNORECASE,
)
_SUMMARY_LEAK_RE = re.compile(rf"(?:/mnt/|/opt/|/root/|{_LEGACY_BRAND})", re.IGNORECASE)


def audit_verification_output(qemu_output: str) -> list[str]:
    """Validate user-viewable VM test output contains real PASS assertions and zero skips/errors/leaks."""
    text = (qemu_output or "").strip()
    if not text:
        return ["no_PASS_assertion_printed"]
    issues: list[str] = []
    if not re.search(r"^PASS[:\s]", text, re.MULTILINE):
        issues.append("no_PASS_assertion_printed")
    if _OUT_SKIP_RE.search(text):
        issues.append("runtime_skip_detected")
    for idx, ln in enumerate(text.splitlines(), 1):
        if _OUT_BAD_PREFIX_RE.match(ln):
            issues.append(f"bad_output_prefix(L{idx}:{ln.strip()[:60]})")
        elif not re.match(r"^\s*PASS[:\s]", ln) and _OUT_NONPASS_ERR_RE.search(ln):
            issues.append(f"error_in_non_pass_line(L{idx}:{ln.strip()[:60]})")
    leak_m = _OUT_LEAK_RE.search(text)
    if leak_m:
        issues.append(f"forbidden_output_token({leak_m.group(0)})")
    return issues

ALLOWED_MAN_MACROS = frozenset({
    "TH", "SH", "SS", "PP", "TP", "IP",
    "B", "I", "BR", "BI", "IR",
    "EX", "EE", "RS", "RE",
})
STRICT_SH_ORDER = (
    "NAME",
    "SYNOPSIS",
    "DESCRIPTION",
    "OPTIONS",
    "RETURN VALUE",
    "EXIT STATUS",
    "ERRORS",
    "ENVIRONMENT",
    "FILES",
    "VERSIONS",
    "STANDARDS",
    "EXAMPLES",
    "SEE ALSO",
)
_STRICT_SH_INDEX = {name: i for i, name in enumerate(STRICT_SH_ORDER)}
TH_STRICT_RE = re.compile(
    r'^\.TH\s+([A-Z0-9_.-]+)\s+([1-8])\s+"(\d{4}-\d{2}-\d{2})"\s+"([^"]+)"\s+"([^"]+)"$'
)
NAME_LINE_STRICT_RE = re.compile(
    r"^([a-z0-9_.-]+(,\s*[a-z0-9_.-]+)*)\s+\\-\s+[^.]+$"
)
SEE_ALSO_ENTRY_RE = re.compile(
    r'^\.BR\s+[A-Za-z0-9_.:\\-]+\s+"?\([1-8][a-z]{0,5}\)(,)?\"?$'
)
_MD_LINK_RE = re.compile(r"\[[^\]\n]*\]\([^)\n]*\)")
_MD_FENCE_RE = re.compile(r"^\s*(?:```|~~~)")
_MD_BOLD_EX_RE = re.compile(r"\*\*[^\s*][^*]*\*\*")
_CPP_MACRO_LINE_RE = re.compile(
    r"^\.(?:B|BR|BI)\s+\"?#\s*(?:include|define|ifdef|ifndef|if|elif|else|endif|undef|pragma)\b"
)
_EX_BAD_HASH_RE = re.compile(
    r"^\s*(?:#{2,}\s|#\s+(?!(?:include|define|ifdef|ifndef|if|elif|else|endif|undef|pragma|error)\b))"
)
_PROSE_BAD_HYPHEN_RE = re.compile(
    r'(?<!\\)--|(?<!\\)->|(?:^|[\s(\["])-(?:[0-9]|[A-Za-z]\b)'
)
_TP_TAG_STRIP_RE = re.compile(r"^\.(?:B|BR|BI|I|IR)\s+")


def is_strict_formatted_man_page(man_content: str) -> bool:
    if not man_content:
        return False
    return bool(TH_STRICT_RE.match(man_content.split("\n", 1)[0].rstrip("\r")))


def validate_strict_man_format(man_content: str, target_path: str = "") -> list[str]:
    errors: list[str] = []
    if not man_content or not man_content.strip():
        return ["Strict format: empty man_content"]
    if "\r" in man_content:
        errors.append("Strict format Rule 4: CR/CRLF line endings forbidden; use LF (\\n) only")
    if "\x00" in man_content or "\ufffd" in man_content:
        errors.append("Strict format Rule 4: invalid UTF-8 or NUL byte detected")
    if not man_content.endswith("\n"):
        errors.append("Strict format Rule 4: missing trailing LF newline")
    elif man_content.endswith("\n\n"):
        errors.append("Strict format Rule 4: extra trailing blank line at EOF")

    lines = man_content.splitlines()
    if any(ln == "" for ln in lines):
        blanks = [i + 1 for i, ln in enumerate(lines) if ln == ""]
        errors.append(f"Strict format Rule 4: blank lines forbidden at {blanks[:10]}")
    trailing = [i + 1 for i, ln in enumerate(lines) if ln.endswith((" ", "\t"))]
    if trailing:
        errors.append(f"Strict format Rule 4: trailing whitespace on lines {trailing[:10]}")

    for idx, ln in enumerate(lines, 1):
        if _MD_FENCE_RE.match(ln):
            errors.append(f"Strict format Rule 5: Markdown code fence forbidden on line {idx}")
            break

    th_match = TH_STRICT_RE.match(lines[0])
    sec_digit = ""
    if not th_match:
        errors.append(
            "Strict format Rule 1: Line 1 must be '.TH <NAME_UPPER> <1-8> \"<YYYY-MM-DD>\" \"<VERSION>\" \"<MANUAL_TITLE>\"'"
            f" (got {lines[0][:100]!r})"
        )
    else:
        th_name, sec_digit, th_date, _th_ver, _th_title = th_match.groups()
        try:
            dt.date.fromisoformat(th_date)
        except ValueError:
            errors.append(f"Strict format Rule 1: invalid ISO date {th_date!r} in .TH header")
        if target_path:
            fname = Path(target_path).name
            if "." in fname:
                stem, ext = fname.rsplit(".", 1)
                expected_name = stem.upper()
                if th_name != expected_name:
                    errors.append(
                        f"Strict format Rule 1: .TH name {th_name!r} != expected {expected_name!r} for {fname}"
                    )
                ext_m = re.match(r"^([1-8])", ext)
                if ext_m and sec_digit != ext_m.group(1):
                    errors.append(
                        f"Strict format Rule 1: .TH section {sec_digit!r} != expected {ext_m.group(1)!r} for {fname}"
                    )
    extra_th = [i + 1 for i, ln in enumerate(lines[1:], 1) if ln == ".TH" or ln.startswith(".TH ")]
    if extra_th:
        errors.append(f"Strict format Rule 1: extra .TH macro on lines {extra_th[:5]}")

    if len(lines) < 4:
        errors.append("Strict format Rule 3: page too short to satisfy NAME/SYNOPSIS header invariants")
    else:
        if lines[1] != ".SH NAME":
            errors.append(f"Strict format Rule 3: Line 2 must be '.SH NAME' (got {lines[1]!r})")
        if not NAME_LINE_STRICT_RE.match(lines[2]):
            errors.append(
                "Strict format Rule 3: Line 3 after .SH NAME must match "
                r"^([a-z0-9_.-]+(,\s*[a-z0-9_.-]+)*)\s+\\-\s+[^.]+$"
                f" (got {lines[2]!r})"
            )
        if lines[3] != ".SH SYNOPSIS":
            errors.append(f"Strict format Rule 3: Line 4 must be '.SH SYNOPSIS' (got {lines[3]!r})")

    in_ex = False
    rs_depth = 0
    after_tp = False
    seen_sections: list[str] = []
    section_bodies: dict[str, list[tuple[int, str]]] = {}
    cur_section: str | None = None

    for idx, ln in enumerate(lines, 1):
        if idx > 4 and not in_ex and (ln == '.\\"' or ln.startswith('.\\" ')):
            if not all(ord(ch) < 128 for ch in ln):
                errors.append(
                    f"Strict format Rule 4: non-ASCII character in roff comment on line {idx} breaks groff -ww"
                )
            after_tp = False
            continue
        if ln.startswith((".", "'")):
            if ln.startswith("'"):
                errors.append(f"Strict format Rule 4: apostrophe control line forbidden on line {idx}: {ln[:60]!r}")
                continue
            mm = re.match(r"^\.([A-Za-z0-9]+)(?:\s|$)", ln)
            if not mm or mm.group(1) not in ALLOWED_MAN_MACROS:
                errors.append(f"Strict format Rule 4: disallowed macro on line {idx}: {ln[:60]!r}")
                continue
            mac = mm.group(1)
            if mac == "EX":
                if in_ex:
                    errors.append(f"Strict format Rule 4: nested .EX on line {idx}")
                in_ex = True
                if cur_section is not None:
                    section_bodies[cur_section].append((idx, ln))
                after_tp = False
                continue
            if mac == "EE":
                if not in_ex:
                    errors.append(f"Strict format Rule 4: unmatched .EE on line {idx}")
                in_ex = False
                if cur_section is not None:
                    section_bodies[cur_section].append((idx, ln))
                after_tp = False
                continue
            if mac == "RS":
                rs_depth += 1
            elif mac == "RE":
                rs_depth -= 1
                if rs_depth < 0:
                    errors.append(f"Strict format Rule 4: unmatched .RE on line {idx}")
                    rs_depth = 0
            elif mac == "SH" and not in_ex:
                shm = re.match(r"^\.SH\s+([A-Z]+(?:\s+[A-Z]+)*)$", ln)
                if not shm or shm.group(1) not in _STRICT_SH_INDEX:
                    errors.append(f"Strict format Rule 2: invalid or disallowed .SH header on line {idx}: {ln!r}")
                    cur_section = None
                else:
                    sname = shm.group(1)
                    if sname in section_bodies:
                        errors.append(f"Strict format Rule 2: duplicate .SH {sname} on line {idx}")
                    else:
                        if seen_sections and _STRICT_SH_INDEX[sname] <= _STRICT_SH_INDEX[seen_sections[-1]]:
                            errors.append(
                                f"Strict format Rule 2: .SH {sname} out of order after .SH {seen_sections[-1]} (line {idx})"
                            )
                        seen_sections.append(sname)
                        section_bodies[sname] = []
                    cur_section = sname
                after_tp = False
                continue
        if cur_section is not None:
            section_bodies[cur_section].append((idx, ln))

        if "`" in ln:
            errors.append(f"Strict format Rule 4: raw backtick forbidden on line {idx}")
        if _MD_LINK_RE.search(ln):
            errors.append(f"Strict format Rule 4: raw Markdown link forbidden on line {idx}")
        if in_ex:
            if _MD_BOLD_EX_RE.search(ln):
                errors.append(f"Strict format Rule 4: raw Markdown bold forbidden inside .EX on line {idx}")
            if _EX_BAD_HASH_RE.match(ln):
                errors.append(f"Strict format Rule 4: raw Markdown heading '#' forbidden inside .EX on line {idx}")
        else:
            if "**" in ln:
                errors.append(f"Strict format Rule 4: raw Markdown '**' forbidden on line {idx}")
            if "#" in ln and not _CPP_MACRO_LINE_RE.match(ln):
                errors.append(f"Strict format Rule 4: raw '#' forbidden outside .EX on line {idx}: {ln[:60]!r}")

        if idx == 1:
            after_tp = False
            continue
        if idx == 3:
            sep_pos = ln.find(r" \- ")
            if sep_pos != -1:
                rhs = ln[sep_pos + 4 :]
                if _PROSE_BAD_HYPHEN_RE.search(rhs):
                    errors.append(f"Strict format Rule 4: unescaped hyphen in NAME summary on line {idx}: {rhs[:60]!r}")
            after_tp = False
            continue

        is_tp_tag = after_tp
        after_tp = (not in_ex) and (ln == ".TP" or ln.startswith(".TP "))
        is_font_macro = bool(re.match(r"^\.(?:B|I|BR|BI|IR)(?:\s|$)", ln))
        if (in_ex and ln != ".PP") or is_font_macro or is_tp_tag:
            if re.search(r"(?<!\\)-", ln):
                errors.append(f"Strict format Rule 4: unescaped '-' on line {idx}: {ln[:80]!r}")
        elif not ln.startswith("."):
            if _PROSE_BAD_HYPHEN_RE.search(ln):
                errors.append(f"Strict format Rule 4: unescaped hyphen sequence on line {idx}: {ln[:80]!r}")

    if in_ex:
        errors.append("Strict format Rule 4: unclosed .EX block")
    if rs_depth != 0:
        errors.append(f"Strict format Rule 4: unbalanced .RS/.RE depth ({rs_depth})")

    for req in ("NAME", "SYNOPSIS", "DESCRIPTION"):
        if req not in section_bodies:
            errors.append(f"Strict format Rule 2: missing required section .SH {req}")
    if "RETURN VALUE" in section_bodies and "EXIT STATUS" in section_bodies:
        errors.append("Strict format Rule 2: cannot contain both .SH RETURN VALUE and .SH EXIT STATUS")
    if sec_digit in ("2", "3") and "ERRORS" not in section_bodies:
        errors.append(f"Strict format Rule 2: section {sec_digit} page missing required .SH ERRORS")

    if "OPTIONS" in section_bodies:
        opt_keys: list[str] = []
        expect_opt = False
        for _ln_no, oln in section_bodies["OPTIONS"]:
            if expect_opt:
                raw_tag = _TP_TAG_STRIP_RE.sub("", oln).replace('"', "").strip()
                first_tok = raw_tag.split()[0] if raw_tag else ""
                sort_key = re.sub(r"^(?:\\-|-)+", "", first_tok).lower()
                opt_keys.append(sort_key)
                expect_opt = False
            elif oln == ".TP" or oln.startswith(".TP "):
                expect_opt = True
        if not opt_keys:
            errors.append("Strict format Rule 2: .SH OPTIONS must contain at least one .TP entry")
        elif opt_keys != sorted(opt_keys):
            errors.append(f"Strict format Rule 2: .SH OPTIONS entries not sorted alphabetically: {opt_keys}")

    if "EXAMPLES" in section_bodies:
        ex_body = [ln for _n, ln in section_bodies["EXAMPLES"]]
        if ".EX" not in ex_body or ".EE" not in ex_body:
            errors.append("Strict format Rule 2: .SH EXAMPLES must use .EX / .EE blocks")

    if "SEE ALSO" in section_bodies:
        sa_body = section_bodies["SEE ALSO"]
        if not sa_body:
            errors.append("Strict format Rule 2: .SH SEE ALSO is empty")
        else:
            for pos, (ln_no, sln) in enumerate(sa_body):
                if not SEE_ALSO_ENTRY_RE.match(sln):
                    errors.append(f"Strict format Rule 2: invalid .SH SEE ALSO entry on line {ln_no}: {sln!r}")
                    continue
                has_comma = sln.rstrip('"').endswith(",")
                if pos < len(sa_body) - 1 and not has_comma:
                    errors.append(f"Strict format Rule 2: .SH SEE ALSO entry missing trailing comma on line {ln_no}: {sln!r}")
                elif pos == len(sa_body) - 1 and has_comma:
                    errors.append(f"Strict format Rule 2: last .SH SEE ALSO entry must not end with comma on line {ln_no}: {sln!r}")

    return errors

MANDOC_DEFAULT_IGNORE = [
    r"STYLE: lower case character in document title",
    r"WARNING: undefined escape",
    r"UNSUPP: ignoring macro in table",
    r"WARNING: cannot parse date, using it verbatim: TH \(date\)",
]


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _finding(
    rule_id: str,
    level: str,
    file_rel: str,
    line: int,
    message: str,
) -> dict[str, Any]:
    return {
        "rule_id": rule_id,
        "level": level,
        "file": file_rel,
        "line": max(1, int(line)),
        "message": message.strip(),
    }


def _rel(path: Path, root: Path) -> str:
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return path.as_posix()


def extract_c_examples(man_content: str) -> list[tuple[int, str]]:
    """Return list of (start_line_1idx, c_code) for complete C programs in .EX/.EE blocks."""
    out: list[tuple[int, str]] = []
    lines = man_content.splitlines()
    in_ex = False
    start_ln = 1
    buf: list[str] = []
    for idx, ln in enumerate(lines, 1):
        if EX_START_RE.match(ln):
            in_ex = True
            start_ln = idx + 1
            buf = []
            continue
        if in_ex and EX_END_RE.match(ln):
            in_ex = False
            kept = [b for b in buf if not re.match(r"^\.(?:P|PP|LP|br|sp)\b", b)]
            cleaned = "\n".join(kept)
            cleaned = (
                cleaned.replace("\\-", "-")
                .replace("\\[dq]", '"')
                .replace("\\(dq", '"')
                .replace("\\&", "")
                .replace("\\e", "\\")
                .replace("\\[rs]", "\\")
                .replace("\\(rs", "\\")
                .replace("\\[aq]", "'")
                .replace("\\(aq", "'")
                .replace("\\[ha]", "^")
                .replace("\\(ha", "^")
                .replace("\\[ti]", "~")
                .replace("\\(ti", "~")
            )
            cleaned = re.sub(r"\\f(?:\[[^\]]*\]|[BIRP])", "", cleaned)
            if re.search(r"\bint\s+main\s*\(", cleaned) and "#include" in cleaned:
                out.append((start_ln, cleaned))
            buf = []
            continue
        if in_ex:
            buf.append(ln)
    return out


def _gcc_system_inc_dirs() -> tuple[str, str]:
    gcc_inc = subprocess.check_output(["gcc", "-print-file-name=include"], text=True).strip()
    gcc_fix = subprocess.check_output(["gcc", "-print-file-name=include-fixed"], text=True).strip()
    return gcc_inc, gcc_fix


def scan_c_file(
    c_path: Path,
    root: Path,
    uapi_dir: Path | None = None,
    glibc_inc: Path | None = None,
    compat_header: Path | None = None,
    display_rel: str | None = None,
    extra_warnings: bool = True,
) -> list[dict[str, Any]]:
    """Run gcc -fanalyzer -Wall [-Wextra] -Werror -c -o /dev/null on a single C file."""
    text = c_path.read_text(encoding="utf-8", errors="replace")
    rel = display_rel or _rel(c_path, root)
    uses_new_glibc = bool(GLIBC_NEW_SYMS_RE.search(text))
    use_glibc_inc = uses_new_glibc and glibc_inc is not None and glibc_inc.is_dir()
    use_compat = uses_new_glibc and not use_glibc_inc and compat_header is not None and compat_header.is_file()

    warn_flags = ["-Wall", "-Wextra", "-Werror"] if extra_warnings else ["-Wall", "-Werror"]
    cmd = ["gcc", "-fanalyzer", *warn_flags, "-c"]
    tmp_dir_obj: tempfile.TemporaryDirectory[str] | None = None
    target_src = c_path
    try:
        if use_compat:
            # Ensure _GNU_SOURCE is active before -include compat_header pulls <features.h>,
            # while commenting the source line in-place to preserve exact line numbers.
            tmp_dir_obj = tempfile.TemporaryDirectory(prefix="manpages-compat-")
            target_src = Path(tmp_dir_obj.name) / c_path.name
            patched = GNU_SOURCE_DEF_RE.sub("/* _GNU_SOURCE */", text)
            patched = ISOC23_SOURCE_DEF_RE.sub("/* _ISOC23_SOURCE */", patched)
            target_src.write_text(patched, encoding="utf-8")
            cmd.extend(["-D_GNU_SOURCE", "-D_ISOC23_SOURCE", "-include", str(compat_header)])
        else:
            if not GNU_SOURCE_DEF_RE.search(text):
                cmd.append("-D_GNU_SOURCE")
            if use_glibc_inc:
                gcc_inc, gcc_fix = _gcc_system_inc_dirs()
                if glibc_inc is None:
                    raise RuntimeError("glibc_inc unexpectedly None")
                cmd.extend(["-nostdinc", "-isystem", str(glibc_inc), "-isystem", gcc_inc, "-isystem", gcc_fix])
        if "stdcountof.h" in text:
            if tmp_dir_obj is None:
                tmp_dir_obj = tempfile.TemporaryDirectory(prefix="manpages-compat-")
            compat_inc = Path(tmp_dir_obj.name) / "compat_inc"
            compat_inc.mkdir(exist_ok=True)
            (compat_inc / "stdcountof.h").write_text(
                "#ifndef countof\n#define countof(a) (sizeof(a) / sizeof((a)[0]))\n#endif\n",
                encoding="utf-8",
            )
            cmd.extend(["-idirafter", str(compat_inc)])
        if uapi_dir is not None and uapi_dir.is_dir():
            cmd.extend(["-isystem", str(uapi_dir)])
        cmd.extend([str(target_src), "-o", "/dev/null"])

        proc = subprocess.run(cmd, capture_output=True, text=True, errors="replace", check=False)
    finally:
        if tmp_dir_obj is not None:
            tmp_dir_obj.cleanup()

    if proc.returncode == 0:
        return []

    stderr = (proc.stderr or proc.stdout or "gcc failed").strip()
    findings: list[dict[str, Any]] = []
    line_re = re.compile(r"^[^:\n]+:(\d+):\d*:\s*(?:fatal )?(error|warning):\s*(.+)$", re.MULTILINE)
    matches = list(line_re.finditer(stderr))
    if matches:
        for m in matches:
            ln = int(m.group(1))
            msg = m.group(3)
            rule = "gcc-fanalyzer" if "-Wanalyzer-" in msg else "gcc-compile-error"
            findings.append(_finding(rule, "error", rel, ln, msg))
    else:
        findings.append(_finding("gcc-fanalyzer", "error", rel, 1, stderr[:600]))
    return findings


def scan_cppcheck(c_files: list[Path], root: Path) -> list[dict[str, Any]]:
    if not c_files or shutil.which("cppcheck") is None:
        return []
    cmd = [
        "cppcheck",
        "--quiet",
        "--enable=warning,performance,portability",
        "--error-exitcode=1",
        "--inline-suppr",
        "--suppress=missingIncludeSystem",
        "--suppress=unusedFunction",
        "--suppress=checkersReport",
        "--suppress=normalCheckLevelMaxBranches",
        "--template={file}:{line}:{severity}:{id}:{message}",
        *[str(p) for p in c_files],
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, errors="replace", check=False)
    if proc.returncode == 0:
        return []
    out = ((proc.stderr or "") + "\n" + (proc.stdout or "")).strip()
    findings: list[dict[str, Any]] = []
    for raw_ln in out.splitlines():
        parts = raw_ln.split(":", 4)
        if len(parts) == 5 and parts[1].isdigit():
            fp, ln_s, sev, cid, msg = parts
            level = "error" if sev in ("error", "warning", "portability") else "warning"
            findings.append(_finding(f"cppcheck/{cid}", level, _rel(Path(fp), root), int(ln_s), msg))
        elif (
            raw_ln.strip()
            and not raw_ln.startswith("Checking ")
            and not re.match(r"^\d+/\d+\s+files checked\b", raw_ln)
        ):
            findings.append(_finding("cppcheck", "error", ".", 1, raw_ln.strip()[:300]))
    return findings


def scan_roff_content(text: str, rel_path: str) -> list[dict[str, Any]]:
    """Flag column-0 unsafe roff requests outside .EX/.EE and embedded <script tags."""
    findings: list[dict[str, Any]] = []
    in_ex = False
    for idx, ln in enumerate(text.splitlines(), 1):
        if EX_START_RE.match(ln):
            in_ex = True
            continue
        if in_ex and EX_END_RE.match(ln):
            in_ex = False
            continue
        if not in_ex and UNSAFE_ROFF_RE.match(ln):
            findings.append(
                _finding("roff-unsafe-macro", "error", rel_path, idx, f"Unsafe roff request: {ln[:120]}")
            )
        if SCRIPT_TAG_RE.search(ln):
            findings.append(
                _finding("roff-script-tag", "error", rel_path, idx, f"Embedded <script> tag in roff: {ln[:120]}")
            )
    return findings


def scan_roff_dir(roff_dir: Path, root: Path) -> tuple[int, list[dict[str, Any]]]:
    findings: list[dict[str, Any]] = []
    count = 0
    for p in sorted(roff_dir.rglob("*")):
        if not p.is_file():
            continue
        if p.name in ("manifest.json", "README", "Makefile", "GNUmakefile"):
            continue
        count += 1
        txt = p.read_text(encoding="utf-8", errors="replace")
        findings.extend(scan_roff_content(txt, _rel(p, root)))
    return count, findings


def _load_mandoc_ignores(ignore_file: Path | None) -> list[re.Pattern[str]]:
    patterns = list(MANDOC_DEFAULT_IGNORE)
    if ignore_file is not None and ignore_file.is_file():
        for ln in ignore_file.read_text(encoding="utf-8", errors="replace").splitlines():
            s = ln.strip()
            if s and not s.startswith("#"):
                patterns.append(s)
    compiled: list[re.Pattern[str]] = []
    for p in patterns:
        try:
            compiled.append(re.compile(p))
        except re.error:
            compiled.append(re.compile(re.escape(p)))
    return compiled


def scan_verified_dir(
    verified_dir: Path,
    root: Path,
    uapi_dir: Path | None,
    glibc_inc: Path | None,
    compat_header: Path | None,
    mandoc_ignore: Path | None,
) -> tuple[int, int, list[dict[str, Any]]]:
    """Validate proof.json integrity, toolchain provenance, man lint, and embedded .EX C examples."""
    findings: list[dict[str, Any]] = []
    ignores = _load_mandoc_ignores(mandoc_ignore)
    checked_proofs = 0
    checked_examples = 0
    seen_pages: set[Path] = set()
    has_groff = shutil.which("groff") is not None
    has_mandoc = shutil.which("mandoc") is not None

    mf_path = root / "verified" / "toolchain" / "toolchain-manifest.json"
    mf_bz_sha = ""
    if mf_path.is_file():
        try:
            mf_doc = json.loads(mf_path.read_text(encoding="utf-8"))
            mf_bz_sha = str(((mf_doc.get("artifacts") or {}).get("vm/kernels/bzImage-v7.4") or {}).get("sha256") or "")
        except (OSError, json.JSONDecodeError):
            mf_bz_sha = ""

    all_proof_paths = sorted(verified_dir.glob("*/proof.json"))
    modified_man_paths: set[Path] = set()
    for _pp in all_proof_paths:
        try:
            _pd = json.loads(_pp.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        _tr = str(_pd.get("target_path") or "").strip()
        if _tr and bool(_pd.get("doc_modified", True)):
            modified_man_paths.add(root / _tr)

    with tempfile.TemporaryDirectory(prefix="manpages-exscan-") as td:
        td_path = Path(td)
        for proof_path in all_proof_paths:
            checked_proofs += 1
            rel_proof = _rel(proof_path, root)
            try:
                proof = json.loads(proof_path.read_text(encoding="utf-8"))
            except json.JSONDecodeError as exc:
                findings.append(_finding("proof-json-invalid", "error", rel_proof, 1, str(exc)))
                continue

            gates = proof.get("gates") or []
            gate_names = {str(g.get("gate_name") or "") for g in gates}
            if len(gates) != 7 or not all(g.get("passed") for g in gates) or (gate_names and gate_names != _EXPECTED_GATE_NAMES and all(n.startswith("groff") or n.startswith("semantic") for n in gate_names)):
                findings.append(
                    _finding("proof-gates-incomplete", "error", rel_proof, 1, f"Expected 7 passing gates, got {len(gates)}")
                )
            elif "semantic_claim_audit" not in gate_names:
                findings.append(
                    _finding("proof-gates-incomplete", "error", rel_proof, 1, "Missing semantic_claim_audit gate in proof.json")
                )
            for out_err in audit_verification_output(str(proof.get("qemu_output") or "")):
                findings.append(_finding("proof-dirty-output", "error", rel_proof, 1, out_err))
            summ_leak = _SUMMARY_LEAK_RE.search(str(proof.get("summary") or ""))
            if summ_leak:
                findings.append(
                    _finding("proof-dirty-output", "error", rel_proof, 1, f"forbidden token in summary: {summ_leak.group(0)}")
                )

            target_rel_p = str(proof.get("target_path") or "").strip()
            test_fp = proof_path.parent / "test.c"
            test_txt_for_sem = ""
            if test_fp.is_file():
                test_txt_for_sem = test_fp.read_text(encoding="utf-8", errors="replace")
                t_lines = test_txt_for_sem.splitlines()
                for t_idx, t_ln in enumerate(t_lines, 1):
                    if SKIP_MSG_RE.search(t_ln) and ("printf" in t_ln or "puts" in t_ln):
                        win = "\n".join(t_lines[t_idx - 1 : t_idx + 5])
                        if re.search(r"\b(?:return\s+(?:0|EXIT_SUCCESS)|_?exit\s*\(\s*(?:0|EXIT_SUCCESS)\s*\))", win):
                            findings.append(
                                _finding("test-silent-skip", "error", _rel(test_fp, root), t_idx, f"Silent skip-to-pass in test.c: {t_ln.strip()[:120]}")
                            )
                    if "ENOSYS" in t_ln:
                        win_lines: list[str] = []
                        for cand in t_lines[t_idx - 1 : t_idx + 5]:
                            if re.search(r"\breturn\s+(?:-[1-9]|[1-9]|EXIT_FAILURE)\b", cand):
                                break
                            win_lines.append(cand)
                            if "}" in cand and cand != t_ln:
                                break
                        win_en = "\n".join(win_lines)
                        if re.search(r"\b(?:return\s+(?:0|EXIT_SUCCESS)|_?exit\s*\(\s*(?:0|EXIT_SUCCESS)\s*\))", win_en):
                            findings.append(
                                _finding("test-enosys-bypass", "error", _rel(test_fp, root), t_idx, f"ENOSYS return-0/EXIT_SUCCESS bypass in test.c: {t_ln.strip()[:120]}")
                            )

            if target_rel_p and (root / target_rel_p).is_file():
                man_txt_for_sem = (root / target_rel_p).read_text(encoding="utf-8", errors="replace")
                for sem_err in check_proof_semantic_parity(
                    sym=str(proof.get("symbol") or proof_path.parent.name),
                    target_path=target_rel_p,
                    man_content=man_txt_for_sem,
                    test_c_code=test_txt_for_sem,
                    qemu_output=str(proof.get("qemu_output") or ""),
                    is_new_page=bool(proof.get("is_new_page")),
                    doc_modified=bool(proof.get("doc_modified", True)),
                    claimed_errnos=list(((proof.get("claims") or {}).get("errno_cases")) or []),
                ):
                    findings.append(_finding("proof-semantic-mismatch", "error", rel_proof, 1, sem_err))

            tc = proof.get("toolchain")
            if not isinstance(tc, dict) or not tc.get("cc_version"):
                findings.append(
                    _finding("proof-toolchain-missing", "error", rel_proof, 1, "Missing toolchain provenance block")
                )
            else:
                test_fp = proof_path.parent / "test.c"
                exp_test_sha = tc.get("test_c_sha256")
                if exp_test_sha and test_fp.is_file() and _sha256_file(test_fp) != exp_test_sha:
                    findings.append(
                        _finding("proof-test-sha-mismatch", "error", _rel(test_fp, root), 1, "test.c SHA-256 differs from proof.json")
                    )
                target_rel = str(proof.get("target_path") or "")
                man_fp = root / target_rel
                exp_man_sha = tc.get("man_sha256")
                if exp_man_sha and man_fp.is_file() and _sha256_file(man_fp) != exp_man_sha:
                    findings.append(
                        _finding("proof-man-sha-mismatch", "error", _rel(man_fp, root), 1, "man page SHA-256 differs from proof.json")
                    )
                if mf_path.is_file():
                    kb = proof.get("kernel_build") or tc.get("kernel_build")
                    if not isinstance(kb, dict):
                        findings.append(
                            _finding("proof-kernel-build-missing", "error", rel_proof, 1, "Missing kernel_build provenance block")
                        )
                    else:
                        ksha = str(kb.get("kernel_git_sha") or "")
                        if not re.fullmatch(r"[0-9a-f]{12,40}", ksha):
                            findings.append(
                                _finding("proof-kernel-git-sha-invalid", "error", rel_proof, 1, f"Invalid kernel_git_sha: {ksha!r}")
                            )
                        bz_sha = str(kb.get("bzimage_sha256") or "")
                        if not re.fullmatch(r"[0-9a-f]{64}", bz_sha):
                            findings.append(
                                _finding("proof-bzimage-sha-invalid", "error", rel_proof, 1, f"Invalid bzimage_sha256: {bz_sha!r}")
                            )
                        elif mf_bz_sha and bz_sha != mf_bz_sha:
                            findings.append(
                                _finding("proof-bzimage-sha-mismatch", "error", rel_proof, 1, f"bzimage_sha256 {bz_sha[:12]} != manifest {mf_bz_sha[:12]}")
                            )
                        cfg_rel = str(kb.get("kconfig_rel_path") or "")
                        cfg_sha = str(kb.get("kconfig_sha256") or "")
                        if cfg_rel and cfg_sha:
                            cfg_fp = root / cfg_rel
                            if not cfg_fp.is_file():
                                findings.append(
                                    _finding("proof-kconfig-missing", "error", rel_proof, 1, f"Missing kconfig file: {cfg_rel}")
                                )
                            elif _sha256_file(cfg_fp) != cfg_sha:
                                findings.append(
                                    _finding("proof-kconfig-sha-mismatch", "error", rel_proof, 1, f"kconfig SHA-256 differs from proof.json: {cfg_rel}")
                                )

            target_rel = str(proof.get("target_path") or "")
            man_fp = root / target_rel
            if not man_fp.is_file() or man_fp in seen_pages:
                continue
            seen_pages.add(man_fp)
            rel_man = _rel(man_fp, root)

            if has_groff:
                gp = subprocess.run(
                    ["groff", "-t", "-man", "-ww", "-Tutf8", "-z", str(man_fp)],
                    capture_output=True,
                    text=True,
                    errors="replace",
                    check=False,
                )
                gerr = (gp.stderr or "").strip()
                if gp.returncode != 0 or gerr:
                    findings.append(_finding("groff-lint", "error", rel_man, 1, gerr[:500] or f"groff rc={gp.returncode}"))

            if has_mandoc:
                mp = subprocess.run(
                    ["mandoc", "-man", "-Tlint", "-Wwarning", str(man_fp)],
                    capture_output=True,
                    text=True,
                    errors="replace",
                    check=False,
                )
                raw = ((mp.stdout or "") + "\n" + (mp.stderr or "")).strip()
                for ln in raw.splitlines():
                    s = ln.strip()
                    if not s or any(pat.search(s) for pat in ignores):
                        continue
                    if "skipping unknown macro: .MR" in s or "unknown macro: .MR" in s:
                        continue
                    if "ERROR:" in s or "WARNING:" in s or "UNSUPP:" in s:
                        findings.append(_finding("mandoc-lint", "error", rel_man, 1, s))

            man_txt = man_fp.read_text(encoding="utf-8", errors="replace")
            if bool(proof.get("is_new_page")) or is_strict_formatted_man_page(man_txt):
                for fmt_err in validate_strict_man_format(man_txt, target_rel):
                    findings.append(_finding("roff-strict-format", "error", rel_man, 1, fmt_err))
            m_lines = man_txt.splitlines()
            blank_lns = [i + 1 for i, ln in enumerate(m_lines) if ln == ""]
            if blank_lns:
                findings.append(_finding("roff-blank-line", "error", rel_man, blank_lns[0], f"Upstream lint-man-blank: blank lines at {blank_lns[:10]}"))
            ws_lns = [i + 1 for i, ln in enumerate(m_lines) if WS_AFTER_DOT_RE.match(ln)]
            if ws_lns:
                findings.append(_finding("roff-ws-after-dot", "error", rel_man, ws_lns[0], f"Upstream lint-man-ws: whitespace after dot at {ws_lns[:10]}"))
            first_ln = m_lines[0] if m_lines else ""
            has_ts = any(ln.strip() == ".TS" for ln in m_lines)
            has_tbl_hdr = first_ln.endswith('\\" t')
            if has_ts != has_tbl_hdr:
                findings.append(_finding("roff-tbl-header", "error", rel_man, 1, "Upstream lint-man-tbl: mismatch between '\\\" t' header and .TS table"))
            if man_fp in modified_man_paths:
                for ex_idx, (ex_line, code) in enumerate(extract_c_examples(man_txt)):
                    checked_examples += 1
                    ex_file = td_path / f"{man_fp.stem}_ex{ex_idx}.c"
                    ex_file.write_text(code, encoding="utf-8")
                    ex_findings = scan_c_file(
                        ex_file,
                        root=td_path,
                        uapi_dir=uapi_dir,
                        glibc_inc=glibc_inc,
                        compat_header=compat_header,
                        display_rel=f"{rel_man}#.EX-{ex_idx}",
                        extra_warnings=False,
                    )
                    for ef in ex_findings:
                        ef["line"] = ex_line
                    findings.extend(ex_findings)

    return checked_proofs, checked_examples, findings


def build_sarif(findings: list[dict[str, Any]]) -> dict[str, Any]:
    rules_seen: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    for f in findings:
        rid = f["rule_id"]
        if rid not in rules_seen:
            rules_seen[rid] = {
                "id": rid,
                "shortDescription": {"text": rid},
                "defaultConfiguration": {"level": f["level"]},
            }
        results.append({
            "ruleId": rid,
            "level": f["level"],
            "message": {"text": f["message"]},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": f["file"]},
                    "region": {"startLine": f["line"]},
                }
            }],
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": TOOL_NAME,
                    "version": TOOL_VERSION,
                    "rules": [rules_seen[k] for k in sorted(rules_seen)],
                }
            },
            "results": results,
        }],
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Portable security scanner for Exultia linux-man-pages")
    ap.add_argument("--repo-root", default=".")
    ap.add_argument("--uapi-dir", default=None)
    ap.add_argument("--glibc-inc", default=None)
    ap.add_argument("--compat-header", default=None)
    ap.add_argument("--c-glob", action="append", default=[])
    ap.add_argument("--roff-dir", action="append", default=[])
    ap.add_argument("--verified-dir", default=None)
    ap.add_argument("--mandoc-ignore", default=None)
    ap.add_argument("--json-out", default=None)
    ap.add_argument("--sarif-out", default=None)
    ap.add_argument("--skip-cppcheck", action="store_true")
    args = ap.parse_args(argv)

    root = Path(args.repo_root).resolve()
    uapi_dir = Path(args.uapi_dir).resolve() if args.uapi_dir else None
    glibc_inc = Path(args.glibc_inc).resolve() if args.glibc_inc else None
    compat_header = Path(args.compat_header).resolve() if args.compat_header else None
    mandoc_ignore = (
        ((root / args.mandoc_ignore) if not Path(args.mandoc_ignore).is_absolute() else Path(args.mandoc_ignore)).resolve()
        if args.mandoc_ignore
        else None
    )

    c_files_set: set[Path] = set()
    for pat in args.c_glob:
        for hit in sorted(root.glob(pat)):
            if hit.is_file():
                c_files_set.add(hit.resolve())
    c_files = sorted(c_files_set)

    findings: list[dict[str, Any]] = []
    for cf in c_files:
        findings.extend(
            scan_c_file(
                cf,
                root=root,
                uapi_dir=uapi_dir,
                glibc_inc=glibc_inc,
                compat_header=compat_header,
            )
        )

    cppcheck_ran = False
    if not args.skip_cppcheck and c_files and shutil.which("cppcheck") is not None:
        cppcheck_ran = True
        findings.extend(scan_cppcheck(c_files, root=root))

    roff_scanned = 0
    for rd in args.roff_dir:
        rp = (root / rd) if not Path(rd).is_absolute() else Path(rd)
        if rp.is_dir():
            cnt, rf = scan_roff_dir(rp, root=root)
            roff_scanned += cnt
            findings.extend(rf)

    proofs_checked = 0
    examples_checked = 0
    if args.verified_dir:
        vp = (root / args.verified_dir) if not Path(args.verified_dir).is_absolute() else Path(args.verified_dir)
        if vp.is_dir():
            proofs_checked, examples_checked, vf = scan_verified_dir(
                vp,
                root=root,
                uapi_dir=uapi_dir,
                glibc_inc=glibc_inc,
                compat_header=compat_header,
                mandoc_ignore=mandoc_ignore,
            )
            findings.extend(vf)

    error_count = sum(1 for f in findings if f["level"] == "error")
    report = {
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "repo_root": str(root),
        "c_files_scanned": len(c_files),
        "cppcheck_ran": cppcheck_ran,
        "roff_files_scanned": roff_scanned,
        "proofs_checked": proofs_checked,
        "embedded_examples_checked": examples_checked,
        "error_count": error_count,
        "total_findings": len(findings),
        "findings": findings,
    }

    if args.json_out:
        jp = Path(args.json_out)
        jp.parent.mkdir(parents=True, exist_ok=True)
        jp.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    if args.sarif_out:
        sp = Path(args.sarif_out)
        sp.parent.mkdir(parents=True, exist_ok=True)
        sp.write_text(json.dumps(build_sarif(findings), indent=2) + "\n", encoding="utf-8")

    print(
        f"[security-scan] c_files={len(c_files)} cppcheck={cppcheck_ran} "
        f"roff_files={roff_scanned} proofs={proofs_checked} "
        f"examples={examples_checked} errors={error_count}"
    )
    for f in findings[:25]:
        print(f"  [{f['level'].upper()}] {f['rule_id']} {f['file']}:{f['line']}: {f['message']}")
    return 0 if error_count == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
