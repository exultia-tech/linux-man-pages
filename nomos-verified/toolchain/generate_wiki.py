#!/usr/bin/env python3
"""Generate a deterministic, interlinked GitHub Wiki catalog for exultia-tech/linux-man-pages."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

SH_NAME_RE = re.compile(r"^\.SH\s+\"?NAME\"?\s*\n(.*?)(?=^\.SH\s|\Z)", re.MULTILINE | re.DOTALL)
SH_SYN_RE = re.compile(r"^\.SH\s+\"?SYNOPSIS\"?\s*\n(.*?)(?=^\.SH\s|\Z)", re.MULTILINE | re.DOTALL)
SH_DESC_RE = re.compile(r"^\.SH\s+\"?DESCRIPTION\"?\s*\n(.*?)(?=^\.SH\s|\Z)", re.MULTILINE | re.DOTALL)
SH_HIST_RE = re.compile(r"^\.SH\s+\"?HISTORY\"?\s*\n(.*?)(?=^\.SH\s|\Z)", re.MULTILINE | re.DOTALL)
SH_ERRORS_RE = re.compile(r"^\.SH\s+\"?ERRORS\"?\s*\n(.*?)(?=^\.SH\s|\Z)", re.MULTILINE | re.DOTALL)

NAME_DEP_RE = re.compile(r"\b(obsolete|deprecated|unimplemented)\b", re.IGNORECASE)
DESC_DEP_RE = re.compile(
    r"(?:this (?:system call|function|interface|driver|macro|command|utility) (?:is|was) "
    r"(?:obsolete|deprecated|removed|unimplemented)|"
    r"never use this function|"
    r"this system call is unimplemented|"
    r"became effectively obsolete|"
    r"officially deprecated|"
    r"removed outright in linux|"
    r"was removed in linux|"
    r"removed in linux \d|"
    r"is deprecated and has been provided only for compatibility|"
    r"this api is obsolete|"
    r"this function is obsolete|"
    r"is obsolete\.)",
    re.IGNORECASE,
)
HIST_REMOVED_RE = re.compile(r"(?:removed (?:outright )?in (?:linux|glibc)|officially deprecated|^obsolete)", re.IGNORECASE)
ERR_UNIMPL_RE = re.compile(r"\(this system call is unimplemented\)", re.IGNORECASE)

FONT_ESC_RE = re.compile(r"\\f(?:\(..|\w|\[[^\]]*\])")
ROFF_MACRO_RE = re.compile(r"^\.(?:BR|B|I|IR|IB|RB|RI|BI|PP|P|LP|br|sp)\s*", re.MULTILINE)
SKIP_FILES = {"README", "Makefile", "GNUmakefile"}


def md_cell(text: str) -> str:
    """Sanitize arbitrary text for safe placement inside a Markdown table cell."""
    s = str(text or "")
    s = s.replace("\r", " ").replace("\n", " ").replace("\t", " ")
    s = re.sub(r"\s+", " ", s).strip()
    s = s.replace("\\", "\\\\")
    s = s.replace("|", "\\|")
    s = s.replace("<", "&lt;").replace(">", "&gt;")
    return s


def md_code(text: str) -> str:
    """Wrap identifier/symbol text safely in inline Markdown code for table cells."""
    s = str(text or "").replace("\r", " ").replace("\n", " ").strip()
    s = s.replace("|", "\\|").replace("`", "'")
    return f"`{s}`" if s else ""


def extract_man_summary(roff: str) -> str:
    m = SH_NAME_RE.search(roff[:4000])
    if not m:
        return ""
    lines: list[str] = []
    for raw_ln in m.group(1).splitlines():
        s = raw_ln.strip()
        if not s or s.startswith(('.\\"', '\\"')):
            continue
        if s.startswith("."):
            s = ROFF_MACRO_RE.sub("", s)
            if s.startswith("."):
                continue
        s = FONT_ESC_RE.sub("", s)
        s = s.replace("\\-", "-").replace("\\&", "").replace("\\e", "\\")
        lines.append(s)
    joined = re.sub(r"\s+", " ", " ".join(lines)).strip()
    if " - " in joined:
        joined = joined.split(" - ", 1)[1].strip()
    return joined[:160]


def is_page_deprecated(name: str, sec: str, roff: str, target_rel: str = "") -> str:
    """Return deprecation reason for page-level deprecated/obsolete/unimplemented pages, else ''."""
    if name == "unimplemented" and sec == "2":
        return "unimplemented"
    if target_rel.endswith("man2/unimplemented.2") or target_rel == "unimplemented.2":
        return "unimplemented"

    head = roff[:8000]
    m_name = SH_NAME_RE.search(head)
    if m_name and NAME_DEP_RE.search(m_name.group(1)):
        return "obsolete"

    m_syn = SH_SYN_RE.search(head)
    if m_syn and "[[deprecated]]" in m_syn.group(1):
        syn = m_syn.group(1)
        for st in (name, f"_{name}"):
            if re.search(rf"\[\[deprecated\]\](?:[^\n]*|\n[^\n]*)\b{re.escape(st)}\b", syn):
                return "deprecated"
        sy_lines = [ln.strip() for ln in syn.splitlines() if ln.strip().startswith(".SY ")]
        if sy_lines and all("[[deprecated]]" in ln for ln in sy_lines):
            return "deprecated"

    m_desc = SH_DESC_RE.search(roff[:12000])
    if m_desc and DESC_DEP_RE.search(m_desc.group(1)[:650]):
        return "deprecated"

    m_err = SH_ERRORS_RE.search(roff)
    if m_err and ERR_UNIMPL_RE.search(m_err.group(1)[:400]):
        return "unimplemented"

    m_hist = SH_HIST_RE.search(roff)
    if m_hist:
        hist_head = "\n".join(
            ln.strip()
            for ln in m_hist.group(1).splitlines()[:8]
            if ln.strip() and not ln.strip().startswith((".", '\\"'))
        )
        if HIST_REMOVED_RE.search(hist_head):
            return "removed"
    return ""


def resolve_so_target(base_root: Path, content: str) -> tuple[str, str]:
    """Follow up to 3 levels of .so redirects relative to base_root."""
    cur_text = content
    cur_rel = ""
    for _ in range(3):
        stripped = cur_text.strip()
        if not stripped:
            break
        lines = stripped.splitlines()
        first = lines[0].strip()
        if not first.startswith(".so ") or len(lines) > 2:
            break
        target = first.split(None, 1)[1].strip()
        cand = base_root / target
        if not cand.is_file():
            return target, cur_text
        cur_rel = target
        cur_text = cand.read_text(encoding="utf-8", errors="replace")
    return cur_rel, cur_text


def _letter_key(name: str) -> str:
    if not name:
        return "0-9"
    ch = name[0].upper()
    return ch if "A" <= ch <= "Z" else "0-9"


def _anchor_slug(letter: str) -> str:
    return "0-9" if letter == "0-9" else letter.lower()


def _blob_url(repo_slug: str, branch: str, rel_path: str) -> str:
    return f"https://github.com/{repo_slug}/blob/{branch}/{rel_path}"


def _wiki_link(label: str, page_slug: str) -> str:
    return f"[{label}]({page_slug})"


def _load_current_pages(repo_root: Path) -> list[dict[str, Any]]:
    man_root = repo_root / "man"
    if not man_root.is_dir():
        return []

    raw_records: list[dict[str, Any]] = []
    summaries_by_rel: dict[str, str] = {}
    dep_by_rel: dict[str, str] = {}

    for sec_dir in sorted(man_root.iterdir()):
        if not sec_dir.is_dir() or not re.match(r"^man[0-9][a-z]*$", sec_dir.name):
            continue
        sec_num = sec_dir.name[3:]
        for f in sorted(sec_dir.iterdir()):
            if not f.is_file() or f.name in SKIP_FILES:
                continue
            rel = f"{sec_dir.name}/{f.name}"
            txt = f.read_text(encoding="utf-8", errors="replace")
            stripped = txt.strip()
            lines = stripped.splitlines()
            is_so = bool(lines) and lines[0].strip().startswith(".so ") and len(lines) <= 2
            stem = f.name.rsplit(".", 1)[0]
            if is_so:
                target_rel, resolved_txt = resolve_so_target(man_root, txt)
                raw_records.append({
                    "sec_dir": sec_dir.name,
                    "sec": sec_num,
                    "fname": f.name,
                    "name": stem,
                    "rel": rel,
                    "full_rel": f"man/{rel}",
                    "is_alias": True,
                    "target_rel": target_rel,
                    "roff": resolved_txt,
                })
            else:
                summaries_by_rel[rel] = extract_man_summary(txt)
                dep_by_rel[rel] = is_page_deprecated(stem, sec_num, txt)
                raw_records.append({
                    "sec_dir": sec_dir.name,
                    "sec": sec_num,
                    "fname": f.name,
                    "name": stem,
                    "rel": rel,
                    "full_rel": f"man/{rel}",
                    "is_alias": False,
                    "target_rel": "",
                    "roff": txt,
                })

    out: list[dict[str, Any]] = []
    for rec in raw_records:
        if rec["is_alias"]:
            tgt = rec["target_rel"]
            summ = summaries_by_rel.get(tgt, f"Alias -> {tgt}" if tgt else "")
            dep = dep_by_rel.get(tgt, "") or is_page_deprecated(rec["name"], rec["sec"], rec["roff"], tgt)
        else:
            summ = summaries_by_rel.get(rec["rel"], "")
            dep = dep_by_rel.get(rec["rel"], "")
        out.append({
            "sec_dir": rec["sec_dir"],
            "sec": rec["sec"],
            "fname": rec["fname"],
            "name": rec["name"],
            "rel": rec["rel"],
            "full_rel": rec["full_rel"],
            "is_alias": rec["is_alias"],
            "target_rel": rec["target_rel"],
            "summary": summ,
            "dep_reason": dep,
        })
    out.sort(key=lambda r: (r["name"].lower(), r["sec"], r["fname"]))
    return out


def _load_verified_proofs(repo_root: Path) -> list[dict[str, Any]]:
    vdir = repo_root / "nomos-verified"
    if not vdir.is_dir():
        return []
    proofs: list[dict[str, Any]] = []
    for p in sorted(vdir.glob("*/proof.json")):
        obj = json.loads(p.read_text(encoding="utf-8"))
        proofs.append(obj)
    proofs.sort(
        key=lambda d: (
            0 if d.get("priority") == "P0" else (1 if d.get("source") != "glibc_symbol" else 2),
            str(d.get("introduced_version") or ""),
            str(d.get("symbol") or "").lower(),
        )
    )
    return proofs


def _load_historical_entries(repo_root: Path) -> tuple[dict[str, int], list[dict[str, Any]]]:
    hroot = repo_root / "historical-archive"
    mf_path = hroot / "manifest.json"
    if not mf_path.is_file():
        return {}, []
    mf = json.loads(mf_path.read_text(encoding="utf-8"))
    buckets = dict(mf.get("buckets") or {})
    entries: list[dict[str, Any]] = []
    for raw in mf.get("entries") or []:
        bucket = str(raw.get("bucket") or "")
        sec = str(raw.get("sec") or "")
        fname = str(raw.get("fname") or "")
        rel_path = f"historical-archive/{bucket}/man{sec}/{fname}"
        fp = repo_root / rel_path
        summ = ""
        if raw.get("so_target"):
            summ = f"Alias -> {raw['so_target']}"
        elif fp.is_file():
            summ = extract_man_summary(fp.read_text(encoding="utf-8", errors="replace"))
        entries.append({
            "bucket": bucket,
            "norm": str(raw.get("norm") or f"man{sec}/{fname}"),
            "sec": sec,
            "fname": fname,
            "name": str(raw.get("name") or fname.rsplit(".", 1)[0]),
            "origin": str(raw.get("origin") or bucket),
            "deprecated": bool(raw.get("deprecated")),
            "dep_reason": str(raw.get("dep_reason") or ""),
            "so_target": str(raw.get("so_target") or ""),
            "summary": summ,
            "full_rel": rel_path,
        })
    entries.sort(key=lambda e: (e["name"].lower(), e["sec"], e["bucket"]))
    return buckets, entries


def _render_entry_table(
    entries: list[dict[str, Any]],
    repo_slug: str,
    branch: str,
    verified_by_path: dict[str, list[str]],
    title: str,
    intro: str,
    show_origin: bool = False,
) -> str:
    lines = [f"# {title}", "", intro, ""]
    if not entries:
        lines.append("_No entries in this category._")
        lines.append("")
        return "\n".join(lines)

    use_az = len(entries) > 80
    hdr = "| Page | Sec | Status | Summary | Source |" if not show_origin else "| Page | Sec | Origin | Status | Summary | Source |"
    sep = "| :--- | :--- | :--- | :--- | :--- |" if not show_origin else "| :--- | :--- | :--- | :--- | :--- | :--- |"

    def _row(e: dict[str, Any]) -> str:
        page_lbl = md_code(f"{e['name']}({e['sec']})")
        sec_lbl = md_cell(e["sec"])
        src_link = f"[source]({_blob_url(repo_slug, branch, e['full_rel'])})"
        vsyms = verified_by_path.get(e["full_rel"])
        status_parts: list[str] = []
        if vsyms:
            status_parts.append("verified")
        if e.get("is_alias") or e.get("so_target"):
            status_parts.append("alias")
        if e.get("dep_reason"):
            status_parts.append(e["dep_reason"])
        elif e.get("deprecated"):
            status_parts.append("deprecated")
        else:
            status_parts.append("active")
        status_lbl = md_cell(", ".join(status_parts))
        summ_lbl = md_cell(e.get("summary") or "")
        if show_origin:
            return f"| {page_lbl} | {sec_lbl} | {md_cell(e.get('origin') or '')} | {status_lbl} | {summ_lbl} | {src_link} |"
        return f"| {page_lbl} | {sec_lbl} | {status_lbl} | {summ_lbl} | {src_link} |"

    if use_az:
        groups: dict[str, list[dict[str, Any]]] = {}
        for e in entries:
            groups.setdefault(_letter_key(e["name"]), []).append(e)
        ordered_keys = sorted(groups.keys(), key=lambda k: ("0" if k == "0-9" else "1" + k))
        jump = " · ".join(f"[{k}](#{_anchor_slug(k)})" for k in ordered_keys)
        lines.extend([f"**Jump:** {jump}", ""])
        for k in ordered_keys:
            lines.extend([f"## {k}", "", hdr, sep])
            for e in groups[k]:
                lines.append(_row(e))
            lines.append("")
    else:
        lines.extend([hdr, sep])
        for e in entries:
            lines.append(_row(e))
        lines.append("")
    return "\n".join(lines)


def _render_verified_page(
    proofs: list[dict[str, Any]],
    repo_slug: str,
    branch: str,
    portal_url: str,
) -> str:
    lines = [
        "# Nomos Verified Pages",
        "",
        f"Every page below passed all **6 deterministic Exultia Nomos gates** (including live QEMU/KVM execution) and is browsable inline at {portal_url}.",
        "",
        f"**Total verified symbols:** `{len(proofs)}`",
        "",
    ]
    buckets = [
        ("P0 Linux Syscalls", [p for p in proofs if p.get("priority") == "P0"]),
        ("P1 Linux UAPI Flags & Ioctls", [p for p in proofs if p.get("priority") != "P0" and p.get("source") != "glibc_symbol"]),
        ("glibc 2.42–2.44 Symbols", [p for p in proofs if p.get("source") == "glibc_symbol"]),
    ]
    for heading, items in buckets:
        lines.extend([f"## {heading} ({len(items)})", ""])
        if not items:
            lines.extend(["_None yet._", ""])
            continue
        lines.extend([
            "| Symbol | Release | Target Page | KVM Time | Commit | Artifacts |",
            "| :--- | :--- | :--- | :--- | :--- | :--- |",
        ])
        for p in items:
            sym = str(p.get("symbol") or "")
            ver = md_cell(str(p.get("introduced_version") or "?"))
            tgt = str(p.get("target_path") or "")
            gates = {g.get("gate_name"): g for g in (p.get("gates") or [])}
            q_ms = (gates.get("qemu_vm_exec") or {}).get("duration_ms", 0)
            sha = str(p.get("introduced_commit") or "")
            if sha and p.get("source") == "glibc_symbol":
                c_cell = f"[`{sha[:12]}`](https://sourceware.org/git/?p=glibc.git;a=commit;h={sha})"
            elif sha:
                c_cell = f"[`{sha[:12]}`](https://git.kernel.org/torvalds/c/{sha[:12]})"
            else:
                c_cell = "—"
            links = [
                f"[man]({_blob_url(repo_slug, branch, tgt)})",
                f"[test.c]({_blob_url(repo_slug, branch, f'nomos-verified/{sym}/test.c')})",
                f"[proof.json]({_blob_url(repo_slug, branch, f'nomos-verified/{sym}/proof.json')})",
            ]
            lines.append(
                f"| {md_code(sym)} | {ver} | {md_code(tgt)} | `{q_ms} ms` | {c_cell} | {' · '.join(links)} |"
            )
        lines.append("")
    return "\n".join(lines)


def _render_matrix_page(repo_root: Path, repo_slug: str, branch: str) -> str:
    mp = repo_root / "nomos-verified" / "matrix-results.json"
    lines = [
        "# KVM Verification Matrix",
        "",
        "Empirical cross-era verification probes executed across **4 booted Linux kernels** inside live QEMU/KVM microVMs.",
        "",
    ]
    if not mp.is_file():
        lines.append("_Matrix results file (`nomos-verified/matrix-results.json`) not present._")
        return "\n".join(lines) + "\n"

    data = json.loads(mp.read_text(encoding="utf-8"))
    kernels = data.get("kernels") or []
    results = data.get("results") or {}
    header_cols = ["Showcase", "Feature", "Introduced", "Probe"] + [str(k.get("short_label") or k.get("id")) for k in kernels]
    lines.append("| " + " | ".join(header_cols) + " |")
    lines.append("| " + " | ".join([":---"] * len(header_cols)) + " |")

    for slug in sorted(results.keys()):
        res = results[slug]
        cells_by_id = {c.get("kernel_id"): c for c in (res.get("cells") or [])}
        probe_rel = f"nomos-verified/matrix-probes/{slug}_probe.c"
        row = [
            md_code(slug),
            md_cell(str(res.get("feature_label") or "")),
            md_cell(str(res.get("introduced_kernel") or "")),
            f"[`{slug}_probe.c`]({_blob_url(repo_slug, branch, probe_rel)})",
        ]
        for k in kernels:
            c = cells_by_id.get(k.get("id")) or {}
            st = str(c.get("feature_status") or "?")
            err = str(c.get("feature_errno") or "")
            if st == "PASS":
                row.append("PASS")
            elif err:
                row.append(md_cell(f"{st} ({err})"))
            else:
                row.append(md_cell(st))
        lines.append("| " + " | ".join(row) + " |")

    lines.extend(["", "## Probes & Raw Matrix Data", ""])
    lines.append(f"- Full results JSON: [`nomos-verified/matrix-results.json`]({_blob_url(repo_slug, branch, 'nomos-verified/matrix-results.json')})")
    for slug in sorted(results.keys()):
        res = results[slug]
        doc = str(res.get("verified_doc_page") or "")
        doc_note = f" — documented in [`{doc}`]({_blob_url(repo_slug, branch, doc)})" if doc else ""
        lines.append(
            f"- [`{slug}_probe.c`]({_blob_url(repo_slug, branch, f'nomos-verified/matrix-probes/{slug}_probe.c')}) (`{res.get('feature_label')}`){doc_note}"
        )
    lines.append("")
    return "\n".join(lines)


def _render_toolchain_page(repo_root: Path, repo_slug: str, branch: str) -> str:
    mf_path = repo_root / "nomos-verified" / "toolchain" / "toolchain-manifest.json"
    lines = [
        "# Toolchain & Security Scanning",
        "",
        f"Snapshot of the compiler, linker, QEMU, linter, kernel `.config`, and security scanning stack recorded in [`nomos-verified/toolchain/`]({_blob_url(repo_slug, branch, 'nomos-verified/toolchain')}).",
        "",
    ]
    if not mf_path.is_file():
        lines.append("_Toolchain manifest not present._")
        return "\n".join(lines) + "\n"

    mf = json.loads(mf_path.read_text(encoding="utf-8"))
    lines.extend([
        "## Toolchain Versions",
        "",
        "| Component | Version |",
        "| :--- | :--- |",
        f"| C Compiler (`cc`) | {md_cell(mf.get('cc_version', ''))} |",
        f"| Target Triplet | {md_code(mf.get('cc_target', ''))} |",
        f"| Linker (`ld`) | {md_cell(mf.get('ld_version', ''))} |",
        f"| Hypervisor (`qemu`) | {md_cell(mf.get('qemu_version', ''))} |",
        f"| `groff` | {md_cell(mf.get('groff_version', ''))} |",
        f"| `mandoc` | {md_cell(mf.get('mandoc_version', ''))} |",
        f"| `python3` | {md_cell(mf.get('python_version', ''))} |",
        f"| Linux UAPI Ref | {md_code(mf.get('uapi_ref', ''))} |",
        f"| glibc Sysroot Ref | {md_code(mf.get('glibc_ref', ''))} |",
        "",
        "## Recorded Artifact SHA-256 Digests",
        "",
        "| Artifact | Size (bytes) | SHA-256 |",
        "| :--- | ---: | :--- |",
    ])
    artifacts = mf.get("artifacts") or {}
    for key in sorted(artifacts.keys()):
        art = artifacts[key]
        lines.append(
            f"| {md_code(art.get('path') or key)} | `{art.get('size_bytes', 0)}` | {md_code(str(art.get('sha256') or ''))} |"
        )

    lines.extend([
        "",
        "## Automated Security Scanning",
        "",
        f"- **GitHub CodeQL** (`c-cpp`, `python`, `actions`): [`codeql.yml`]({_blob_url(repo_slug, branch, '.github/workflows/codeql.yml')})",
        f"- **Nomos Security Scan (SARIF v2.1.0)**: [`security-scan.yml`]({_blob_url(repo_slug, branch, '.github/workflows/security-scan.yml')}) — `gcc -fanalyzer -Wall -Wextra -Werror`, `cppcheck`, column-0 roff unsafe-macro auditing (excluding `.EX/.EE`), `proof.json` SHA-256 checks, `groff`/`mandoc` lint, `shellcheck`, and MIT `gitleaks`",
        f"- **Automated Wiki Catalog**: [`update-wiki.yml`]({_blob_url(repo_slug, branch, '.github/workflows/update-wiki.yml')})",
        f"- **Dependabot**: [`dependabot.yml`]({_blob_url(repo_slug, branch, '.github/dependabot.yml')})",
        f"- **Security Policy**: [`SECURITY.md`]({_blob_url(repo_slug, branch, 'SECURITY.md')})",
        "",
    ])
    return "\n".join(lines)


def _render_subsectioned_misc_page(
    entries: list[dict[str, Any]],
    repo_slug: str,
    branch: str,
    verified_by_path: dict[str, list[str]],
) -> str:
    lines = [
        "# Section 8 — Administration & Miscellaneous (0, 6, 8, 9)",
        "",
        "System administration commands (`man8`), header intro (`man0`), games (`man6`), and kernel routines (`man9`).",
        "",
    ]
    for sec, label in (("8", "Section 8 — System Administration"), ("0", "Section 0 — Header Files"), ("6", "Section 6 — Games"), ("9", "Section 9 — Kernel Routines")):
        subset = [e for e in entries if e["sec"] == sec]
        if not subset:
            continue
        lines.extend([
            f"## {label} ({len(subset)})",
            "",
            "| Page | Sec | Status | Summary | Source |",
            "| :--- | :--- | :--- | :--- | :--- |",
        ])
        for e in subset:
            status = "verified, " if verified_by_path.get(e["full_rel"]) else ""
            status += e["dep_reason"] if e["dep_reason"] else ("alias" if e["is_alias"] else "active")
            page_id = f"{e['name']}({e['sec']})"
            lines.append(
                f"| {md_code(page_id)} | {md_cell(e['sec'])} | {md_cell(status)} | {md_cell(e['summary'])} | [source]({_blob_url(repo_slug, branch, e['full_rel'])}) |"
            )
        lines.append("")
    return "\n".join(lines)


def generate_wiki(
    repo_root: Path,
    out_dir: Path,
    repo_slug: str = "exultia-tech/linux-man-pages",
    portal_url: str = "https://obol.exultia.tech/nomos",
    branch: str = "main",
) -> dict[str, Any]:
    """Generate all 24 deterministic GitHub Wiki Markdown files into out_dir."""
    out_dir.mkdir(parents=True, exist_ok=True)
    current = _load_current_pages(repo_root)
    proofs = _load_verified_proofs(repo_root)
    hist_buckets, hist_entries = _load_historical_entries(repo_root)

    verified_by_path: dict[str, list[str]] = {}
    for p in proofs:
        tgt = str(p.get("target_path") or "")
        sym = str(p.get("symbol") or "")
        if tgt and sym:
            verified_by_path.setdefault(tgt, []).append(sym)

    deprecated_current = [e for e in current if e["dep_reason"]]
    active_current = len(current) - len(deprecated_current)

    sec_pages: dict[str, tuple[str, str, list[dict[str, Any]]]] = {
        "Section-1-Commands": (
            "Section 1 — Commands",
            "User-space commands documented in `man/man1/`.",
            [e for e in current if e["sec_dir"] == "man1"],
        ),
        "Section-2-System-Calls": (
            "Section 2 — System Calls",
            "Linux kernel system calls documented in `man/man2/`.",
            [e for e in current if e["sec_dir"] == "man2"],
        ),
        "Section-2-Constants-and-Types": (
            "Section 2 — Constants & Types",
            "System call constants and types (`man/man2const/`, `man/man2type/`).",
            [e for e in current if e["sec_dir"] in ("man2const", "man2type")],
        ),
        "Section-3-Library-Functions-A-F": (
            "Section 3 — Library Functions (A–F)",
            "C library functions starting with A–F (or digits) in `man/man3/`.",
            [e for e in current if e["sec_dir"] == "man3" and (not e["name"] or e["name"][0].lower() <= "f")],
        ),
        "Section-3-Library-Functions-G-O": (
            "Section 3 — Library Functions (G–O)",
            "C library functions starting with G–O in `man/man3/`.",
            [e for e in current if e["sec_dir"] == "man3" and e["name"] and "g" <= e["name"][0].lower() <= "o"],
        ),
        "Section-3-Library-Functions-P-Z": (
            "Section 3 — Library Functions (P–Z)",
            "C library functions starting with P–Z in `man/man3/`.",
            [e for e in current if e["sec_dir"] == "man3" and e["name"] and e["name"][0].lower() >= "p"],
        ),
        "Section-3-Constants-Headers-and-Types": (
            "Section 3 — Attributes, Constants, Headers & Types",
            "Split section 3 reference pages (`man3attr`, `man3const`, `man3head`, `man3type`).",
            [e for e in current if e["sec_dir"] in ("man3attr", "man3const", "man3head", "man3type")],
        ),
        "Section-4-Special-Files": (
            "Section 4 — Special Files",
            "Device and special files documented in `man/man4/`.",
            [e for e in current if e["sec_dir"] == "man4"],
        ),
        "Section-5-File-Formats": (
            "Section 5 — File Formats & Conventions",
            "Configuration files and formats documented in `man/man5/`.",
            [e for e in current if e["sec_dir"] == "man5"],
        ),
        "Section-7-Conventions-and-Misc": (
            "Section 7 — Overviews, Conventions & Miscellaneous",
            "Subsystem overviews, namespaces, Landlock, sockets, and standards (`man/man7/`).",
            [e for e in current if e["sec_dir"] == "man7"],
        ),
    }

    misc_entries = [e for e in current if e["sec_dir"] in ("man0", "man6", "man8", "man9")]

    hist_removed_linux = [e for e in hist_entries if e["bucket"] == "man-pages-git" and not e["sec"].endswith("p")]
    hist_posix_am = [e for e in hist_entries if e["bucket"] == "man-pages-git" and e["sec"].endswith("p") and (not e["name"] or e["name"][0].lower() <= "m")]
    hist_posix_nz = [e for e in hist_entries if e["bucket"] == "man-pages-git" and e["sec"].endswith("p") and e["name"] and e["name"][0].lower() > "m"]
    hist_kernel_tb = [e for e in hist_entries if e["bucket"] == "kernel-tarballs"]
    hist_linux10 = [e for e in hist_entries if e["bucket"] == "linux-1.0"]

    pages: dict[str, str] = {}

    for slug, (title, intro, items) in sec_pages.items():
        pages[slug] = _render_entry_table(items, repo_slug, branch, verified_by_path, title, intro)

    pages["Section-8-Administration-and-Misc"] = _render_subsectioned_misc_page(
        misc_entries, repo_slug, branch, verified_by_path
    )
    pages["Deprecated-and-Obsolete-Pages"] = _render_entry_table(
        deprecated_current,
        repo_slug,
        branch,
        verified_by_path,
        "Deprecated & Obsolete Current Pages",
        "Current `man/` pages flagged by the 5-rule deterministic deprecation classifier (`unimplemented`, `obsolete`, `deprecated`, or `removed`).",
    )
    pages["Nomos-Verified-Pages"] = _render_verified_page(proofs, repo_slug, branch, portal_url)
    pages["KVM-Verification-Matrix"] = _render_matrix_page(repo_root, repo_slug, branch)
    pages["Toolchain-and-Security"] = _render_toolchain_page(repo_root, repo_slug, branch)

    pages["Historical-Removed-Linux-Pages"] = _render_entry_table(
        hist_removed_linux,
        repo_slug,
        branch,
        verified_by_path,
        "Historical — Removed Linux Pages (man-pages.git)",
        "Non-POSIX manual pages removed or renamed across `man-pages.git` history (1993–2026).",
        show_origin=True,
    )
    pages["Historical-POSIX-Pages-A-M"] = _render_entry_table(
        hist_posix_am,
        repo_slug,
        branch,
        verified_by_path,
        "Historical — POSIX Pages (A–M)",
        "Removed POSIX `0p`/`1p`/`3p` manual pages starting with A–M from `man-pages.git` history.",
        show_origin=True,
    )
    pages["Historical-POSIX-Pages-N-Z"] = _render_entry_table(
        hist_posix_nz,
        repo_slug,
        branch,
        verified_by_path,
        "Historical — POSIX Pages (N–Z)",
        "Removed POSIX `0p`/`1p`/`3p` manual pages starting with N–Z from `man-pages.git` history.",
        show_origin=True,
    )
    pages["Historical-Kernel-Tarballs"] = _render_entry_table(
        hist_kernel_tb,
        repo_slug,
        branch,
        verified_by_path,
        "Historical — Linux Kernel Tarball Pages",
        "Unique roff manual pages extracted from Obol Linux kernel source tarballs (`2.6.39.4`–`7.4`).",
        show_origin=True,
    )
    pages["Historical-Linux-1.0-1994"] = _render_entry_table(
        hist_linux10,
        repo_slug,
        branch,
        verified_by_path,
        "Historical — Linux 1.0 (1994)",
        "1994 manual pages extracted read-only from the Obol Linux 1.0 QEMU VM ext2 image.",
        show_origin=True,
    )

    pages["Historical-Archive"] = "\n".join([
        "# Historical Manual Pages Archive",
        "",
        f"Complete index of `{len(hist_entries)}` deduplicated historical manual pages archived under [`historical-archive/`]({_blob_url(repo_slug, branch, 'historical-archive')}).",
        "",
        "| Collection | Entries | Source |",
        "| :--- | ---: | :--- |",
        f"| {_wiki_link('Removed Linux Pages (1993–2026)', 'Historical-Removed-Linux-Pages')} | `{len(hist_removed_linux)}` | `man-pages.git` (`origin/prehistory` + tags) |",
        f"| {_wiki_link('POSIX Pages A–M', 'Historical-POSIX-Pages-A-M')} | `{len(hist_posix_am)}` | `man-pages.git` (`0p`/`1p`/`3p`) |",
        f"| {_wiki_link('POSIX Pages N–Z', 'Historical-POSIX-Pages-N-Z')} | `{len(hist_posix_nz)}` | `man-pages.git` (`0p`/`1p`/`3p`) |",
        f"| {_wiki_link('Linux Kernel Tarballs (2.6.39.4–7.4)', 'Historical-Kernel-Tarballs')} | `{len(hist_kernel_tb)}` | Obol kernel source archives |",
        f"| {_wiki_link('Linux 1.0 VM (1994)', 'Historical-Linux-1.0-1994')} | `{len(hist_linux10)}` | Obol Linux 1.0 QEMU image |",
        "",
        f"Machine-readable manifest: [`historical-archive/manifest.json`]({_blob_url(repo_slug, branch, 'historical-archive/manifest.json')}) (`buckets={hist_buckets}`).",
        "",
    ])

    total_catalog = len(current) + len(hist_entries)
    pages["Home"] = "\n".join([
        "# Exultia Linux `man-pages` Catalog",
        "",
        f"Automatically generated, browsable index of all current and historical Linux kernel & glibc manual pages in [`{repo_slug}`](https://github.com/{repo_slug}).",
        "",
        f"- **Interactive Inline Previews & Direct `.deb`/`.tar.xz`:** {portal_url}",
        "- **Maintainer:** William S. Strika (`@wstrika`) — Exultia Technologies, PBC (`info@exultia.tech`)",
        f"- **Historical Contributors:** [`AUTHORS`]({_blob_url(repo_slug, branch, 'AUTHORS')}) (1993–2026, preserved verbatim)",
        "",
        "## Catalog Summary",
        "",
        "| Metric | Count |",
        "| :--- | ---: |",
        f"| Total cataloged pages | `{total_catalog}` |",
        f"| Current `man/` pages | `{len(current)}` |",
        f"| Active current pages | `{active_current}` |",
        f"| Deprecated / obsolete current pages | `{len(deprecated_current)}` |",
        f"| Historical archived pages | `{len(hist_entries)}` |",
        f"| 6-gate Nomos verified symbols | `{len(proofs)}` |",
        "",
        "## Verification & Toolchain",
        "",
        f"- {_wiki_link('Nomos Verified Pages', 'Nomos-Verified-Pages')} (`{len(proofs)}` symbols with `test.c` & `proof.json`)",
        f"- {_wiki_link('KVM Verification Matrix', 'KVM-Verification-Matrix')} (4 kernels × 5 showcases)",
        f"- {_wiki_link('Toolchain & Security Scanning', 'Toolchain-and-Security')} (CodeQL, SARIF, digests)",
        "",
        "## Current Manual Page Sections (`man/`)",
        "",
        "| Wiki Page | Count |",
        "| :--- | ---: |",
        f"| {_wiki_link('Section 1 — Commands', 'Section-1-Commands')} | `{len(sec_pages['Section-1-Commands'][2])}` |",
        f"| {_wiki_link('Section 2 — System Calls', 'Section-2-System-Calls')} | `{len(sec_pages['Section-2-System-Calls'][2])}` |",
        f"| {_wiki_link('Section 2 — Constants & Types', 'Section-2-Constants-and-Types')} | `{len(sec_pages['Section-2-Constants-and-Types'][2])}` |",
        f"| {_wiki_link('Section 3 — Library Functions (A–F)', 'Section-3-Library-Functions-A-F')} | `{len(sec_pages['Section-3-Library-Functions-A-F'][2])}` |",
        f"| {_wiki_link('Section 3 — Library Functions (G–O)', 'Section-3-Library-Functions-G-O')} | `{len(sec_pages['Section-3-Library-Functions-G-O'][2])}` |",
        f"| {_wiki_link('Section 3 — Library Functions (P–Z)', 'Section-3-Library-Functions-P-Z')} | `{len(sec_pages['Section-3-Library-Functions-P-Z'][2])}` |",
        f"| {_wiki_link('Section 3 — Attributes, Constants, Headers & Types', 'Section-3-Constants-Headers-and-Types')} | `{len(sec_pages['Section-3-Constants-Headers-and-Types'][2])}` |",
        f"| {_wiki_link('Section 4 — Special Files', 'Section-4-Special-Files')} | `{len(sec_pages['Section-4-Special-Files'][2])}` |",
        f"| {_wiki_link('Section 5 — File Formats & Conventions', 'Section-5-File-Formats')} | `{len(sec_pages['Section-5-File-Formats'][2])}` |",
        f"| {_wiki_link('Section 7 — Overviews & Conventions', 'Section-7-Conventions-and-Misc')} | `{len(sec_pages['Section-7-Conventions-and-Misc'][2])}` |",
        f"| {_wiki_link('Section 8 — Administration & Misc (0, 6, 8, 9)', 'Section-8-Administration-and-Misc')} | `{len(misc_entries)}` |",
        f"| {_wiki_link('Deprecated & Obsolete Current Pages', 'Deprecated-and-Obsolete-Pages')} | `{len(deprecated_current)}` |",
        "",
        "## Historical Archive (`historical-archive/`)",
        "",
        f"- {_wiki_link('Historical Archive Overview', 'Historical-Archive')} (`{len(hist_entries)}` pages)",
        f"- {_wiki_link('Removed Linux Pages (1993–2026)', 'Historical-Removed-Linux-Pages')} (`{len(hist_removed_linux)}`)",
        f"- {_wiki_link('POSIX Pages A–M', 'Historical-POSIX-Pages-A-M')} (`{len(hist_posix_am)}`)",
        f"- {_wiki_link('POSIX Pages N–Z', 'Historical-POSIX-Pages-N-Z')} (`{len(hist_posix_nz)}`)",
        f"- {_wiki_link('Linux Kernel Tarballs', 'Historical-Kernel-Tarballs')} (`{len(hist_kernel_tb)}`)",
        f"- {_wiki_link('Linux 1.0 (1994)', 'Historical-Linux-1.0-1994')} (`{len(hist_linux10)}`)",
        "",
    ])

    pages["_Sidebar"] = "\n".join([
        "**Overview**",
        f"- {_wiki_link('Home', 'Home')}",
        f"- [Live Portal]({portal_url})",
        "",
        "**Verification**",
        f"- {_wiki_link('Nomos Verified Pages', 'Nomos-Verified-Pages')}",
        f"- {_wiki_link('KVM Matrix', 'KVM-Verification-Matrix')}",
        f"- {_wiki_link('Toolchain & Security', 'Toolchain-and-Security')}",
        "",
        "**Current Sections**",
        f"- {_wiki_link('1 — Commands', 'Section-1-Commands')}",
        f"- {_wiki_link('2 — System Calls', 'Section-2-System-Calls')}",
        f"- {_wiki_link('2 — Constants & Types', 'Section-2-Constants-and-Types')}",
        f"- {_wiki_link('3 — Functions (A–F)', 'Section-3-Library-Functions-A-F')}",
        f"- {_wiki_link('3 — Functions (G–O)', 'Section-3-Library-Functions-G-O')}",
        f"- {_wiki_link('3 — Functions (P–Z)', 'Section-3-Library-Functions-P-Z')}",
        f"- {_wiki_link('3 — Const/Head/Type', 'Section-3-Constants-Headers-and-Types')}",
        f"- {_wiki_link('4 — Special Files', 'Section-4-Special-Files')}",
        f"- {_wiki_link('5 — File Formats', 'Section-5-File-Formats')}",
        f"- {_wiki_link('7 — Conventions & Misc', 'Section-7-Conventions-and-Misc')}",
        f"- {_wiki_link('8 — Admin & Misc', 'Section-8-Administration-and-Misc')}",
        f"- {_wiki_link('Deprecated / Obsolete', 'Deprecated-and-Obsolete-Pages')}",
        "",
        "**Historical Archive**",
        f"- {_wiki_link('Archive Overview', 'Historical-Archive')}",
        f"- {_wiki_link('Removed Linux Pages', 'Historical-Removed-Linux-Pages')}",
        f"- {_wiki_link('POSIX (A–M)', 'Historical-POSIX-Pages-A-M')}",
        f"- {_wiki_link('POSIX (N–Z)', 'Historical-POSIX-Pages-N-Z')}",
        f"- {_wiki_link('Kernel Tarballs', 'Historical-Kernel-Tarballs')}",
        f"- {_wiki_link('Linux 1.0 (1994)', 'Historical-Linux-1.0-1994')}",
        "",
        "**Reference**",
        f"- [Repository](https://github.com/{repo_slug})",
        f"- [SECURITY.md]({_blob_url(repo_slug, branch, 'SECURITY.md')})",
        f"- [AUTHORS (historical)]({_blob_url(repo_slug, branch, 'AUTHORS')})",
        "",
    ])

    pages["_Footer"] = (
        "Maintained by **William S. Strika (`@wstrika`) — Exultia Technologies, PBC** · "
        f"Auto-cataloged by `nomos-verified/toolchain/generate_wiki.py` · [Obol /nomos]({portal_url})\n"
    )

    for slug, content in sorted(pages.items()):
        (out_dir / f"{slug}.md").write_text(content, encoding="utf-8")

    return {
        "pages_written": len(pages),
        "current_total": len(current),
        "historical_total": len(hist_entries),
        "verified_total": len(proofs),
        "deprecated_current": len(deprecated_current),
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Generate GitHub Wiki catalog for linux-man-pages")
    ap.add_argument("--repo-root", default=".")
    ap.add_argument("--out-dir", required=True)
    ap.add_argument("--repo-slug", default="exultia-tech/linux-man-pages")
    ap.add_argument("--portal-url", default="https://obol.exultia.tech/nomos")
    ap.add_argument("--branch", default="main")
    args = ap.parse_args(argv)

    summary = generate_wiki(
        repo_root=Path(args.repo_root).resolve(),
        out_dir=Path(args.out_dir).resolve(),
        repo_slug=args.repo_slug,
        portal_url=args.portal_url,
        branch=args.branch,
    )
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
