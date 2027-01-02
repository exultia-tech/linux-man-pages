#!/usr/bin/env python3
"""Generate a deterministic, interlinked GitHub Wiki catalog and full rendered manual pages for exultia-tech/linux-man-pages."""

from __future__ import annotations

import argparse
import hashlib
import html as html_mod
import json
import os
import re
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

SH_NAME_RE = re.compile(r"^\.SH\s+\"?NAME\"?\s*\n(.*?)(?=^\.SH\s|\Z)", re.MULTILINE | re.DOTALL)
SH_SYN_RE = re.compile(r"^\.SH\s+\"?SYNOPSIS\"?\s*\n(.*?)(?=^\.SH\s|\Z)", re.MULTILINE | re.DOTALL)
SH_DESC_RE = re.compile(r"^\.SH\s+\"?DESCRIPTION\"?\s*\n(.*?)(?=^\.SH\s|\Z)", re.MULTILINE | re.DOTALL)
SH_HIST_RE = re.compile(r"^\.SH\s+\"?(?:HISTORY|VERSIONS)\"?\s*\n(.*?)(?=^\.SH\s|\Z)", re.MULTILINE | re.DOTALL)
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
MANREF_RE = re.compile(r"(?<!\[)\*\*([A-Za-z0-9_.:-]+)\*\*\s*\(([0-9][a-z]{0,5})\)(?!\])")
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


def _inline_code(text: str) -> str:
    s = text.replace("\u00a0", " ")
    if "`" not in s:
        return f"`{s}`"
    ticks = "``" if "``" not in s else "```"
    return f"{ticks} {s} {ticks}"


def _fence_block(text: str, lang: str = "") -> str:
    body = text.replace("\u00a0", " ").rstrip("\n")
    fence = "````" if "```" in body else "```"
    return f"\n\n{fence}{lang}\n{body}\n{fence}\n\n"


def _safe_slug_part(raw: str) -> str:
    s = re.sub(r"[^A-Za-z0-9._-]+", "_", str(raw or "")).strip(".")
    return s or "page"


def _alloc_unique_slug(base: str, full_rel: str, seen_lower: set[str]) -> str:
    if base.lower() not in seen_lower:
        seen_lower.add(base.lower())
        return base
    suffix = hashlib.sha256(full_rel.encode("utf-8")).hexdigest()[:4]
    cand = f"{base}-{suffix}"
    n = 2
    while cand.lower() in seen_lower:
        cand = f"{base}-{suffix}-{n}"
        n += 1
    seen_lower.add(cand.lower())
    return cand


def _section_index_slug(sec_dir: str) -> tuple[str, str]:
    if sec_dir == "man1":
        return "Section-1-Commands", "Section 1 — Commands"
    if sec_dir == "man2":
        return "Section-2-System-Calls", "Section 2 — System Calls"
    if sec_dir in ("man2const", "man2type"):
        return "Section-2-Constants-and-Types", "Section 2 — Constants & Types"
    if sec_dir == "man3":
        return "Section-3-Library-Functions-A-F", "Section 3 — Library Functions"
    if sec_dir in ("man3attr", "man3const", "man3head", "man3type"):
        return "Section-3-Constants-Headers-and-Types", "Section 3 — Constants, Headers & Types"
    if sec_dir == "man4":
        return "Section-4-Special-Files", "Section 4 — Special Files"
    if sec_dir == "man5":
        return "Section-5-File-Formats", "Section 5 — File Formats"
    if sec_dir == "man7":
        return "Section-7-Conventions-and-Misc", "Section 7 — Conventions & Misc"
    return "Section-8-Administration-and-Misc", "Section 8 — Administration & Misc"


def _section_index_for_entry(e: dict[str, Any]) -> tuple[str, str]:
    if e["sec_dir"] == "man3":
        nm = e.get("name") or ""
        if not nm or nm[0].lower() <= "f":
            return "Section-3-Library-Functions-A-F", "Section 3 — Library Functions (A–F)"
        if nm[0].lower() <= "o":
            return "Section-3-Library-Functions-G-O", "Section 3 — Library Functions (G–O)"
        return "Section-3-Library-Functions-P-Z", "Section 3 — Library Functions (P–Z)"
    return _section_index_slug(e["sec_dir"])


def _hist_index_for_entry(e: dict[str, Any]) -> tuple[str, str]:
    bucket = e.get("bucket") or ""
    if bucket == "kernel-tarballs":
        return "Historical-Kernel-Tarballs", "Historical — Kernel Tarballs"
    if bucket == "linux-1.0":
        return "Historical-Linux-1.0-1994", "Historical — Linux 1.0 (1994)"
    if str(e.get("sec") or "").endswith("p"):
        nm = e.get("name") or ""
        if not nm or nm[0].lower() <= "m":
            return "Historical-POSIX-Pages-A-M", "Historical — POSIX Pages (A–M)"
        return "Historical-POSIX-Pages-N-Z", "Historical — POSIX Pages (N–Z)"
    return "Historical-Removed-Linux-Pages", "Historical — Removed Linux Pages"


class _MandocHtmlToMarkdown(HTMLParser):
    """Convert mandoc -man -Thtml -O fragment output into clean GFM Markdown."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.out: list[str] = []
        self.skip_tag: list[str] = []
        self.in_pre = False
        self.pre_buf: list[str] = []
        self.in_nm_table = False
        self.nm_depth = 0
        self.nm_rows: list[list[str]] = []
        self.nm_row: list[str] | None = None
        self.nm_cell: list[str] | None = None
        self.in_tbl = False
        self.tbl_depth = 0
        self.tbl_rows: list[list[tuple[str, bool, bool]]] = []
        self.tbl_row: list[tuple[str, bool, bool]] | None = None
        self.tbl_cell: list[str] | None = None
        self.tbl_cell_is_hdr = False
        self.tbl_cell_spanned = False
        self.tbl_has_span = False
        self.list_stack: list[tuple[str, int]] = []
        self.heading_level = 0
        self.heading_buf: list[str] = []
        self.dt_buf: list[str] | None = None
        self.after_bullet_dt = False
        self.inline_stack: list[str] = []

    def _emit(self, txt: str) -> None:
        if self.skip_tag:
            return
        if self.in_pre:
            self.pre_buf.append(txt)
        elif self.in_nm_table:
            if self.nm_cell is not None:
                self.nm_cell.append(txt)
        elif self.in_tbl:
            if self.tbl_cell is not None:
                self.tbl_cell.append(txt)
        elif self.heading_level:
            self.heading_buf.append(txt)
        elif self.dt_buf is not None:
            self.dt_buf.append(txt)
        else:
            self.out.append(txt)

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        ad = {k.lower(): (v or "") for k, v in attrs}
        cls = set(ad.get("class", "").split())
        t = tag.lower()

        if self.skip_tag:
            if t == self.skip_tag[-1]:
                self.skip_tag.append(t)
            return
        if t in ("script", "style"):
            self.skip_tag.append(t)
            return
        if t == "table" and ("head" in cls or "foot" in cls):
            self.skip_tag.append(t)
            return

        if t == "table":
            if self.in_nm_table:
                self.nm_depth += 1
                return
            if self.in_tbl:
                self.tbl_depth += 1
                return
            if "Nm" in cls:
                self.in_nm_table = True
                self.nm_depth = 1
                self.nm_rows = []
                return
            self.in_tbl = True
            self.tbl_depth = 1
            self.tbl_rows = []
            self.tbl_has_span = False
            return

        if self.in_nm_table:
            if t == "tr":
                self.nm_row = []
            elif t in ("td", "th"):
                self.nm_cell = []
            elif t == "br" and self.nm_cell is not None:
                self.nm_cell.append("\n")
            return

        if self.in_tbl:
            if t == "tr":
                self.tbl_row = []
            elif t in ("td", "th"):
                span = (ad.get("colspan") not in ("", "1")) or (ad.get("rowspan") not in ("", "1"))
                if span:
                    self.tbl_has_span = True
                self.tbl_cell = []
                self.tbl_cell_is_hdr = t == "th"
                self.tbl_cell_spanned = span
            elif t == "br" and self.tbl_cell is not None:
                self.tbl_cell.append(" ")
            return

        if t == "pre":
            self.in_pre = True
            self.pre_buf = []
            return
        if self.in_pre:
            return

        if t == "h1":
            self.heading_level = 2
            self.heading_buf = []
        elif t == "h2":
            self.heading_level = 3
            self.heading_buf = []
        elif t in ("h3", "h4"):
            self.heading_level = 4
            self.heading_buf = []
        elif t == "p":
            self._emit("\n\n")
        elif t == "br":
            self._emit("  \n")
        elif t in ("b", "strong"):
            self.inline_stack.append("**")
            self._emit("**")
        elif t in ("i", "em"):
            self.inline_stack.append("*")
            self._emit("*")
        elif t in ("code", "kbd", "samp"):
            self.inline_stack.append("`")
            self._emit("`")
        elif t == "dt":
            self.dt_buf = []
        elif t == "dd":
            if self.after_bullet_dt:
                self.after_bullet_dt = False
            else:
                self._emit("\n\n")
        elif t == "ul":
            self.list_stack.append(("ul", 0))
            self._emit("\n\n")
        elif t == "ol":
            self.list_stack.append(("ol", 0))
            self._emit("\n\n")
        elif t == "li":
            if self.list_stack:
                kind, idx = self.list_stack[-1]
                idx += 1
                self.list_stack[-1] = (kind, idx)
                marker = "- " if kind == "ul" else f"{idx}. "
                indent = "  " * max(0, len(self.list_stack) - 1)
                self._emit(f"\n{indent}{marker}")
            else:
                self._emit("\n- ")

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if self.skip_tag:
            if t == self.skip_tag[-1]:
                self.skip_tag.pop()
            return

        if self.in_nm_table:
            if t in ("td", "th") and self.nm_cell is not None and self.nm_row is not None:
                self.nm_row.append("".join(self.nm_cell).replace("\u00a0", " ").strip())
                self.nm_cell = None
            elif t == "tr" and self.nm_row is not None:
                self.nm_rows.append(self.nm_row)
                self.nm_row = None
            elif t == "table":
                self.nm_depth -= 1
                if self.nm_depth == 0:
                    self.in_nm_table = False
                    lines = [" ".join(c for c in r if c) for r in self.nm_rows]
                    lines = [ln for ln in lines if ln.strip()]
                    if lines:
                        self.out.append(_fence_block("\n".join(lines), "c"))
            return

        if self.in_tbl:
            if t in ("td", "th") and self.tbl_cell is not None and self.tbl_row is not None:
                cell_txt = re.sub(r"\s+", " ", "".join(self.tbl_cell).replace("\u00a0", " ")).strip()
                self.tbl_row.append((cell_txt, self.tbl_cell_is_hdr, self.tbl_cell_spanned))
                self.tbl_cell = None
            elif t == "tr" and self.tbl_row is not None:
                if self.tbl_row:
                    self.tbl_rows.append(self.tbl_row)
                self.tbl_row = None
            elif t == "table":
                self.tbl_depth -= 1
                if self.tbl_depth == 0:
                    self.in_tbl = False
                    self._flush_tbl()
            return

        if t == "pre" and self.in_pre:
            self.in_pre = False
            self.out.append(_fence_block("".join(self.pre_buf)))
            self.pre_buf = []
            return
        if self.in_pre:
            return

        if t in ("h1", "h2", "h3", "h4") and self.heading_level:
            htxt = re.sub(r"\s+", " ", "".join(self.heading_buf).replace("\u00a0", " ")).strip()
            lvl = self.heading_level
            self.heading_level = 0
            self.heading_buf = []
            if htxt:
                self.out.append(f"\n\n{'#' * lvl} {htxt}\n\n")
            return
        if t == "dt" and self.dt_buf is not None:
            dtxt = re.sub(r"\s+", " ", "".join(self.dt_buf).replace("\u00a0", " ")).strip()
            self.dt_buf = None
            if dtxt:
                clean = dtxt.replace("**", "").strip()
                if clean in ("\u2022", "o", "\u00b7"):
                    self.out.append("\n- ")
                    self.after_bullet_dt = True
                else:
                    self.out.append(f"\n\n**{clean}**\n")
            return
        if t in ("ul", "ol") and self.list_stack:
            self.list_stack.pop()
            self._emit("\n\n")
            return
        if t in ("b", "strong") and self.inline_stack and self.inline_stack[-1] == "**":
            self.inline_stack.pop()
            self._emit("**")
        elif t in ("i", "em") and self.inline_stack and self.inline_stack[-1] == "*":
            self.inline_stack.pop()
            self._emit("*")
        elif t in ("code", "kbd", "samp") and self.inline_stack and self.inline_stack[-1] == "`":
            self.inline_stack.pop()
            self._emit("`")

    def _flush_tbl(self) -> None:
        if not self.tbl_rows:
            return
        col_counts = {len(r) for r in self.tbl_rows}
        ncols = max(col_counts)
        if not self.tbl_has_span and len(col_counts) == 1 and 1 <= ncols <= 12:
            lines = ["\n\n"]
            hdr = self.tbl_rows[0]
            lines.append("| " + " | ".join(md_cell(c[0]) for c in hdr) + " |\n")
            lines.append("| " + " | ".join([":---"] * ncols) + " |\n")
            for r in self.tbl_rows[1:]:
                lines.append("| " + " | ".join(md_cell(c[0]) for c in r) + " |\n")
            lines.append("\n")
            self.out.append("".join(lines))
        else:
            # Emit minimal sanitized HTML table so complex tables render cleanly in GitHub Wiki
            parts = ["\n\n<table>\n"]
            for r in self.tbl_rows:
                parts.append("<tr>")
                for txt, is_hdr, _sp in r:
                    tag = "th" if is_hdr else "td"
                    parts.append(f"<{tag}>{html_mod.escape(txt)}</{tag}>")
                parts.append("</tr>\n")
            parts.append("</table>\n\n")
            self.out.append("".join(parts))

    def handle_data(self, data: str) -> None:
        if self.skip_tag:
            return
        if self.in_pre:
            self._emit(data)
            return
        norm = data.replace("\u00a0", " ")
        norm = re.sub(r"[ \t\r\n]+", " ", norm)
        if norm:
            self._emit(norm)

    def get_markdown(self) -> str:
        raw = "".join(self.out)
        # Clean up empty emphasis/code pairs without touching ** or ``` fences
        raw = re.sub(r"(?<!\*)\*\*\*\*(?!\*)", "", raw)
        raw = re.sub(r"(?<!\*)\* \*(?!\*)", "", raw)
        raw = re.sub(r"(?<!`)``(?!`)", "", raw)
        raw = re.sub(r"[ \t]+\n", "\n", raw)
        raw = re.sub(r"\n{3,}", "\n\n", raw)
        return raw.strip() + "\n"


def _strip_roff_fallback(roff: str) -> str:
    body = roff.rstrip("\n")
    return _fence_block(body, "roff")


_MR_LINE_RE = re.compile(r"^\.MR\s+(\S+)\s+(\S+)(?:\s+(.*))?$", re.MULTILINE)


def _normalize_mr_macros(roff: str) -> str:
    def _repl(m: re.Match[str]) -> str:
        title = m.group(1).strip('"')
        sec = m.group(2).strip('"')
        tail = (m.group(3) or "").strip().strip('"')
        return f".BR {title} ({sec}){tail}"
    return _MR_LINE_RE.sub(_repl, roff)


def render_roff_to_markdown(file_path: Path, mandoc_bin: str | None) -> str:
    """Render a roff manual page into clean GitHub-Flavored Markdown."""
    if mandoc_bin:
        raw_txt = file_path.read_text(encoding="utf-8", errors="replace")
        if "\n.MR " in raw_txt or raw_txt.startswith(".MR "):
            proc = subprocess.run(
                [mandoc_bin, "-man", "-Thtml", "-O", "fragment"],
                input=_normalize_mr_macros(raw_txt),
                capture_output=True,
                text=True,
                errors="replace",
                check=False,
            )
        else:
            proc = subprocess.run(
                [mandoc_bin, "-man", "-Thtml", "-O", "fragment", str(file_path)],
                capture_output=True,
                text=True,
                errors="replace",
                check=False,
            )
        frag = proc.stdout or ""
        if frag.strip():
            parser = _MandocHtmlToMarkdown()
            parser.feed(frag)
            parser.close()
            md = parser.get_markdown()
            if md.strip():
                return md
    return _strip_roff_fallback(file_path.read_text(encoding="utf-8", errors="replace"))


def _autolink_manrefs(md: str, manref_to_slug: dict[tuple[str, str], str], self_slug: str) -> str:
    """Cross-link **name**(sec) references outside fenced code blocks."""
    out_lines: list[str] = []
    in_fence = False
    fence_marker = ""
    for line in md.splitlines():
        stripped = line.lstrip()
        if stripped.startswith(("```", "````")):
            marker = stripped[:4] if stripped.startswith("````") else stripped[:3]
            if not in_fence:
                in_fence = True
                fence_marker = marker
            elif stripped.startswith(fence_marker):
                in_fence = False
                fence_marker = ""
            out_lines.append(line)
            continue
        if in_fence:
            out_lines.append(line)
            continue

        def _repl(m: re.Match[str]) -> str:
            name, sec = m.group(1), m.group(2)
            tgt = manref_to_slug.get((name, sec))
            if not tgt or tgt == self_slug:
                return m.group(0)
            return f"[**{name}**({sec})]({tgt})"

        out_lines.append(MANREF_RE.sub(_repl, line))
    return "\n".join(out_lines) + "\n"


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
            non_comment = [ln.strip() for ln in lines if ln.strip() and not ln.strip().startswith(('.\\"', '\\"'))]
            is_so = len(non_comment) == 1 and non_comment[0].startswith(".so ")
            stem = f.name.rsplit(".", 1)[0]
            if is_so:
                target_rel, resolved_txt = resolve_so_target(man_root, non_comment[0])
                raw_records.append({
                    "sec_dir": sec_dir.name,
                    "sec": sec_num,
                    "fname": f.name,
                    "name": stem,
                    "rel": rel,
                    "full_rel": f"man/{rel}",
                    "file_path": f,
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
                    "file_path": f,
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
            "file_path": rec["file_path"],
            "is_alias": rec["is_alias"],
            "target_rel": rec["target_rel"],
            "summary": summ,
            "dep_reason": dep,
        })
    out.sort(key=lambda r: (r["name"].lower(), r["sec"], r["fname"]))
    return out


def _load_verified_proofs(repo_root: Path) -> list[dict[str, Any]]:
    vdir = repo_root / "verified"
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
            "file_path": fp,
        })
    entries.sort(key=lambda e: (e["name"].lower(), e["sec"], e["bucket"], e["fname"]))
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
        page_text = md_code(f"{e['name']}({e['sec']})")
        wslug = e.get("wiki_slug") or ""
        page_lbl = f"[{page_text}]({wslug})" if wslug else page_text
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
    slug_by_full_rel: dict[str, str],
) -> str:
    lines = [
        "# KVM Verified Pages",
        "",
        f"Every page below passed all **7 deterministic & semantic Exultia verification gates** (including live QEMU/KVM execution) and is browsable inline at {portal_url}.",
        "",
        f"**Total verified symbols:** `{len(proofs)}`",
        "",
    ]
    buckets = [
        ("P0 Linux Syscalls", [p for p in proofs if p.get("priority") == "P0" and p.get("doc_modified", True) is not False]),
        ("P1 Linux UAPI Flags & Ioctls", [p for p in proofs if p.get("priority") not in ("P0", "P3") and p.get("source") != "glibc_symbol" and p.get("doc_modified", True) is not False]),
        ("glibc 2.42–2.44 Symbols", [p for p in proofs if p.get("source") == "glibc_symbol" and p.get("doc_modified", True) is not False]),
        ("P3 Legacy Baseline Verifications (0 Doc Edits)", [p for p in proofs if p.get("priority") == "P3" or p.get("doc_modified") is False]),
    ]
    for heading, items in buckets:
        lines.extend([f"## {heading} ({len(items)})", ""])
        if not items:
            lines.extend(["_None yet._", ""])
            continue
        lines.extend([
            "| Symbol | Release | Target Page | Doc Lineage | KVM Build | KVM Time | Commit | Artifacts |",
            "| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
        ])
        for p in items:
            sym = str(p.get("symbol") or "")
            ver = md_cell(str(p.get("introduced_version") or "?"))
            tgt = str(p.get("target_path") or "")
            wslug = slug_by_full_rel.get(tgt, "")
            tgt_lbl = f"[{md_code(tgt)}]({wslug})" if wslug else md_code(tgt)
            vmode = str(p.get("verification_mode") or "")
            if vmode == "new_page" or p.get("is_new_page"):
                lin_lbl = "New Page"
            elif vmode == "baseline_verified" or p.get("doc_modified") is False:
                lin_lbl = "Baseline (0 edits)"
            else:
                lin_lbl = "Updated Doc"
            kb = p.get("kernel_build") or ((p.get("toolchain") or {}).get("kernel_build") if isinstance(p.get("toolchain"), dict) else None) or {}
            kb_rel = str(kb.get("kernel_release") or "")
            if not kb_rel:
                vu = str(p.get("verified_uname") or "").split()
                kb_rel = vu[1] if len(vu) > 1 else "—"
            kb_url = str(kb.get("kernel_commit_url") or "")
            if kb_url and kb_rel != "—":
                kb_cell = f"[{md_code(kb_rel)}]({kb_url})"
            else:
                kb_cell = md_code(kb_rel) if kb_rel != "—" else "—"
            gates = {g.get("gate_name"): g for g in (p.get("gates") or [])}
            q_ms = (gates.get("qemu_vm_exec") or {}).get("duration_ms", 0)
            sha = str(p.get("introduced_commit") or "")
            if sha and p.get("source") == "glibc_symbol":
                c_cell = f"[`{sha[:12]}`](https://sourceware.org/git/?p=glibc.git;a=commit;h={sha})"
            elif sha and str(p.get("source") or "").startswith("legacy_"):
                c_cell = f"[`{sha[:12]}`](https://git.kernel.org/pub/scm/docs/man-pages/man-pages.git/commit/?id={sha})"
            elif sha:
                c_cell = f"[`{sha[:12]}`](https://git.kernel.org/torvalds/c/{sha[:12]})"
            else:
                c_cell = "—"
            links = [
                f"[man]({_blob_url(repo_slug, branch, tgt)})",
                f"[test.c]({_blob_url(repo_slug, branch, f'verified/{sym}/test.c')})",
                f"[proof.json]({_blob_url(repo_slug, branch, f'verified/{sym}/proof.json')})",
            ]
            lines.append(
                f"| {md_code(sym)} | {ver} | {tgt_lbl} | {lin_lbl} | {kb_cell} | `{q_ms} ms` | {c_cell} | {' · '.join(links)} |"
            )
        lines.append("")
    return "\n".join(lines)


def _render_matrix_page(repo_root: Path, repo_slug: str, branch: str) -> str:
    mp = repo_root / "verified" / "matrix-results.json"
    lines = [
        "# KVM Verification Matrix",
        "",
        "Empirical cross-era verification probes executed across **4 booted Linux kernels** inside live QEMU/KVM microVMs.",
        "",
    ]
    if not mp.is_file():
        lines.append("_Matrix results file (`verified/matrix-results.json`) not present._")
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
        probe_rel = f"verified/matrix-probes/{slug}_probe.c"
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
    lines.append(f"- Full results JSON: [`verified/matrix-results.json`]({_blob_url(repo_slug, branch, 'verified/matrix-results.json')})")
    for slug in sorted(results.keys()):
        res = results[slug]
        doc = str(res.get("verified_doc_page") or "")
        doc_note = f" — documented in [`{doc}`]({_blob_url(repo_slug, branch, doc)})" if doc else ""
        lines.append(
            f"- [`{slug}_probe.c`]({_blob_url(repo_slug, branch, f'verified/matrix-probes/{slug}_probe.c')}) (`{res.get('feature_label')}`){doc_note}"
        )
    lines.append("")
    return "\n".join(lines)


def _render_toolchain_page(repo_root: Path, repo_slug: str, branch: str) -> str:
    mf_path = repo_root / "verified" / "toolchain" / "toolchain-manifest.json"
    lines = [
        "# Toolchain & Security Scanning",
        "",
        f"Snapshot of the compiler, linker, QEMU, linter, kernel `.config`, and security scanning stack recorded in [`verified/toolchain/`]({_blob_url(repo_slug, branch, 'verified/toolchain')}).",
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
    ])
    kernels = mf.get("kernels") or {}
    if kernels:
        lines.extend([
            "## Booted KVM Kernel Builds",
            "",
            "| Label | Release / Localversion | Upstream Commit | bzImage SHA-256 | Kconfig |",
            "| :--- | :--- | :--- | :--- | :--- |",
        ])
        for label in sorted(kernels.keys()):
            kb = kernels[label] or {}
            rel = str(kb.get("kernel_release") or kb.get("ref") or label)
            ksha = str(kb.get("kernel_git_sha") or "")
            kurl = str(kb.get("kernel_commit_url") or "")
            kcell = f"[`{ksha[:12]}`]({kurl})" if (ksha and kurl) else (md_code(ksha[:12]) if ksha else "—")
            bz = str(kb.get("bzimage_sha256") or "")
            cfg_rel = str(kb.get("kconfig_rel_path") or "")
            cfg_cell = f"[`{Path(cfg_rel).name}`]({_blob_url(repo_slug, branch, cfg_rel)})" if cfg_rel else "—"
            lines.append(
                f"| {md_code(label)} | {md_code(rel)} | {kcell} | {md_code(bz[:16] + '...' if len(bz) > 16 else bz)} | {cfg_cell} |"
            )
        lines.append("")
    lines.extend([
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
        f"- **Exultia Security Scan (SARIF v2.1.0)**: [`security-scan.yml`]({_blob_url(repo_slug, branch, '.github/workflows/security-scan.yml')}) — `gcc -fanalyzer -Wall -Wextra -Werror`, `cppcheck`, column-0 roff unsafe-macro auditing (excluding `.EX/.EE`), `proof.json` SHA-256 checks, `groff`/`mandoc` lint, `shellcheck`, and MIT `gitleaks`",
        f"- **Automated Wiki Catalog & Full Pages**: [`update-wiki.yml`]({_blob_url(repo_slug, branch, '.github/workflows/update-wiki.yml')})",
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
            page_text = md_code(f"{e['name']}({e['sec']})")
            wslug = e.get("wiki_slug") or ""
            page_lbl = f"[{page_text}]({wslug})" if wslug else page_text
            lines.append(
                f"| {page_lbl} | {md_cell(e['sec'])} | {md_cell(status)} | {md_cell(e['summary'])} | [source]({_blob_url(repo_slug, branch, e['full_rel'])}) |"
            )
        lines.append("")
    return "\n".join(lines)


def _render_full_wiki_page(
    *,
    entry: dict[str, Any],
    body_md: str,
    back_slug: str,
    back_title: str,
    repo_slug: str,
    branch: str,
    portal_url: str,
    aliases: list[str],
    verified_syms: list[str],
    is_historical: bool,
) -> str:
    title = f"{entry['name']}({entry['sec']})"
    if is_historical:
        origin = entry.get("origin") or entry.get("bucket") or "historical"
        status_txt = f"historical (`{origin}`)"
        if entry.get("dep_reason"):
            status_txt += f", `{entry['dep_reason']}`"
    elif entry.get("dep_reason"):
        status_txt = f"deprecated (`{entry['dep_reason']}`)"
    else:
        status_txt = "active"

    nav_bits = [
        f"[← {back_title}]({back_slug})",
        f"**Status:** {status_txt}",
    ]
    if verified_syms:
        vlinks = []
        for sym in sorted(set(verified_syms)):
            vlinks.append(
                f"`{sym}` ([proof.json]({_blob_url(repo_slug, branch, f'verified/{sym}/proof.json')}), "
                f"[test.c]({_blob_url(repo_slug, branch, f'verified/{sym}/test.c')}))"
            )
        nav_bits.append("**7/7 KVM-Verified:** " + ", ".join(vlinks))
    nav_bits.append(f"[Raw roff source]({_blob_url(repo_slug, branch, entry['full_rel'])})")
    nav_bits.append(f"[Obol /man]({portal_url})")

    lines = [f"# {title}", "", " · ".join(nav_bits)]
    if aliases:
        alias_str = ", ".join(md_code(a) for a in sorted(aliases))
        lines.extend(["", f"**Aliases:** {alias_str}"])
    lines.extend(["", "---", "", body_md.rstrip("\n"), ""])
    return "\n".join(lines)


def generate_wiki(
    repo_root: Path,
    out_dir: Path,
    repo_slug: str = "exultia-tech/linux-man-pages",
    portal_url: str = "https://obol.exultia.tech/man",
    branch: str = "main",
    render_full_pages: bool = True,
) -> dict[str, Any]:
    """Generate the 24 index pages plus full rendered Wiki pages for all current & historical man pages."""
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

    # Seed reserved index page slugs so no full man page can collide case-insensitively
    reserved_index_slugs = {
        "Home",
        "_Sidebar",
        "_Footer",
        "KVM-Verified-Pages",
        "KVM-Verification-Matrix",
        "Section-1-Commands",
        "Section-2-System-Calls",
        "Section-2-Constants-and-Types",
        "Section-3-Library-Functions-A-F",
        "Section-3-Library-Functions-G-O",
        "Section-3-Library-Functions-P-Z",
        "Section-3-Constants-Headers-and-Types",
        "Section-4-Special-Files",
        "Section-5-File-Formats",
        "Section-7-Conventions-and-Misc",
        "Section-8-Administration-and-Misc",
        "Deprecated-and-Obsolete-Pages",
        "Historical-Archive",
        "Historical-Removed-Linux-Pages",
        "Historical-POSIX-Pages-A-M",
        "Historical-POSIX-Pages-N-Z",
        "Historical-Kernel-Tarballs",
        "Historical-Linux-1.0-1994",
        "Toolchain-and-Security",
    }
    seen_slugs_lower: set[str] = {s.lower() for s in reserved_index_slugs}

    canonical_current = [e for e in current if not e["is_alias"]]
    canonical_slug_by_rel: dict[str, str] = {}
    slug_by_full_rel: dict[str, str] = {}
    aliases_by_target_rel: dict[str, list[str]] = {}
    manref_to_slug: dict[tuple[str, str], str] = {}

    for e in canonical_current:
        base = f"{e['sec_dir']}-{_safe_slug_part(e['name'])}"
        slug = _alloc_unique_slug(base, e["full_rel"], seen_slugs_lower)
        e["wiki_slug"] = slug
        canonical_slug_by_rel[e["rel"]] = slug
        slug_by_full_rel[e["full_rel"]] = slug
        manref_to_slug[(e["name"], e["sec"])] = slug

    for e in current:
        if not e["is_alias"]:
            continue
        tgt_rel = e["target_rel"]
        tgt_slug = canonical_slug_by_rel.get(tgt_rel, "")
        if tgt_slug:
            e["wiki_slug"] = tgt_slug
            slug_by_full_rel[e["full_rel"]] = tgt_slug
            aliases_by_target_rel.setdefault(tgt_rel, []).append(f"{e['name']}({e['sec']})")
            manref_to_slug.setdefault((e["name"], e["sec"]), tgt_slug)

    for e in hist_entries:
        b = _safe_slug_part(e["bucket"]).replace("_", "-")
        sec = re.sub(r"[^A-Za-z0-9]+", "", e["sec"]) or "0"
        base = f"hist-{b}-man{sec}-{_safe_slug_part(e['name'])}"
        slug = _alloc_unique_slug(base, e["full_rel"], seen_slugs_lower)
        e["wiki_slug"] = slug
        slug_by_full_rel[e["full_rel"]] = slug

    full_pages_written = 0
    if render_full_pages:
        mandoc_bin = shutil.which("mandoc")
        workers = min(12, os.cpu_count() or 4)
        render_targets: list[tuple[bool, dict[str, Any], Path]] = []

        for e in canonical_current:
            dst = out_dir / "pages" / e["sec_dir"] / f"{e['wiki_slug']}.md"
            render_targets.append((False, e, dst))
        for e in hist_entries:
            fp = e.get("file_path")
            if isinstance(fp, Path) and fp.is_file():
                bdir = _safe_slug_part(e["bucket"])
                dst = out_dir / "historical" / bdir / f"{e['wiki_slug']}.md"
                render_targets.append((True, e, dst))

        def _render_task(item: tuple[bool, dict[str, Any], Path]) -> tuple[Path, str]:
            is_hist, entry, dst = item
            body = render_roff_to_markdown(entry["file_path"], mandoc_bin)
            body = _autolink_manrefs(body, manref_to_slug, entry["wiki_slug"])
            if is_hist:
                back_slug, back_title = _hist_index_for_entry(entry)
                aliases: list[str] = []
                vsyms: list[str] = []
            else:
                back_slug, back_title = _section_index_for_entry(entry)
                aliases = aliases_by_target_rel.get(entry["rel"], [])
                vsyms = verified_by_path.get(entry["full_rel"], [])
            page_md = _render_full_wiki_page(
                entry=entry,
                body_md=body,
                back_slug=back_slug,
                back_title=back_title,
                repo_slug=repo_slug,
                branch=branch,
                portal_url=portal_url,
                aliases=aliases,
                verified_syms=vsyms,
                is_historical=is_hist,
            )
            return dst, page_md

        with ThreadPoolExecutor(max_workers=workers) as ex:
            for dst, page_md in ex.map(_render_task, render_targets):
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.write_text(page_md, encoding="utf-8")
                full_pages_written += 1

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
    pages["KVM-Verified-Pages"] = _render_verified_page(proofs, repo_slug, branch, portal_url, slug_by_full_rel)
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
        f"Complete index of `{len(hist_entries)}` deduplicated historical manual pages archived under [`historical-archive/`]({_blob_url(repo_slug, branch, 'historical-archive')}) and rendered directly as full Wiki pages.",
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
    total_wiki_pages = len(pages) + full_pages_written
    pages["Home"] = "\n".join([
        "# Exultia Linux `man-pages` Catalog",
        "",
        f"Automatically generated, browsable Wiki index **and full rendered manual pages** for all current and historical Linux kernel & glibc manual pages in [`{repo_slug}`](https://github.com/{repo_slug}).",
        "",
        f"- **Interactive Inline Previews & Direct `.deb`/`.tar.xz`:** {portal_url}",
        "- **Maintainer:** William S. Strika (`@wstrika`) — Exultia Technologies, PBC (`info@exultia.tech`)",
        f"- **Licensing:** Newly authored pages & `verified/` probes under **`BSD-3-Clause`**; updated upstream pages keep their per-file SPDX licenses with Exultia attribution (see [`COPYING`]({_blob_url(repo_slug, branch, 'COPYING')}))",
        f"- **Historical Contributors:** [`AUTHORS`]({_blob_url(repo_slug, branch, 'AUTHORS')}) (1993–2026, preserved verbatim)",
        "",
        "## Catalog Summary",
        "",
        "| Metric | Count |",
        "| :--- | ---: |",
        f"| Total Wiki pages published (indexes + full pages) | `{total_wiki_pages}` |",
        f"| Full rendered manual pages on Wiki | `{full_pages_written}` |",
        f"| Total cataloged entries (incl. `.so` aliases) | `{total_catalog}` |",
        f"| Current `man/` pages (`{len(canonical_current)}` canonical + `{len(current) - len(canonical_current)}` aliases) | `{len(current)}` |",
        f"| Active current pages | `{active_current}` |",
        f"| Deprecated / obsolete current pages | `{len(deprecated_current)}` |",
        f"| Historical archived pages | `{len(hist_entries)}` |",
        f"| 6-gate KVM verified symbols | `{len(proofs)}` |",
        "",
        "## Verification & Toolchain",
        "",
        f"- {_wiki_link('KVM Verified Pages', 'KVM-Verified-Pages')} (`{len(proofs)}` symbols with `test.c` & `proof.json`)",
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
        f"- {_wiki_link('KVM Verified Pages', 'KVM-Verified-Pages')}",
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
        f"- [COPYING]({_blob_url(repo_slug, branch, 'COPYING')})",
        f"- [AUTHORS (historical)]({_blob_url(repo_slug, branch, 'AUTHORS')})",
        "",
    ])

    pages["_Footer"] = (
        "Maintained by **William S. Strika (`@wstrika`) — Exultia Technologies, PBC** · "
        "New pages & tests: `BSD-3-Clause` · Upstream pages: per-file SPDX · "
        f"Auto-cataloged & rendered by `verified/toolchain/generate_wiki.py` · [Obol /man]({portal_url})\n"
    )

    for slug, content in sorted(pages.items()):
        (out_dir / f"{slug}.md").write_text(content, encoding="utf-8")

    return {
        "index_pages_written": len(pages),
        "full_pages_written": full_pages_written,
        "pages_written": len(pages) + full_pages_written,
        "current_total": len(current),
        "historical_total": len(hist_entries),
        "verified_total": len(proofs),
        "deprecated_current": len(deprecated_current),
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Generate GitHub Wiki catalog and full rendered pages for linux-man-pages")
    ap.add_argument("--repo-root", default=".")
    ap.add_argument("--out-dir", required=True)
    ap.add_argument("--repo-slug", default="exultia-tech/linux-man-pages")
    ap.add_argument("--portal-url", default="https://obol.exultia.tech/man")
    ap.add_argument("--branch", default="main")
    ap.add_argument("--index-only", action="store_true")
    args = ap.parse_args(argv)

    summary = generate_wiki(
        repo_root=Path(args.repo_root).resolve(),
        out_dir=Path(args.out_dir).resolve(),
        repo_slug=args.repo_slug,
        portal_url=args.portal_url,
        branch=args.branch,
        render_full_pages=not args.index_only,
    )
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
