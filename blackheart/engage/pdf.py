"""A dependency-free PDF writer: A4, Helvetica/Helvetica-Bold/Courier, paginated.

The repository is stdlib-only, so this writes the PDF format directly instead of
depending on reportlab. It is deliberately small: text blocks, headings, monospace
code and a page footer. A `pagebreak` block starts a new page, so a caller can keep a
section (a code appendix, say) whole instead of letting the flow split it. No images,
no embedded fonts.
"""
from __future__ import annotations

import textwrap
from dataclasses import dataclass

PAGE_W, PAGE_H = 595.28, 841.89
MARGIN_X, MARGIN_TOP, MARGIN_BOTTOM = 56.0, 56.0, 64.0

# kind -> (font, size, leading, rgb, space_before, space_after)
STYLES = {
    "title":    ("F2", 19.0, 23.0, (0.071, 0.137, 0.247), 0.0, 6.0),
    "subtitle": ("F1", 10.2, 14.0, (0.353, 0.420, 0.522), 0.0, 12.0),
    "h1":       ("F2", 12.8, 16.0, (0.071, 0.137, 0.247), 14.0, 5.0),
    "h2":       ("F2", 10.2, 13.0, (0.071, 0.137, 0.247), 9.0, 3.0),
    "body":     ("F1", 9.3, 13.4, (0.10, 0.10, 0.10), 0.0, 6.0),
    "code":     ("F3", 7.4, 9.6, (0.10, 0.10, 0.10), 0.0, 8.0),
    "meta":     ("F1", 8.6, 11.5, (0.10, 0.10, 0.10), 0.0, 1.5),
    "spacer":   ("F1", 9.0, 9.0, (0.0, 0.0, 0.0), 0.0, 0.0),
}


def _esc(text: str) -> str:
    return text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _wrap(text: str, width: int) -> list[str]:
    out: list[str] = []
    for para in text.split("\n"):
        if not para.strip():
            out.append("")
        else:
            out.extend(textwrap.wrap(para, width=width, break_long_words=True,
                                     replace_whitespace=False) or [""])
    return out


@dataclass
class Block:
    kind: str
    text: str = ""


class PDF:
    def __init__(self, *, footer: str = "", title: str = "", author: str = "Security Research"):
        self.footer = footer
        self.title = title
        self.author = author

    def render(self, blocks: list[Block]) -> bytes:
        pages: list[list[tuple]] = []
        page: list[tuple] = []
        y = PAGE_H - MARGIN_TOP

        def flush() -> None:
            nonlocal page, y
            if page:
                pages.append(page)
            page = []
            y = PAGE_H - MARGIN_TOP

        for b in blocks:
            if b.kind == "pagebreak":
                flush()
                continue
            font, size, leading, rgb, before, after = STYLES.get(b.kind, STYLES["body"])
            y -= before
            if b.kind == "spacer":
                y -= 10.0
                continue
            width = 100 if font == "F3" else 96
            for line in _wrap(b.text, width):
                if y - leading < MARGIN_BOTTOM:
                    flush()
                page.append((line, font, size, rgb, y))
                y -= leading
            y -= after
        if page:
            pages.append(page)
        if not pages:
            pages.append([])
        return self._serialize(pages)

    def _content(self, lines: list[tuple], index: int, total: int) -> bytes:
        out: list[str] = []
        for text, font, size, rgb, y in lines:
            r, g, b = rgb
            out.append(
                f"BT /{font} {size:.2f} Tf {r:.3f} {g:.3f} {b:.3f} rg "
                f"1 0 0 1 {MARGIN_X:.2f} {y:.2f} Tm ({_esc(text)}) Tj ET"
            )
        out.append(
            f"BT /F1 7.5 Tf 0.353 0.420 0.522 rg 1 0 0 1 {MARGIN_X:.2f} 30 Tm "
            f"({_esc(self.footer)}) Tj ET"
        )
        label = f"Page {index + 1} of {total}"
        out.append(
            f"BT /F1 7.5 Tf 0.353 0.420 0.522 rg 1 0 0 1 "
            f"{PAGE_W - MARGIN_X - 0.5 * 7.5 * len(label):.2f} 30 Tm "
            f"({_esc(label)}) Tj ET"
        )
        return "\n".join(out).encode("latin-1", "replace")

    def _serialize(self, pages: list[list[tuple]]) -> bytes:
        n = len(pages)
        chunks: list[bytes] = [b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n"]
        offsets: dict[int, int] = {}

        def add(num: int, body: bytes) -> None:
            offsets[num] = sum(len(c) for c in chunks)
            chunks.append(f"{num} 0 obj\n".encode())
            chunks.append(body)
            chunks.append(b"\nendobj\n")

        add(1, b"<< /Type /Catalog /Pages 2 0 R >>")
        kids = " ".join(f"{6 + 2 * i} 0 R" for i in range(n))
        add(2, f"<< /Type /Pages /Kids [{kids}] /Count {n} >>".encode())
        add(3, b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>")
        add(4, b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>")
        add(5, b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>")
        for i, lines in enumerate(pages):
            page_num = 6 + 2 * i
            content_num = 7 + 2 * i
            content = self._content(lines, i, n)
            add(page_num, (
                f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {PAGE_W} {PAGE_H}] "
                f"/Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> "
                f"/Contents {content_num} 0 R >>"
            ).encode())
            add(content_num, f"<< /Length {len(content)} >>\nstream\n".encode() + content + b"\nendstream")

        max_obj = 6 + 2 * n
        xref_off = sum(len(c) for c in chunks)
        xref = [f"xref\n0 {max_obj}\n", "0000000000 65535 f \n"]
        for num in range(1, max_obj):
            xref.append(f"{offsets[num]:010d} 00000 n \n")
        chunks.append("".join(xref).encode())
        chunks.append(
            f"trailer\n<< /Size {max_obj} /Root 1 0 R "
            f"/Info << /Title ({_esc(self.title)}) /Author ({_esc(self.author)}) >> >>\n"
            f"startxref\n{xref_off}\n%%EOF\n".encode()
        )
        return b"".join(chunks)
