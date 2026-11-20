#!/usr/bin/env python3
"""Extract an Immunefi program's full asset table from the page's streamed RSC payload.

The rendered HTML only contains page 1 of the table and `?page=N` returns byte-identical
HTML, so scraping the DOM under-reports scope. The full array ships in
`self.__next_f.push([1,"…"])` chunks.

Do NOT regex the asset objects: audit records share the same {id,url} shape and will be
matched too. Brace-match the `"assets":[` array instead. Real asset ids are cuid strings,
not numeric.

Usage: python3 parse_immunefi_scope.py <saved-page.html> [out.json]
"""
import json
import re
import sys


def rsc_payload(html: str) -> str:
    parts = re.findall(r'self\.__next_f\.push\(\[1,("(?:[^"\\]|\\.)*")\]\)', html)
    return "".join(json.loads(p) for p in parts)


def extract_array(buf: str, key: str) -> list:
    marker = f'"{key}":['
    i = buf.index(marker)
    start = i + len(marker) - 1
    depth, j, in_str, esc = 0, start, False, False
    while j < len(buf):
        ch = buf[j]
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
        elif ch == '"':
            in_str = True
        elif ch == "[":
            depth += 1
        elif ch == "]":
            depth -= 1
            if depth == 0:
                break
        j += 1
    return json.loads(buf[start:j + 1])


def main() -> int:
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    html = open(sys.argv[1], encoding="utf-8", errors="ignore").read()
    assets = extract_array(rsc_payload(html), "assets")
    out = sys.argv[2] if len(sys.argv) > 2 else "assets.json"
    json.dump(assets, open(out, "w"), indent=1)
    print(f"{len(assets)} assets -> {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
