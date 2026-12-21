"""Rebuild docs/demo.svg from a real run: python docs/demo.py

Runs `evtx-hunter examples/demo` in-process with colours on and draws its report as a terminal window,
line by line, in evtx-hunter's own colours. Nothing is left out."""

from __future__ import annotations

import html
import io
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from evtxhunter import cli  # noqa: E402

COLORS = {"1": ("#e6edf3", True), "1;31": ("#ff0055", True), "31": ("#ff0055", False), "33": ("#ffd166", False),
          "36": ("#00e5ff", False), "1;36": ("#00e5ff", True), "32": ("#00ff9c", False), "35": ("#c792ea", False),
          "1;35": ("#c792ea", True), "2": ("#6e7681", False)}
PLAIN, PROMPT = "#c9d1d9", "#00ff9c"
CHAR_W, LINE_H, TOP = 7.83, 19, 62
COMMAND = "evtx-hunter examples/demo"


class Terminal(io.StringIO):
    encoding = "utf-8"

    def isatty(self) -> bool:
        return True


def run() -> list[str]:
    out, saved = Terminal(), sys.stdout
    sys.stdout = out
    try:
        cli.main([str(ROOT / "examples" / "demo")])
    finally:
        sys.stdout = saved
    lines = out.getvalue().splitlines()
    while lines and not lines[-1].strip():
        lines.pop()
    return lines


def spans(line: str) -> str:
    out, code = [], None
    for part in re.split(r"(\x1b\[[0-9;]*m)", line):
        m = re.fullmatch(r"\x1b\[([0-9;]*)m", part)
        if m:
            code = None if m.group(1) in ("", "0") else m.group(1)
        elif part:
            fill, bold = COLORS.get(code, (PLAIN, False))
            weight = ' font-weight="700"' if bold else ""
            text = html.escape(part, quote=False).replace(" ", "\u00a0")    # browsers collapse plain spaces in tspans
            out.append(f'<tspan fill="{fill}"{weight}>{text}</tspan>')
    return "".join(out)


def prompt(rest: str) -> str:
    return (f'<tspan fill="{PROMPT}" font-weight="700">kira@lab</tspan><tspan fill="{PLAIN}">:</tspan>'
            f'<tspan fill="#00e5ff">~</tspan><tspan fill="{PLAIN}">$ {html.escape(rest)}</tspan>')


def svg(lines: list[str]) -> str:
    plain = [re.sub(r"\x1b\[[0-9;]*m", "", line) for line in lines]
    width = round(48 + CHAR_W * max(len(t) for t in plain + [f"kira@lab:~$ {COMMAND}"]))
    height = TOP + LINE_H * (len(lines) + 2) + 20
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}" '
           "font-family=\"'JetBrains Mono','Cascadia Code',Consolas,'Courier New',monospace\" font-size=\"13\" "
           'xml:space="preserve" style="white-space:pre"><defs><style>.l{opacity:0;animation:in .01s forwards}'
           "@keyframes in{to{opacity:1}}.cur{animation:b 1s steps(1) infinite}@keyframes b{50%{opacity:0}}</style></defs>",
           f'<rect x=".5" y=".5" width="{width - 1}" height="{height - 1}" rx="12" fill="#0b0f17" stroke="#1b2533"/>',
           '<circle cx="22" cy="20" r="6" fill="#ff5f56"/><circle cx="42" cy="20" r="6" fill="#ffbd2e"/>'
           '<circle cx="62" cy="20" r="6" fill="#27c93f"/>',
           f'<text x="{width / 2}" y="24" text-anchor="middle" font-size="12" fill="#6e7681">evtx-hunter — real run</text>',
           f'<line x1="0" y1="38" x2="{width}" y2="38" stroke="#1b2533"/>',
           f'<text class="l" style="animation-delay:0.30s" x="24" y="{TOP}">{prompt(COMMAND)}</text>']
    for i, line in enumerate(lines, 1):
        if line.strip():
            out.append(f'<text class="l" style="animation-delay:{1.2 + 0.06 * i:.2f}s" x="24" '
                       f'y="{TOP + LINE_H * i}">{spans(line)}</text>')
    end = len(lines) + 1
    out.append(f'<text class="l" style="animation-delay:{1.2 + 0.06 * end + 0.1:.2f}s" x="24" y="{TOP + LINE_H * end}">'
               f'{prompt("")}<tspan class="cur" fill="{PROMPT}">█</tspan></text></svg>')
    return "".join(out)


def main() -> None:
    (ROOT / "docs" / "demo.svg").write_text(svg(run()) + "\n", encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
