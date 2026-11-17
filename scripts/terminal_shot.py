"""Run a command and render its real output to a PNG in docs/images/.

    python scripts/terminal_shot.py NAME [--allow-fail] -- COMMAND [ARGS ...]

The image shows the command on the first line, then stdout, stderr (in another colour) and the exit
code, and the capture time (UTC) on the last line. The text is never altered: it is wrapped for width
only, and the raw capture (unwrapped) is saved next to the image as docs/images/NAME.txt. A command
that exits non-zero is refused unless --allow-fail is given, and the old image is replaced only after a
successful capture. Before rendering, the
text is checked for email addresses, this computer's hostname and token-like strings; if any is found
no image is written and the script exits 3.
"""
from __future__ import annotations

import getpass
import re
import socket
import subprocess
import sys
import textwrap
from datetime import UTC, datetime
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "docs" / "images"
MAX_LINES = 120
MAX_BYTES = 500 * 1024
WIDTH_CHARS = 120
FONTS = ["C:/Windows/Fonts/consola.ttf", "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"]
COLOURS = {"ground": (13, 17, 23), "command": (63, 185, 80), "out": (230, 237, 243), "err": (240, 136, 62),
           "meta": (139, 148, 158)}
SENSITIVE = [
    ("email address", re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+")),
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}")),
    ("Slack token or webhook", re.compile(r"xox[abprs]-[A-Za-z0-9-]{10,}|hooks\.slack\.com/services/\S+")),
    ("AWS key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("bearer token", re.compile(r"(?i)bearer\s+[A-Za-z0-9._~+/=-]{16,}")),
    ("password assignment", re.compile(r"(?i)(password|passwd|secret|api_token)\s*[=:]\s*\S{4,}")),
    ("JSON web token", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.")),
    ("basic auth header", re.compile(r"(?i)\bbasic\s+[A-Za-z0-9+/]{16,}={0,2}")),
    ("private key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("Atlassian token", re.compile(r"\bATATT[A-Za-z0-9_=-]{20,}")),
]


def privacy_problems(text: str, hostname: str | None = None) -> list[str]:
    """Names of the sensitive patterns found in text (empty when it is safe to render)."""
    # Addresses on the reserved example domains (RFC 2606), used by the fictional training mail, are allowed.
    reserved = re.compile(r"@(?:[\w-]+\.)*(?:[\w-]+\.(?:example|test|invalid|localhost)|example\.(?:com|net|org))$")
    # A sentence-ending full stop is not part of the address.
    scrubbed = SENSITIVE[0][1].sub(lambda m: "" if reserved.search(m.group(0).rstrip(".")) else m.group(0), text)
    found = [name for name, pattern in SENSITIVE if pattern.search(scrubbed)]
    host = (hostname if hostname is not None else socket.gethostname()).lower()
    if host and host in text.lower():
        found.append("this computer's hostname")
    # The home folder path or the account name would show who runs the lab.
    home = str(Path.home())
    if home.lower() in text.lower() or home.replace("\\", "/").lower() in text.lower():
        found.append("the home folder path")
    user = getpass.getuser()
    if len(user) > 2 and re.search(rf"\b{re.escape(user)}\b", text, re.IGNORECASE):
        found.append("the account name")
    return found


def compose_lines(command: list[str], stdout: str, stderr: str, code: int, when: str) -> list[tuple[str, str]]:
    """(colour, text) pairs in display order; long lines are wrapped, never cut."""
    lines = [("command", "$ " + subprocess.list2cmdline(command))]
    for colour, block in (("out", stdout), ("err", stderr)):
        for raw in block.rstrip("\n").splitlines() if block.strip() else []:
            lines += [(colour, part) for part in (textwrap.wrap(raw, WIDTH_CHARS, replace_whitespace=False,
                                                                   drop_whitespace=False) or [""])]
    lines += [("meta", f"exit code {code}"), ("meta", f"captured {when} UTC")]
    return lines


def render(lines: list[tuple[str, str]], path: Path) -> None:
    font_path = next((f for f in FONTS if Path(f).exists()), None)
    font = ImageFont.truetype(font_path, 18) if font_path else ImageFont.load_default()
    step = 24
    width = 24 + int(font.getlength("M" * WIDTH_CHARS)) + 24
    image = Image.new("RGB", (width, 24 + step * len(lines) + 16), COLOURS["ground"])
    draw = ImageDraw.Draw(image)
    for row, (colour, text) in enumerate(lines):
        draw.text((24, 20 + row * step), text, font=font, fill=COLOURS[colour])
    image.quantize(colors=16).save(path, optimize=True)


def main(argv: list[str]) -> int:
    allow_fail = "--allow-fail" in argv[: argv.index("--")] if "--" in argv else False
    head = [a for a in argv[: argv.index("--")] if a != "--allow-fail"] if "--" in argv else []
    if len(head) != 1 or len(argv) <= argv.index("--") + 1:
        print(__doc__.strip().splitlines()[2].strip(), file=sys.stderr)
        return 2
    name, command = head[0], argv[argv.index("--") + 1:]
    if not re.fullmatch(r"[a-z0-9-]+", name):
        print("name must be lower-case letters, digits and dashes", file=sys.stderr)
        return 2
    proc = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, encoding="utf-8", errors="replace",
                          timeout=900, check=False)
    when = datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S")
    # A failing command (for example with the lab down) must not replace a good image.
    if proc.returncode != 0 and not allow_fail:
        print(f"Failed {name}: the command exited {proc.returncode}; the existing image is kept", file=sys.stderr)
        return 5
    problems = privacy_problems(proc.stdout + proc.stderr + " ".join(command))
    if problems:
        print(f"Failed {name}: output contains {', '.join(problems)}; no image written", file=sys.stderr)
        return 3
    lines = compose_lines(command, proc.stdout, proc.stderr, proc.returncode, when)
    if len(lines) > MAX_LINES:
        print(f"Failed {name}: {len(lines)} lines is more than {MAX_LINES}; choose a narrower command", file=sys.stderr)
        return 4
    OUT.mkdir(parents=True, exist_ok=True)
    png, tmp = OUT / f"{name}.png", OUT / f".{name}.tmp.png"
    render(lines, tmp)
    if tmp.stat().st_size > MAX_BYTES:
        tmp.unlink()
        print(f"Failed {name}: image over 500 KB; the existing image is kept", file=sys.stderr)
        return 4
    tmp.replace(png)  # the old image is replaced only now, after a successful capture
    raw = [lines[0][1], *proc.stdout.splitlines(), *proc.stderr.splitlines(), lines[-2][1], lines[-1][1]]
    (OUT / f"{name}.txt").write_text("\n".join(raw) + "\n", encoding="utf-8")  # unwrapped, as captured
    print(f"Captured {name} ({png.stat().st_size // 1024} KB, exit code {proc.returncode})")
    return 0

if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
