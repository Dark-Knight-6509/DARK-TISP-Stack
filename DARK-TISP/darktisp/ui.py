"""Terminal output: colours, banners, step/status lines and simple tables."""
from __future__ import annotations

import os
import sys
import time

from darktisp import __version__


def _enable_vt() -> bool:
    if not sys.stdout.isatty() or os.environ.get("NO_COLOR"):
        return False
    if os.name != "nt":
        return True
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32
        handle = kernel32.GetStdHandle(-11)
        mode = ctypes.c_uint32()
        if not kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            return False
        return bool(kernel32.SetConsoleMode(handle, mode.value | 0x0004))
    except Exception:
        return False


_COLOR = _enable_vt()


def _c(code: str, text: str) -> str:
    return f"\033[{code}m{text}\033[0m" if _COLOR else text


def red(t: str) -> str: return _c("31", t)
def green(t: str) -> str: return _c("32", t)
def yellow(t: str) -> str: return _c("33", t)
def cyan(t: str) -> str: return _c("36", t)
def bold(t: str) -> str: return _c("1", t)
def dim(t: str) -> str: return _c("2", t)


BANNER = r"""
 ____    _    ____  _  __     _____ ___ ____  ____
|  _ \  / \  |  _ \| |/ /    |_   _|_ _/ ___||  _ \
| | | |/ _ \ | |_) | ' /_____  | |  | |\___ \| |_) |
| |_| / ___ \|  _ <| . \_____| | |  | | ___) |  __/
|____/_/   \_\_| \_\_|\_\      |_| |___|____/|_|
"""


def banner() -> None:
    print(cyan(BANNER))
    print(bold(f"  DARK-TISP v{__version__}  -  Threat Intelligence Sharing Platform toolkit"))
    print(dim("  deploy | integrate | bootstrap | validate | analyse | report"))
    print()


_section_no = 0


def section(title: str) -> None:
    global _section_no
    _section_no += 1
    print()
    print(bold(cyan(f"[{_section_no:02d}] {title}")))


def step(msg: str) -> None:
    print(f"  {cyan('>')} {msg}", flush=True)


def ok(msg: str) -> None:
    print(f"  {green('OK')}   {msg}", flush=True)


def warn(msg: str) -> None:
    print(f"  {yellow('WARN')} {msg}", flush=True)


def fail(msg: str) -> None:
    print(f"  {red('FAIL')} {msg}", flush=True)


def info(msg: str) -> None:
    print(f"       {dim(msg)}", flush=True)


def table(rows: list[list[str]], headers: list[str]) -> None:
    widths = [len(h) for h in headers]
    for row in rows:
        for i, cell in enumerate(row):
            widths[i] = max(widths[i], len(_strip(cell)))
    line = "  " + "  ".join(bold(h.ljust(widths[i])) for i, h in enumerate(headers))
    print(line)
    print("  " + "  ".join("-" * w for w in widths))
    for row in rows:
        print("  " + "  ".join(_pad(cell, widths[i]) for i, cell in enumerate(row)))


def _strip(s: str) -> str:
    out, skip = [], False
    for ch in s:
        if ch == "\033":
            skip = True
        elif skip and ch == "m":
            skip = False
        elif not skip:
            out.append(ch)
    return "".join(out)


def _pad(s: str, width: int) -> str:
    return s + " " * (width - len(_strip(s)))


def status_word(state: str) -> str:
    s = state.lower()
    if s in ("healthy", "pass", "ok", "running", "accepted", "exited(0)"):
        return green(state)
    if s in ("starting", "warn", "skip", "pending", "created"):
        return yellow(state)
    return red(state)


class Timer:
    def __init__(self) -> None:
        self.start = time.monotonic()

    @property
    def elapsed(self) -> float:
        return time.monotonic() - self.start

    def human(self) -> str:
        s = int(self.elapsed)
        return f"{s // 60}m{s % 60:02d}s" if s >= 60 else f"{s}s"


def confirm(question: str, default: bool = False) -> bool:
    if not sys.stdin.isatty():
        return default
    suffix = " [Y/n] " if default else " [y/N] "
    try:
        answer = input(f"  {yellow('?')} {question}{suffix}").strip().lower()
    except EOFError:
        return default
    if not answer:
        return default
    return answer in ("y", "yes")
