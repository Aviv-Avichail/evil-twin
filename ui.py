"""
ui.py — Shared terminal UI: logging setup, headers, tables, prompts.

Every user-facing string in scanner.py and defender.py goes through here, so
the look and feel can be changed in one place.

Design:
  - File log keeps every DEBUG message with timestamps (for diagnostics).
  - Stdout shows INFO+ only, prefixed with a small status glyph, no timestamps.
  - Tables and prompts are plain print() — never log records — so they appear
    cleanly without level prefixes.
"""

import logging
import sys
from typing import Callable, Optional, Tuple


# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------


_STDOUT_FORMAT = "[*] %(message)s"
_FILE_FORMAT = "%(asctime)s [%(levelname)s] %(message)s"
_FILE_DATEFMT = "%H:%M:%S"


def configure_logging(log_file: str, logger_name: str = "scanner") -> logging.Logger:
    """Two-handler setup: DEBUG to file, INFO to stdout with a clean prefix.

    Call once at program start. Returns the configured logger.
    """
    logger = logging.getLogger(logger_name)
    logger.setLevel(logging.DEBUG)
    # Wipe any pre-existing handlers in case configure_logging() is called twice.
    logger.handlers.clear()
    logger.propagate = False

    file_h = logging.FileHandler(log_file, mode="w")
    file_h.setLevel(logging.DEBUG)
    file_h.setFormatter(logging.Formatter(_FILE_FORMAT, datefmt=_FILE_DATEFMT))
    logger.addHandler(file_h)

    stream_h = logging.StreamHandler(sys.stdout)
    stream_h.setLevel(logging.INFO)
    stream_h.setFormatter(logging.Formatter(_STDOUT_FORMAT))
    logger.addHandler(stream_h)

    return logger


# ---------------------------------------------------------------------------
# Headers, status lines, prompts
# ---------------------------------------------------------------------------


_LINE_WIDTH = 72


def header(title: str) -> None:
    """Print a phase/section header that visually separates stages."""
    bar = "─" * _LINE_WIDTH
    print(f"\n{bar}")
    print(f"  {title}")
    print(f"{bar}")


def note(message: str) -> None:
    """Neutral informational line (no log timestamp)."""
    print(f"  {message}")


def hint(message: str) -> None:
    """Tip / next-step suggestion, shown indented."""
    print(f"    » {message}")


def warn(message: str) -> None:
    """User-facing warning that's worth seeing immediately."""
    print(f"  [!] {message}")


def success(message: str) -> None:
    """Positive confirmation line."""
    print(f"  [+] {message}")


# ---------------------------------------------------------------------------
# Tables
# ---------------------------------------------------------------------------


def print_table(headers: list, widths: list, rows: list) -> None:
    """Print a left-aligned plain-text table.

    headers : column titles
    widths  : column widths (>= len(header))
    rows    : list of lists/tuples of strings; row length must match headers
    """
    assert len(headers) == len(widths)
    fmt = "  " + "  ".join(f"{{:<{w}}}" for w in widths)
    sep = "  " + "  ".join("-" * w for w in widths)
    print(fmt.format(*headers))
    print(sep)
    for row in rows:
        cells = [str(c) for c in row]
        # Truncate over-long cells so the table doesn't get torn apart.
        cells = [
            (c if len(c) <= w else c[: max(1, w - 1)] + "…")
            for c, w in zip(cells, widths)
        ]
        print(fmt.format(*cells))


# ---------------------------------------------------------------------------
# Input prompts
# ---------------------------------------------------------------------------


def confirm(question: str, default_yes: bool = True) -> bool:
    """Y/n prompt that respects the default on empty input."""
    suffix = "[Y/n]" if default_yes else "[y/N]"
    try:
        raw = input(f"\n  {question} {suffix} ").strip().lower()
    except (KeyboardInterrupt, EOFError):
        print()  # newline after ^C/^D
        return False
    if not raw:
        return default_yes
    return raw in ("y", "yes")


def select_with_rescan(
    items: list,
    item_name: str,
    formatter: Callable[[object], str],
) -> Tuple[str, Optional[object]]:
    """Numbered picker with rescan/quit and confirmation.

    Returns:
      ("select", item)  — user confirmed a choice
      ("rescan", None)  — user wants to scan again
    Exits the process on 'q' or Ctrl-C/EOF (consistent with the old behaviour).
    """
    last = len(items) - 1
    while True:
        try:
            raw = input(
                f"\n  Select {item_name} [0-{last}], r=rescan, q=quit > "
            ).strip().lower()
        except (KeyboardInterrupt, EOFError):
            print()
            sys.exit(0)

        if raw == "q":
            print("  Quitting.")
            sys.exit(0)
        if raw == "r":
            return "rescan", None
        if not raw.isdigit():
            warn(f"Enter 0-{last}, r, or q.")
            continue
        idx = int(raw)
        if not (0 <= idx <= last):
            warn(f"Out of range — enter 0-{last}.")
            continue

        chosen = items[idx]
        print(f"  → {formatter(chosen)}")
        if confirm(f"Confirm {item_name}?"):
            return "select", chosen
        # Otherwise fall through and let them pick again.


# ---------------------------------------------------------------------------
# Demo — `python3 ui.py` previews every helper without needing root or radios.
# ---------------------------------------------------------------------------


def _demo() -> None:
    header("UI Demo · headers, tables, status lines")
    note("This is a `note` — neutral, indented one space.")
    success("This is a `success` — used for [+] confirmations.")
    warn("This is a `warn` — used for [!] problems and hints.")
    hint("This is a `hint` — extra suggestion, indented further.")

    header("Sample network table")
    note("3 networks  |  1 open  |  0 hidden  (sorted by signal strength)")
    print()
    print_table(
        headers=["#", "SSID", "BSSID", "CH", "RSSI", "Security"],
        widths=[3, 28, 17, 3, 4, 8],
        rows=[
            [0, "Lolzers", "4e:d8:a1:59:86:4d", 11, "-20", "WPA2"],
            [1, "FreeWiFi", "aa:bb:cc:dd:ee:ff", 6, "-55", "Open"],
            [2, "<Hidden>", "12:34:56:78:9a:bc", 1, "-78", "WPA2"],
        ],
    )

    header("Prompts (interactive — type something or Ctrl-C to skip)")
    try:
        picked = confirm("Try a confirm prompt now?", default_yes=True)
        note(f"You answered: {picked}")
        if picked:
            action, item = select_with_rescan(
                items=["alpha", "beta", "gamma"],
                item_name="word",
                formatter=lambda s: f"the word '{s}'",
            )
            note(f"select_with_rescan returned: ({action!r}, {item!r})")
    except SystemExit:
        # select_with_rescan calls sys.exit on q; we want demo to continue.
        note("(select_with_rescan exited — skipping)")


if __name__ == "__main__":
    _demo()
