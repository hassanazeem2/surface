"""Terminal UI helpers — colors, banner, output formatting."""

from __future__ import annotations

from surface import __version__ as VERSION

GITHUB_URL = "https://github.com/hassanazeem2/surface"


class C:
    RED = "\033[38;2;220;60;60m"
    TEAL = "\033[38;2;0;200;180m"
    DIM = "\033[38;2;100;110;120m"
    WHITE = "\033[38;2;230;235;240m"
    YELLOW = "\033[38;2;220;180;60m"
    ORANGE = "\033[38;2;220;120;50m"
    BOLD = "\033[1m"
    RESET = "\033[0m"


def teal(s: str) -> str:
    return f"{C.TEAL}{s}{C.RESET}"


def red(s: str) -> str:
    return f"{C.RED}{s}{C.RESET}"


def dim(s: str) -> str:
    return f"{C.DIM}{s}{C.RESET}"


def white(s: str) -> str:
    return f"{C.WHITE}{s}{C.RESET}"


def yellow(s: str) -> str:
    return f"{C.YELLOW}{s}{C.RESET}"


def orange(s: str) -> str:
    return f"{C.ORANGE}{s}{C.RESET}"


def bold(s: str) -> str:
    return f"{C.BOLD}{s}{C.RESET}"


def green(s: str) -> str:
    return f"\033[38;2;80;220;120m{s}{C.RESET}"


BANNER = f"""
{C.TEAL}
  ███████╗██╗   ██╗██████╗ ███████╗ █████╗  ██████╗███████╗
  ██╔════╝██║   ██║██╔══██╗██╔════╝██╔══██╗██╔════╝██╔════╝
  ███████╗██║   ██║██████╔╝█████╗  ███████║██║     █████╗
  ╚════██║██║   ██║██╔══██╗██╔══╝  ██╔══██║██║     ██╔══╝
  ███████║╚██████╔╝██║  ██║██║     ██║  ██║╚██████╗███████╗
  ╚══════╝ ╚═════╝ ╚═╝  ╚═╝╚═╝     ╚═╝  ╚═╝ ╚═════╝╚══════╝
{C.RESET}{C.DIM}  Attack Surface Intelligence Tool  ·  {GITHUB_URL}
  Powered by OpenOSINT  ·  v{VERSION}{C.RESET}
"""


def banner() -> None:
    print(BANNER)


def section(title: str) -> None:
    width = 60
    print(f"\n{C.TEAL}┌{'─' * (width - 2)}┐{C.RESET}")
    pad = (width - 2 - len(title)) // 2
    print(
        f"{C.TEAL}│{' ' * pad}{C.BOLD}{title}{C.RESET}"
        f"{C.TEAL}{' ' * (width - 2 - pad - len(title))}│{C.RESET}"
    )
    print(f"{C.TEAL}└{'─' * (width - 2)}┘{C.RESET}")


def task(label: str) -> None:
    print(f"  {C.TEAL}▸{C.RESET} {C.DIM}{label}...{C.RESET}", end="", flush=True)


def done(elapsed: float) -> None:
    print(f"  {C.DIM}[{elapsed:.1f}s]{C.RESET} {teal('✓')}")


def fail(msg: str = "") -> None:
    print(f"  {red('✗')} {dim(msg)}")


def skip_api(label: str, env_var: str, hint: str = "") -> None:
    print(f"\n  {yellow('!')} {dim(f'{env_var} not set — skipping {label}')}")
    if hint:
        print(f"  {dim(f'  {hint}')}")


def result_block(text: str) -> None:
    if not text or "error" in text.lower()[:20]:
        print(f"  {dim(text.strip()[:200] if text else 'No results')}")
        return
    for line in text.strip().splitlines():
        if line.strip():
            if line.strip().startswith("[+]"):
                print(f"  {C.TEAL}{line}{C.RESET}")
            else:
                print(f"  {dim(line)}")


def separator() -> None:
    print(f"\n  {C.DIM}{'─' * 56}{C.RESET}")


def disable_colors() -> None:
    for attr in dir(C):
        if not attr.startswith("_"):
            setattr(C, attr, "")
