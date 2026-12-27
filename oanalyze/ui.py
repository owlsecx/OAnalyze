from .common import *  # noqa: F401,F403




# ══════════════════════════════════════════════════════════════════════════════
#  TERMINAL COLOUR / STYLE ENGINE
# ══════════════════════════════════════════════════════════════════════════════

class C:
    """ANSI colour codes — auto-disabled when output is redirected."""
    _tty = sys.stdout.isatty()

    RED     = "\033[91m"  if _tty else ""
    GREEN   = "\033[92m"  if _tty else ""
    YELLOW  = "\033[93m"  if _tty else ""
    BLUE    = "\033[94m"  if _tty else ""
    MAGENTA = "\033[95m"  if _tty else ""
    CYAN    = "\033[96m"  if _tty else ""
    WHITE   = "\033[97m"  if _tty else ""
    ORANGE  = "\033[38;5;214m" if _tty else ""
    BOLD    = "\033[1m"   if _tty else ""
    DIM     = "\033[2m"   if _tty else ""
    ITALIC  = "\033[3m"   if _tty else ""
    UNDER   = "\033[4m"   if _tty else ""
    RESET   = "\033[0m"   if _tty else ""

    # Compound combos
    BOLDCYAN    = BOLD + CYAN    if _tty else ""
    BOLDGREEN   = BOLD + GREEN   if _tty else ""
    BOLDRED     = BOLD + RED     if _tty else ""
    BOLDYELLOW  = BOLD + YELLOW  if _tty else ""
    BOLDWHITE   = BOLD + WHITE   if _tty else ""
    DIMWHITE    = DIM  + WHITE   if _tty else ""



def strip_ansi(s: str) -> str:
    return ANSI_RE.sub("", s)



def color(text: str, *codes: str) -> str:
    return "".join(codes) + str(text) + C.RESET



def visible_len(s: str) -> int:
    return len(strip_ansi(s))



def rpad(s: str, width: int, char: str = " ") -> str:
    """Right-pad a possibly ANSI-coloured string to visible width."""
    extra = width - visible_len(s)
    return s + char * max(extra, 0)


LINE = color("─" * TERM_WIDTH, C.CYAN)


DLINE = color("═" * TERM_WIDTH, C.CYAN)



def clear():
    os.system("cls" if os.name == "nt" else "clear")



def pause():
    try:
        input(color("\n  [↵] Press Enter to continue…", C.DIM + C.YELLOW))
    except (EOFError, KeyboardInterrupt):
        pass



def ph(title: str):
    """Print a page header."""
    print(); print(DLINE)
    print(color(f"  ◈  {title}", C.BOLD + C.CYAN))
    print(DLINE)



def sh(title: str):
    """Print a section header."""
    print()
    print(color(f"  ┌─ {title}", C.BOLD + C.YELLOW))
    print(color("  │", C.YELLOW))



def row(label: str, value: str, width: int = 22):
    """Print a labelled row inside a section."""
    lbl = rpad(color(label + " :", C.CYAN), width + len(C.CYAN) + len(C.RESET))
    print(f"  │  {lbl} {value}")



def alert(msg: str, lvl: str = "HIGH"):
    clr = {
        "HIGH": C.RED + C.BOLD,
        "MED":  C.ORANGE + C.BOLD,
        "LOW":  C.YELLOW + C.BOLD,
        "OK":   C.GREEN  + C.BOLD,
    }.get(lvl.upper(), C.WHITE)
    print(f"  {color(f'[!] {lvl}:', clr)} {color(msg, C.WHITE)}")



def gi(prompt: str = "[»] Input: ") -> str:
    try:
        return input(color(f"\n  {prompt}", C.CYAN + C.BOLD)).strip()
    except (EOFError, KeyboardInterrupt):
        return ""



def bar(value: float, max_val: float = 100.0, width: int = 35,
        clr: str = C.CYAN) -> str:
    """Return a filled progress bar string."""
    filled = int((value / max_val) * width) if max_val else 0
    filled = max(0, min(filled, width))
    return color("█" * filled, clr) + color("░" * (width - filled), C.DIM)



def spinner(msg: str, delay: float = 0.4):
    """Brief visual spinner for long operations."""
    if not sys.stdout.isatty():
        print(f"  {msg}")
        return
    frames = ["⠋","⠙","⠹","⠸","⠼","⠴","⠦","⠧","⠇","⠏"]
    for i, f in enumerate(frames * 2):
        print(f"\r  {color(f, C.CYAN)} {color(msg, C.DIM)}", end="", flush=True)
        time.sleep(delay / len(frames) / 2)
    print("\r" + " " * (len(msg) + 10) + "\r", end="", flush=True)




# ══════════════════════════════════════════════════════════════════════════════
#  BANNER & HELP
# ══════════════════════════════════════════════════════════════════════════════

def banner():
    clear()
    print(color(r"""
   ██████╗  █████╗ ███╗   ██╗ █████╗ ██╗  ██╗   ██╗███████╗███████╗
  ██╔═══██╗██╔══██╗████╗  ██║██╔══██╗██║  ╚██╗ ██╔╝╚══███╔╝██╔════╝
  ██║   ██║███████║██╔██╗ ██║███████║██║   ╚████╔╝   ███╔╝ █████╗
  ██║   ██║██╔══██║██║╚██╗██║██╔══██║██║    ╚██╔╝   ███╔╝  ██╔══╝
  ╚██████╔╝██║  ██║██║ ╚████║██║  ██║███████╗██║   ███████╗███████╗
   ╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═══╝╚═╝  ╚═╝╚══════╝╚═╝   ╚══════╝╚══════╝
""", C.CYAN))
    print(color("             Advanced Cryptanalysis Suite  ·  v2.0.0", C.BOLD + C.MAGENTA))
    print(color("  Freq · IC · Kasiski · Vigenere · Substitution · Affine · Hash · Encoding", C.DIM + C.WHITE))
    print()
    print(
        color("  Author  : ", C.DIM + C.WHITE) + color("khaled.s.haddad", C.CYAN) +
        color("   ·   Website : ", C.DIM + C.WHITE) + color("owlsec.org", C.CYAN)
    )
    print(DLINE); print()



def show_help():
    W = TERM_WIDTH
    border = color("║", C.CYAN)
    def hline(ch="═"):
        return color("╠" + ch*W + "╣", C.CYAN)

    print()
    print(color("╔" + "═"*W + "╗", C.CYAN))
    title = "  OAnalyze v2.0.0 — Help & Usage Guide  "
    print(border + rpad(color(title, C.BOLD + C.WHITE), W) + border)
    print(hline())

    sections = [
        ("DESCRIPTION", [
            "OAnalyze is a professional cryptanalysis toolkit for classical and",
            "semi-modern ciphers. It is designed to run as a standalone tool inside",
            "a Debian-based OS environment.",
        ]),
        ("MENU OPTIONS", [
            "[01] Frequency Analysis    — Letter frequency + English comparison",
            "[02] Index of Coincidence  — Detect mono/polyalphabetic ciphers",
            "[03] Kasiski Test          — Trigram-based Vigenere key-length finder",
            "[04] Vigenere Breaker      — Auto-crack with IC + chi² optimisation",
            "[05] Caesar Breaker        — All 26 shifts + chi² ranking",
            "[06] Substitution Cracker  — Hill-climbing monoalphabetic solver",
            "[07] ROT-N Analyzer        — Inspect all 25 rotations at once",
            "[08] Rail Fence Decoder    — Transposition cipher solver",
            "[09] Atbash / Affine       — Classic substitution cipher tools",
            "[10] Hash Identifier       — Pattern-based hash detection",
            "[11] Hash Cracker          — Dictionary + brute force attack",
            "[12] Pattern Detector      — N-grams, repeats, word lengths",
            "[13] Entropy Analyzer      — Shannon entropy + byte distribution",
            "[14] Encoding Detector     — Base64/32/16/Hex/URL detection & decode",
            "[15] Auto Analyze          — Full multi-module pipeline with verdict",
            "[16] XOR Brute-Force       — Recover single-byte XOR key (hex or raw input)",
        ]),
        ("CRYPTANALYSIS QUICK GUIDE", [
            "IC ≈ 0.065 → English plaintext or monoalphabetic cipher",
            "IC ≈ 0.052 → Possible simple/affine substitution",
            "IC ≈ 0.038 → Polyalphabetic (Vigenere) or random data",
            "Entropy > 7.5 → AES/modern cipher or compressed file",
            "Entropy < 4.0 → Highly structured / repetitive data",
            "Kasiski finds repeated trigrams → GCD gives key length hints",
            "Hill-climber runs ~5 000 swaps → best English fitness wins",
        ]),
        ("CLI USAGE", [
            "python3 OAnalyze.py              — interactive TUI menu",
            "python3 OAnalyze.py -f file.txt  — analyse file non-interactively",
            "python3 OAnalyze.py --help       — this message",
        ]),
        ("DISCLAIMER", [
            "Use OAnalyze only on ciphertext you own or are authorised to analyse.",
            "The author accepts no liability for misuse. Respect local laws.",
        ]),
    ]

    for title_s, lines in sections:
        hl = f"  ┌─ {title_s}"
        print(border + rpad(color(hl, C.YELLOW + C.BOLD), W) + border)
        for line in lines:
            p = f"  │  {line}"
            print(border + rpad(color(p, C.WHITE), W) + border)
        blank = border + " " * W + border
        print(blank)

    print(color("╚" + "═"*W + "╝", C.CYAN)); print()




# ══════════════════════════════════════════════════════════════════════════════
#  EXPORT HELPERS
# ══════════════════════════════════════════════════════════════════════════════

def export_results(data: dict, prefix: str = "oanalyze"):
    """Offer JSON / TXT export of analysis results."""
    print()
    try:
        c = input(color("  [?] Export results? [J]SON / [T]XT / [N]o : ", C.YELLOW)).strip().upper()
    except (EOFError, KeyboardInterrupt):
        return
    if c not in ("J", "T"):
        return
    ts  = datetime.now().strftime("%Y%m%d_%H%M%S")
    ext = "json" if c == "J" else "txt"
    fn  = f"{prefix}_{ts}.{ext}"
    try:
        with open(fn, "w", encoding="utf-8") as fh:
            if c == "J":
                json.dump(data, fh, indent=2, ensure_ascii=False, default=str)
            else:
                for k, v in data.items():
                    fh.write(f"{k}: {v}\n")
        print(color(f"  [✔] Saved → {fn}", C.BOLDGREEN))
    except OSError as e:
        print(color(f"  [✘] Could not save: {e}", C.BOLDRED))
