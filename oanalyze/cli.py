from .common import *  # noqa: F401,F403
from .modules import mod_atbash_affine, mod_auto, mod_caesar, mod_encoding, mod_entropy, mod_freq, mod_hash_crack, mod_hash_id, mod_ic, mod_kasiski, mod_patterns, mod_railfence, mod_rot, mod_substitution, mod_vigenere, mod_xor_brute
from .ui import C, DLINE, banner, color, pause, rpad, show_help




# ══════════════════════════════════════════════════════════════════════════════
#  MAIN MENU
# ══════════════════════════════════════════════════════════════════════════════

MENU_ITEMS = [
    ("01", "Frequency Analysis",      "Letter frequency + English comparison",         mod_freq),
    ("02", "Index of Coincidence",    "Detect mono vs polyalphabetic cipher",          mod_ic),
    ("03", "Kasiski Test",            "Trigram-based Vigenere key-length finder",      mod_kasiski),
    ("04", "Vigenere Breaker",        "Auto-crack with IC + chi² optimisation",        mod_vigenere),
    ("05", "Caesar Breaker",          "All 26 shifts ranked by chi²",                 mod_caesar),
    ("06", "Substitution Cracker",    "Hill-climbing monoalphabetic solver",           mod_substitution),
    ("07", "ROT-N Analyzer",          "Inspect all 25 rotations at once",              mod_rot),
    ("08", "Rail Fence Decoder",      "Transposition cipher brute-force solver",       mod_railfence),
    ("09", "Atbash / Affine",         "Classic symmetric substitution tools",          mod_atbash_affine),
    ("10", "Hash Identifier",         "Signature-based hash type detection",           mod_hash_id),
    ("11", "Hash Cracker",            "Dictionary + brute force attack",               mod_hash_crack),
    ("12", "Pattern Detector",        "N-grams, repeats, word-length distribution",    mod_patterns),
    ("13", "Entropy Analyzer",        "Shannon entropy + byte distribution",           mod_entropy),
    ("14", "Encoding Detector",       "Base64/32/16/Hex/URL/Binary/Morse detect",      mod_encoding),
    ("15", "Auto Analyze",            "Full automated pipeline with verdict",        mod_auto),
    ("16", "XOR Brute-Force",         "Single-byte XOR key recovery",                  mod_xor_brute),
]



def main_menu():
    while True:
        banner()
        # Column layout
        half = (len(MENU_ITEMS) + 1) // 2
        for i in range(half):
            left  = MENU_ITEMS[i]
            right = MENU_ITEMS[i + half] if i + half < len(MENU_ITEMS) else None
            l_str = (
                f"  {color(f'[{left[0]}]', C.GREEN):<14}"
                f"{color(left[1], C.WHITE):<25}"
                f"{color('─ ' + left[2], C.DIM)}"
            )
            r_str = ""
            if right:
                r_str = (
                    f"  {color(f'[{right[0]}]', C.GREEN if right[0] != '15' else C.YELLOW):<14}"
                    f"{color(right[1], C.WHITE):<25}"
                    f"{color('─ ' + right[2], C.DIM)}"
                )
            print(rpad(l_str, TERM_WIDTH // 2 + 30) + r_str)

        print()
        print(
            f"  {color('[H]', C.YELLOW):<9}{color('Help', C.WHITE):<25}{color('─ Usage guide & cryptanalysis reference', C.DIM)}"
        )
        print(
            f"  {color('[0]', C.RED):<9}{color('Exit', C.WHITE)}"
        )
        print(); print(DLINE)

        try:
            choice = input(color("[»] Select module: ", C.BOLDYELLOW)).strip().upper()
        except EOFError:
            print(color("\n\n  [✔] Goodbye! — owlsec.org\n", C.BOLDGREEN))
            sys.exit(0)

        if choice == "0":
            print(color("\n  [✔] Goodbye! — owlsec.org\n", C.BOLDGREEN))
            sys.exit(0)
        elif choice == "H":
            show_help()
            pause()
            continue

        matched = False
        for num, name, _, fn in MENU_ITEMS:
            if choice == num or choice == num.lstrip("0"):
                matched = True
                try:
                    fn()
                except KeyboardInterrupt:
                    print(color("\n  [!] Interrupted.", C.YELLOW))
                pause()
                break

        if not matched:
            print(color("  [✘] Invalid option. Choose 01–16, H, or 0.", C.BOLDRED))
            pause()




# ══════════════════════════════════════════════════════════════════════════════
#  ENTRY POINT
# ══════════════════════════════════════════════════════════════════════════════

def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="OAnalyze",
        description="OAnalyze v2.0.0 — Advanced Cryptanalysis Suite",
        formatter_class=argparse.RawTextHelpFormatter,
    )
    parser.add_argument(
        "-f", "--file",
        metavar="FILE",
        help="Analyse a text file non-interactively.",
    )
    parser.add_argument(
        "--crack",
        metavar="TEXT",
        help="Auto-crack a classical cipher (Caesar/Affine) + detect encoding.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="With --crack: emit JSON.",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI colour output.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version="OAnalyze 2.0.0 — owlsec.org",
    )
    return parser.parse_args()
