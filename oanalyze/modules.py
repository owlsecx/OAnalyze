from .common import *  # noqa: F401,F403
from .analysis import crack_hash, detect_encoding, find_patterns, identify_hash
from .crypto import _apply_key, affine_decrypt, atbash, caesar_decrypt, chi_squared, crack_affine, crack_vigenere_key, entropy, fitness_score, freq_caesar_crack, hill_climb_substitution, index_of_coincidence, kasiski_test, letter_freq, rail_fence_decode, rot_n, vigenere_decrypt
from .ui import C, LINE, alert, bar, color, export_results, gi, ph, row, rpad, sh, spinner, strip_ansi




# ══════════════════════════════════════════════════════════════════════════════
#  MODULE IMPLEMENTATIONS
# ══════════════════════════════════════════════════════════════════════════════

# ── 01 Frequency Analysis ─────────────────────────────────────────────────────
def mod_freq():
    ph("01 · Frequency Analysis — Letter Distribution")
    text = gi("Enter ciphertext: ")
    if not text:
        return
    freq = letter_freq(text)
    if all(v == 0 for v in freq.values()):
        alert("No letters found in input.", "HIGH"); return

    letters = [c for c in text.upper() if c.isalpha()]
    total   = len(letters)
    counts  = collections.Counter(letters)

    sh(f"Letter Frequency  ({total} letters)")
    hdr = (
        rpad(color("LETTER", C.DIM), 12) +
        rpad(color("COUNT",  C.DIM), 9) +
        rpad(color("FREQ%",  C.DIM), 10) +
        rpad(color("BAR (yours / English)", C.DIM), 55)
    )
    print(f"  │  {hdr}")
    print(color("  │  " + "─" * 72, C.DIM))

    sorted_letters = sorted(string.ascii_uppercase, key=lambda c: -freq.get(c, 0))
    for ch in sorted_letters:
        f   = freq.get(ch, 0)
        cnt = counts.get(ch, 0)
        eng = EN_FREQ.get(ch, 0)
        if f == 0 and eng == 0:
            continue
        diff      = f - eng
        diff_clr  = C.RED if abs(diff) > 4 else (C.GREEN if abs(diff) < 1 else C.YELLOW)
        your_bar  = bar(f, 20.0, 20, C.BLUE)
        en_bar    = bar(eng, 20.0, 20, C.DIM)
        diff_str  = f"{'+' if diff>=0 else ''}{diff:.2f}%"
        print(
            f"  │  {color(ch, C.BOLDCYAN):<11}"
            f"{color(str(cnt), C.WHITE):<9}"
            f"{color(f'{f:.2f}%', diff_clr):<14}"
            f"{your_bar} {color('vs', C.DIM)} {en_bar}  {color(diff_str, diff_clr)}"
        )

    sh("Comparison with English")
    max_diff    = max(abs(freq.get(c, 0) - EN_FREQ[c]) for c in string.ascii_uppercase)
    non_zero    = [c for c in freq if freq[c] > 0]
    least_freq  = min(non_zero, key=freq.get) if non_zero else "?"
    most_freq   = max(freq, key=freq.get)
    likely      = "English-like" if max_diff < 5 else "Shifted/Substituted"

    row("Most frequent",   color(most_freq,  C.BOLDGREEN))
    row("Least frequent",  color(least_freq, C.DIM))
    row("Max EN deviation",color(f"{max_diff:.2f}%", C.YELLOW))
    row("Assessment",      color(likely, C.MAGENTA + C.BOLD))
    row("Chi-squared",     color(f"{chi_squared(freq):.2f}", C.WHITE))
    row("IC",              color(f"{index_of_coincidence(text):.5f}", C.WHITE))

    export_results({
        "input": text,
        "frequencies": {k: round(v, 3) for k, v in freq.items()},
        "assessment":  likely,
        "chi_squared": round(chi_squared(freq), 2),
        "ic":          round(index_of_coincidence(text), 5),
    }, "oanalyze_freq")



# ── 02 Index of Coincidence ───────────────────────────────────────────────────
def mod_ic():
    ph("02 · Index of Coincidence — Cipher-Type Detection")
    text = gi("Enter ciphertext: ")
    if not text:
        return
    letters = [c for c in text.upper() if c.isalpha()]
    if not letters:
        alert("No letters found in input.", "HIGH"); return

    ic = index_of_coincidence(text)

    sh("Index of Coincidence")
    row("Text length",  color(f"{len(letters)} letters", C.WHITE))
    row("IC (overall)", color(f"{ic:.5f}", C.BOLDCYAN))
    print()
    print(f"  │  {color('Reference values:', C.CYAN)}")
    print(f"  │    {color('0.0655', C.GREEN)} → English plaintext")
    print(f"  │    {color('0.0527', C.YELLOW)} → Monoalphabetic cipher")
    print(f"  │    {color('0.0385', C.RED)} → Polyalphabetic / random")

    if   ic >= 0.060: assess = color("Likely PLAINTEXT or monoalphabetic cipher", C.BOLDGREEN)
    elif ic >= 0.050: assess = color("Possibly Caesar / ROT / simple substitution", C.BOLDYELLOW)
    elif ic >= 0.043: assess = color("Possibly Vigenere with short key",            C.ORANGE + C.BOLD)
    else:             assess = color("Polyalphabetic / Random / Modern cipher",      C.BOLDRED)

    row("Assessment", assess)

    if len(letters) > 20:
        sh("IC by Assumed Key Length")
        print(f"  │  {rpad(color('KEY LEN', C.DIM),12)} {rpad(color('AVG IC',C.DIM),14)} {color('INDICATOR',C.DIM)}")
        print(color("  │  " + "─" * 50, C.DIM))
        ic_table = {}
        for kl in range(1, min(15, len(letters) // 4 + 1)):
            cols       = ["".join(letters[i::kl]) for i in range(kl)]
            valid_cols = [c for c in cols if len(c) > 1]
            if not valid_cols:
                continue
            avg_ic       = sum(index_of_coincidence(c) for c in valid_cols) / len(valid_cols)
            ic_table[kl] = avg_ic
            bar_s        = bar(avg_ic, 0.07, 25, C.GREEN if avg_ic > 0.06 else C.YELLOW)
            hint         = color("  ← strong candidate!", C.BOLDGREEN) if avg_ic > 0.060 else ""
            print(f"  │  {color(str(kl), C.CYAN):<12} {color(f'{avg_ic:.5f}', C.WHITE):<14} {bar_s}{hint}")

    export_results({
        "input":    text,
        "ic":       round(ic, 5),
        "letters":  len(letters),
        "assessment": strip_ansi(assess),
    }, "oanalyze_ic")



# ── 03 Kasiski Test ───────────────────────────────────────────────────────────
def mod_kasiski():
    ph("03 · Kasiski Test — Find Vigenere Key Length")
    text = gi("Enter ciphertext: ")
    if not text:
        return
    alpha = "".join(c.upper() for c in text if c.isalpha())
    if len(alpha) < 20:
        alert("Need at least 20 letters for the Kasiski test.", "HIGH"); return

    spinner("Analysing trigrams…", 0.6)
    factors, repeats = kasiski_test(alpha)

    sh(f"Repeated Trigrams  ({len(repeats)} found)")
    if repeats:
        for tri, positions in list(repeats.items())[:12]:
            dists = [positions[i+1] - positions[i] for i in range(len(positions)-1)]
            print(
                f"  │  {color(tri, C.BOLDCYAN):<12} "
                f"positions: {color(str(positions[:6]), C.WHITE):<32} "
                f"Δ: {color(str(dists), C.DIM)}"
            )
    else:
        print(color("  │  [–] No repeated trigrams found", C.DIM))

    if factors:
        sh("Probable Key Lengths  (by factor frequency)")
        print(f"  │  {rpad(color('KEY LEN',C.DIM),12)} {rpad(color('SCORE',C.DIM),10)} {color('BAR',C.DIM)}")
        print(color("  │  " + "─" * 50, C.DIM))
        max_score = factors[0][1] if factors else 1
        for f_val, score in factors[:10]:
            b        = bar(score, max_score, 28, C.BLUE)
            hint     = color("  ← most likely!", C.BOLDGREEN) if f_val == factors[0][0] else ""
            print(f"  │  {color(str(f_val), C.BOLDCYAN):<12} {color(str(score), C.WHITE):<10} {b}{hint}")

        best_kl = factors[0][0]
        print(f"\n  {color('Best guess key length:', C.BOLDYELLOW)} {color(str(best_kl), C.BOLDGREEN + C.BOLD)}")
    else:
        print(color("\n  [–] Could not determine key length", C.DIM))

    export_results({
        "input":                text,
        "repeated_trigrams":    len(repeats),
        "probable_key_lengths": [f for f, _ in factors[:5]],
    }, "oanalyze_kasiski")



# ── 04 Vigenere Breaker ───────────────────────────────────────────────────────
def mod_vigenere():
    ph("04 · Vigenere Breaker — Auto-crack Polyalphabetic Cipher")
    text = gi("Enter ciphertext: ")
    if not text:
        return
    alpha = "".join(c.upper() for c in text if c.isalpha())
    if len(alpha) < 30:
        alert("Need at least 30 letters for reliable Vigenere analysis.", "HIGH"); return

    spinner("Running Kasiski + IC sweep…", 0.8)

    factors, _ = kasiski_test(alpha)
    ic_scores  = {}
    max_kl     = min(20, len(alpha) // 4)
    for kl in range(2, max_kl + 1):
        cols  = ["".join(alpha[i::kl]) for i in range(kl)]
        valid = [c for c in cols if len(c) > 1]
        if not valid:
            continue
        ic_scores[kl] = sum(index_of_coincidence(c) for c in valid) / len(valid)

    if not ic_scores:
        alert("Not enough data to determine key length.", "HIGH"); return

    best_kl_ic = max(ic_scores, key=ic_scores.get)
    best_kl_k  = factors[0][0] if factors else best_kl_ic
    guessed_kl = (
        best_kl_ic
        if abs(ic_scores.get(best_kl_ic, 0) - 0.065) <= abs(ic_scores.get(best_kl_k, 0) - 0.065)
        else best_kl_k
    )

    sh("Key Length Analysis")
    row("Kasiski best",     color(str(best_kl_k), C.WHITE))
    row("IC best",          color(f"{best_kl_ic}  (IC={ic_scores.get(best_kl_ic,0):.4f})", C.WHITE))
    row("Using key length", color(str(guessed_kl), C.BOLDGREEN))

    override = gi(f"Override key length? (Enter to use {guessed_kl}): ")
    if override:
        try:
            val = int(override)
            if val >= 1:
                guessed_kl = val
            else:
                alert("Key length must be ≥ 1; using auto-detected value.", "LOW")
        except ValueError:
            alert("Invalid input; using auto-detected key length.", "LOW")

    spinner(f"Cracking key of length {guessed_kl}…", 0.6)
    key       = crack_vigenere_key(alpha, guessed_kl)
    decrypted = vigenere_decrypt(text, key)

    sh("Results")
    row("Guessed Key",      color(key, C.BOLDGREEN))
    row("IC of plaintext",  color(f"{index_of_coincidence(decrypted):.4f}", C.WHITE))
    result_ic = index_of_coincidence(decrypted)
    quality   = color("Good — English-like", C.GREEN) if result_ic > 0.055 else color("Uncertain", C.YELLOW)
    row("Quality",          quality)
    print(f"\n  {color('Decrypted preview:', C.CYAN)}")
    for line in textwrap.wrap(decrypted[:400], width=TERM_WIDTH - 6):
        print(f"    {color(line, C.YELLOW)}")

    sh("Also Trying ±1 Key Lengths")
    for kl in [guessed_kl - 1, guessed_kl + 1]:
        if kl < 1:
            continue
        k2  = crack_vigenere_key(alpha, kl)
        d2  = vigenere_decrypt(text, k2)
        ic2 = index_of_coincidence(d2)
        print(
            f"  │  {color(f'Key len {kl}:', C.CYAN):<16} "
            f"key={color(k2, C.GREEN)}  IC={color(f'{ic2:.4f}',C.DIM)}  "
            f"{color(d2[:55], C.DIM)}"
        )

    export_results({
        "ciphertext":       text,
        "key_length":       guessed_kl,
        "key":              key,
        "decrypted":        decrypted[:1000],
        "result_ic":        round(result_ic, 4),
    }, "oanalyze_vigenere")



# ── 05 Caesar Breaker ─────────────────────────────────────────────────────────
def mod_caesar():
    ph("05 · Caesar Breaker — All Shifts Ranked by Chi²")
    text = gi("Enter ciphertext: ")
    if not text:
        return
    letters = [c for c in text.upper() if c.isalpha()]
    if not letters:
        alert("No letters found in input.", "HIGH"); return

    results = []
    for shift in range(26):
        dec   = caesar_decrypt(text, shift)
        freq  = letter_freq(dec)
        chi   = chi_squared(freq)
        ic    = index_of_coincidence(dec)
        fit   = fitness_score(dec)
        results.append((shift, chi, ic, fit, dec))
    results.sort(key=lambda x: x[1])

    sh("Top 5 Most Likely Decryptions")
    for rank, (shift, chi, ic, fit, dec) in enumerate(results[:5], 1):
        stars = color("★★★", C.BOLDGREEN) if chi < 50 else (color("★★ ", C.YELLOW) if chi < 150 else color("★  ", C.DIM))
        preview = dec[:70].replace("\n"," ")
        print(
            f"\n  {color(f'#{rank} Shift {shift:02d}', C.BOLDCYAN)} {stars} "
            f"χ²={color(f'{chi:.1f}',C.DIM)}  IC={color(f'{ic:.4f}',C.DIM)}"
        )
        print(f"     {color('│', C.DIM)} {color(preview, C.WHITE)}")

    best_shift, best_chi, best_ic, _, best_dec = results[0]
    sh("Best Decryption")
    row("Shift",      color(str(best_shift), C.BOLDGREEN))
    row("Chi-squared",color(f"{best_chi:.2f}", C.WHITE))
    row("IC",         color(f"{best_ic:.4f}", C.WHITE))
    print(f"\n  {color('Full plaintext:', C.CYAN)}")
    for line in textwrap.wrap(best_dec, width=TERM_WIDTH - 6):
        print(f"    {color(line, C.GREEN)}")

    export_results({
        "ciphertext": text,
        "best_shift": best_shift,
        "decrypted":  best_dec,
        "chi_squared":round(best_chi, 2),
        "ic":         round(best_ic, 4),
        "all_shifts": [{"shift":s,"chi":round(c,2),"preview":d[:60]} for s,c,_,_,d in results],
    }, "oanalyze_caesar")



# ── 06 Substitution Cracker (Hill-Climb) ──────────────────────────────────────
def mod_substitution():
    ph("06 · Substitution Cracker — Hill-Climbing Solver")
    text = gi("Enter ciphertext: ")
    if not text:
        return
    if len([c for c in text if c.isalpha()]) < 40:
        alert("Need at least 40 letters for reliable hill-climbing.", "MED")

    tries_s = gi("Number of hill-climb attempts? [Default 5]: ") or "5"
    try:
        tries = max(1, min(int(tries_s), 50))
    except ValueError:
        tries = 5

    best_plain  = ""
    best_map    = {}
    best_score  = -1e9

    for t in range(tries):
        spinner(f"Run {t+1}/{tries}…", 0.3)
        key_map, plain, score = hill_climb_substitution(text, iterations=8000)
        if score > best_score:
            best_score = score
            best_plain = plain
            best_map   = key_map

    sh("Results")
    row("Best fitness",  color(f"{best_score:.2f}", C.WHITE))
    row("IC",            color(f"{index_of_coincidence(best_plain):.5f}", C.WHITE))
    row("Chi-squared",   color(f"{chi_squared(letter_freq(best_plain)):.2f}", C.WHITE))

    sh("Key Mapping (cipher → plain)")
    lines_per_row = 13
    items = sorted(best_map.items())
    for chunk_start in range(0, len(items), lines_per_row):
        chunk = items[chunk_start:chunk_start + lines_per_row]
        line  = "  │  " + "  ".join(
            f"{color(k, C.CYAN)}→{color(v, C.GREEN)}" for k, v in chunk
        )
        print(line)

    sh("Decrypted Preview")
    for line in textwrap.wrap(best_plain[:500], width=TERM_WIDTH - 6):
        print(f"  │  {color(line, C.YELLOW)}")

    print()
    override = gi("Manually swap two key letters? (e.g. 'AB' to swap A↔B, Enter to skip): ")
    if len(override) == 2 and all(c.isalpha() for c in override):
        a, b = override.upper()
        if a in best_map and b in best_map:
            best_map[a], best_map[b] = best_map[b], best_map[a]
            best_plain = _apply_key(text, best_map)
            print(f"\n  {color('Updated plaintext:', C.CYAN)}")
            for line in textwrap.wrap(best_plain[:500], width=TERM_WIDTH - 6):
                print(f"    {color(line, C.YELLOW)}")

    export_results({
        "ciphertext": text,
        "key_map":    best_map,
        "decrypted":  best_plain[:1000],
        "fitness":    round(best_score, 2),
        "ic":         round(index_of_coincidence(best_plain), 5),
    }, "oanalyze_substitution")



# ── 07 ROT-N Analyzer ────────────────────────────────────────────────────────
def mod_rot():
    ph("07 · ROT-N Analyzer — All Rotation Variants")
    text = gi("Enter ciphertext: ")
    if not text:
        return

    results = []
    for n in range(1, 26):
        rotated = rot_n(text, n)
        chi     = chi_squared(letter_freq(rotated))
        ic      = index_of_coincidence(rotated)
        results.append((n, chi, ic, rotated))
    results.sort(key=lambda x: x[1])

    sh("All ROT Variants (sorted by chi²)")
    print(f"  │  {rpad(color('ROT',C.DIM),8)} {rpad(color('χ²',C.DIM),12)} {rpad(color('IC',C.DIM),12)} {color('PREVIEW',C.DIM)}")
    print(color("  │  " + "─" * 65, C.DIM))
    for rank, (n, chi, ic, rotated) in enumerate(results):
        stars = color("✔", C.BOLDGREEN) if rank < 3 else color("·", C.DIM)
        row_c = C.WHITE if rank < 3 else C.DIM
        print(
            f"  │  {stars} {color(f'ROT-{n}', C.CYAN):<10} "
            f"{color(f'{chi:.1f}', row_c):<14} "
            f"{color(f'{ic:.4f}', row_c):<12} "
            f"{color(rotated[:45], row_c)}"
        )

    best_n, _, _, best_rot = results[0]
    sh(f"Best Match — ROT-{best_n}")
    for line in textwrap.wrap(best_rot, width=TERM_WIDTH - 6):
        print(f"  │  {color(line, C.GREEN)}")

    export_results({
        "input":      text,
        "best_rot":   best_n,
        "decrypted":  best_rot,
        "all_rots":   [{"rot":n,"chi":round(c,2),"preview":d[:50]} for n,c,_,d in results],
    }, "oanalyze_rot")



# ── 08 Rail Fence Decoder ────────────────────────────────────────────────────
def mod_railfence():
    ph("08 · Rail Fence Decoder — Transposition Cipher")
    text = gi("Enter ciphertext: ")
    if not text:
        return

    sh("Rail Fence Decode — All Rail Counts")
    best_chi   = float("inf")
    best_rails = 2
    best_plain = ""

    print(f"  │  {rpad(color('RAILS',C.DIM),10)} {rpad(color('χ²',C.DIM),12)} {color('PREVIEW',C.DIM)}")
    print(color("  │  " + "─" * 60, C.DIM))

    for rails in range(2, min(len(text), 15) + 1):
        decoded  = rail_fence_decode(text, rails)
        chi      = chi_squared(letter_freq(decoded))
        ic       = index_of_coincidence(decoded)
        stars    = color("✔", C.BOLDGREEN) if chi < best_chi else color("·", C.DIM)
        if chi < best_chi:
            best_chi   = chi
            best_rails = rails
            best_plain = decoded
        print(
            f"  │  {stars} {color(str(rails), C.CYAN):<10} "
            f"{color(f'{chi:.1f}',C.WHITE):<12} {color(decoded[:50], C.DIM)}"
        )

    sh(f"Best Result — {best_rails} Rails  (χ²={best_chi:.1f})")
    for line in textwrap.wrap(best_plain, width=TERM_WIDTH - 6):
        print(f"  │  {color(line, C.GREEN)}")

    manual = gi("Try specific rail count (Enter to skip): ")
    if manual.isdigit() and int(manual) >= 2:
        r       = int(manual)
        decoded = rail_fence_decode(text, r)
        print(f"\n  {color(f'Rail {r}:', C.CYAN)} {color(decoded, C.YELLOW)}")

    export_results({
        "input":       text,
        "best_rails":  best_rails,
        "decrypted":   best_plain,
        "chi_squared": round(best_chi, 2),
    }, "oanalyze_railfence")



# ── 09 Atbash / Affine ───────────────────────────────────────────────────────
def mod_atbash_affine():
    ph("09 · Atbash / Affine Cipher Tools")
    text = gi("Enter ciphertext: ")
    if not text:
        return

    sh("Atbash Decode")
    atb = atbash(text)
    print(f"  │  {color(atb[:200], C.YELLOW)}")
    row("IC",         color(f"{index_of_coincidence(atb):.5f}", C.WHITE))
    row("Chi-squared",color(f"{chi_squared(letter_freq(atb)):.2f}", C.WHITE))

    sh("Affine Cipher — Top 5 Candidates  (a, b with gcd(a,26)=1)")
    results = crack_affine(text)
    print(f"  │  {rpad(color('a',C.DIM),6)} {rpad(color('b',C.DIM),6)} {rpad(color('χ²',C.DIM),12)} {color('PREVIEW',C.DIM)}")
    print(color("  │  " + "─" * 65, C.DIM))
    for a_v, b_v, chi, dec in results[:5]:
        print(
            f"  │  {color(str(a_v), C.CYAN):<6} "
            f"{color(str(b_v), C.CYAN):<6} "
            f"{color(f'{chi:.1f}', C.WHITE):<12} "
            f"{color(dec[:50], C.YELLOW)}"
        )

    manual = gi("Manually enter a, b (e.g. '7 10'): ")
    if manual:
        parts = manual.split()
        if len(parts) == 2 and all(p.isdigit() for p in parts):
            a_m, b_m = int(parts[0]), int(parts[1])
            if gcd(a_m, 26) == 1:
                decoded = affine_decrypt(text, a_m, b_m)
                print(f"\n  {color('Affine decrypt:', C.CYAN)} {color(decoded[:200], C.GREEN)}")
            else:
                alert(f"gcd({a_m}, 26) ≠ 1 — invalid 'a' value for affine cipher.", "HIGH")

    export_results({
        "input":         text,
        "atbash":        atb,
        "affine_top":   [{"a":a,"b":b,"chi":round(c,2),"preview":d[:60]} for a,b,c,d in results[:5]],
    }, "oanalyze_atbash_affine")



# ── 10 Hash Identifier ───────────────────────────────────────────────────────
def mod_hash_id():
    ph("10 · Hash Identifier — Signature-Based Detection")
    text = gi("Enter hash: ")
    if not text:
        return

    matches  = identify_hash(text)
    hlen     = len(text.strip())
    is_hex   = bool(re.match(r'^[a-fA-F0-9]+$', text.strip()))
    ent      = entropy(text)

    sh("Hash Analysis")
    row("Hash value",   color(text[:80], C.WHITE))
    row("Length",       color(f"{hlen} characters", C.WHITE))
    row("Hex only",     color(str(is_hex), C.BOLDGREEN if is_hex else C.RED))
    row("Entropy",      color(f"{ent:.3f}", C.WHITE))

    sh(f"Possible Hash Types  ({len(matches)} match{'es' if len(matches)>1 else ''})")
    for i, match in enumerate(matches, 1):
        marker = color("  ← most likely", C.BOLDGREEN) if i == 1 else ""
        print(f"  │  {color(f'[{i}]', C.GREEN)} {color(match, C.BOLDCYAN)}{marker}")

    sh("Character Set Analysis")
    row("Uppercase",     str(any(c.isupper() for c in text)))
    row("Lowercase",     str(any(c.islower() for c in text)))
    row("Digits",        str(any(c.isdigit() for c in text)))
    row("Special chars", str(any(not c.isalnum() for c in text)))

    export_results({
        "hash": text, "length": hlen,
        "possible_types": matches, "is_hex": is_hex,
    }, "oanalyze_hash_id")



# ── 11 Hash Cracker ──────────────────────────────────────────────────────────
def mod_hash_crack():
    ph("11 · Hash Cracker — Dictionary + Brute Force")
    target = gi("Enter hash to crack: ")
    if not target:
        return

    matches = identify_hash(target)
    print(f"\n  {color('Detected type:', C.CYAN)} {color(', '.join(matches[:2]), C.YELLOW)}")

    print()
    print(f"  {color('[1]',C.GREEN)}  MD5")
    print(f"  {color('[2]',C.GREEN)}  SHA-1")
    print(f"  {color('[3]',C.GREEN)}  SHA-256")
    print(f"  {color('[4]',C.GREEN)}  SHA-512")
    print(f"  {color('[5]',C.GREEN)}  SHA-224")
    print(f"  {color('[6]',C.GREEN)}  SHA-384")
    ht_map = {"1":"md5","2":"sha1","3":"sha256","4":"sha512","5":"sha224","6":"sha384"}
    hc     = gi("Select hash type [1-6]: ")
    ht     = ht_map.get(hc, "md5")

    wordlist = gi("Wordlist path (Enter to skip): ")
    if not wordlist or not os.path.isfile(wordlist):
        wordlist = None
        print(color("  [*] No wordlist — using built-in common passwords + brute-force", C.DIM))

    brute_s = gi("Max brute-force length? [Default 4, Max 5]: ") or "4"
    try:
        brute_max = max(1, min(int(brute_s), 5))
    except ValueError:
        brute_max = 4

    print(color(f"\n  [*] Cracking {ht.upper()} hash…", C.YELLOW))
    t_start = time.time()
    result, tried, method = crack_hash(target, wordlist, ht, brute_max)
    elapsed = time.time() - t_start

    print(LINE)
    if result:
        print(color(f"\n  [✔] CRACKED!", C.BOLDGREEN))
        row("Hash",     color(target[:80], C.WHITE))
        row("Password", color(result, C.BOLDGREEN))
        row("Method",   color(method, C.CYAN))
        row("Tried",    color(f"{tried:,} combinations", C.WHITE))
        row("Time",     color(f"{elapsed:.2f}s", C.DIM))
    else:
        print(color(f"\n  [✘] Not cracked after {tried:,} attempts  ({elapsed:.2f}s)", C.BOLDRED))
        print(color("  Tip: Try a larger wordlist (e.g. rockyou.txt).", C.DIM))

    export_results({
        "hash": target, "type": ht, "cracked": result is not None,
        "password": "[REDACTED]" if result is not None else None, "method": method, "tried": tried,
        "time_seconds": round(elapsed, 2),
    }, "oanalyze_crack")



# ── 12 Pattern Detector ──────────────────────────────────────────────────────
def mod_patterns():
    ph("12 · Pattern Detector — N-Grams, Repeats & Structure")
    text = gi("Enter ciphertext: ")
    if not text:
        return

    patterns = find_patterns(text)
    words    = text.split()

    sh("Text Statistics")
    row("Total chars",  color(str(patterns["total_chars"]),   C.WHITE))
    row("Letters",      color(str(patterns["total_letters"]), C.WHITE))
    row("Digits",       color(str(patterns["total_digits"]),  C.WHITE))
    row("Spaces",       color(str(patterns["total_spaces"]),  C.WHITE))
    row("Unique chars", color(str(patterns["unique_chars"]),  C.WHITE))
    row("Avg word len", color(f"{patterns.get('avg_word_len',0):.1f}", C.WHITE))

    if words:
        sh("Word Length Distribution")
        wl = collections.Counter(len(w) for w in words)
        for wlen, cnt in sorted(wl.items()):
            b = bar(cnt, max(wl.values()), 30, C.BLUE)
            print(f"  │  {color(f'Len {wlen}', C.CYAN):<12} {color(str(cnt), C.WHITE):<8} {b}")

    if patterns.get("top_digrams"):
        sh("Top Digrams")
        for dg, cnt in list(patterns["top_digrams"].items())[:10]:
            hint = color("  [EN common]", C.BOLDGREEN) if dg in EN_BIGRAMS_SET else ""
            b    = bar(cnt, max(patterns["top_digrams"].values()), 20, C.BLUE)
            print(f"  │  {color(dg, C.BOLDCYAN):<8} {color(str(cnt), C.WHITE):<6} {b}{hint}")

    if patterns.get("top_trigrams"):
        sh("Top Trigrams")
        for tg, cnt in list(patterns["top_trigrams"].items())[:10]:
            hint = color("  [EN common]", C.BOLDGREEN) if tg in EN_TRIGRAMS_SET else ""
            b    = bar(cnt, max(patterns["top_trigrams"].values()), 20, C.BLUE)
            print(f"  │  {color(tg, C.BOLDCYAN):<8} {color(str(cnt), C.WHITE):<6} {b}{hint}")

    if patterns.get("top_quadgrams"):
        sh("Top Quadgrams")
        for qg, cnt in list(patterns["top_quadgrams"].items())[:8]:
            print(f"  │  {color(qg, C.BOLDCYAN):<10} {color(str(cnt), C.WHITE)}")

    if patterns.get("repeated_substrings"):
        sh("Repeated Substrings  (Kasiski hints)")
        for sub, cnt in list(patterns["repeated_substrings"].items())[:10]:
            print(f"  │  {color(repr(sub), C.CYAN):<22} {color(f'{cnt} occurrences', C.WHITE)}")

    export_results({"input": text, **patterns}, "oanalyze_patterns")



# ── 13 Entropy Analyzer ──────────────────────────────────────────────────────
def mod_entropy():
    ph("13 · Entropy Analyzer — Measure Randomness")
    text = gi("Enter text or ciphertext: ")
    if not text:
        return

    ent  = entropy(text)
    ic   = index_of_coincidence(text)
    freq = letter_freq(text)
    chi  = chi_squared(freq) if any(v > 0 for v in freq.values()) else 0.0

    if   ent < 3.0: ent_label = color("Very Low — highly repetitive/structured", C.GREEN)
    elif ent < 5.0: ent_label = color("Low — plain text",                         C.GREEN)
    elif ent < 6.5: ent_label = color("Medium — possibly encoded/shifted",        C.YELLOW)
    elif ent < 7.5: ent_label = color("High — compressed or encrypted",           C.ORANGE + C.BOLD)
    else:           ent_label = color("Very High — encrypted or random data",      C.BOLDRED)

    sh("Entropy Analysis")
    b_clr = C.RED if ent > 7 else (C.ORANGE if ent > 6 else (C.YELLOW if ent > 4 else C.GREEN))
    print(f"  │  [{bar(ent, 8.0, 42, b_clr)}] {color(f'{ent:.4f} / 8.0', C.BOLD)}")
    row("Entropy",      color(f"{ent:.4f}", C.WHITE))
    row("Assessment",   ent_label)
    row("IC",           color(f"{ic:.5f}", C.WHITE))
    row("Chi-squared",  color(f"{chi:.2f}", C.WHITE))
    row("Unique chars", color(f"{len(set(text))} / {len(text)} total", C.WHITE))

    sh("Character Class Distribution")
    total = len(text)
    cats  = {
        "Uppercase": sum(1 for c in text if c.isupper()),
        "Lowercase": sum(1 for c in text if c.islower()),
        "Digits":    sum(1 for c in text if c.isdigit()),
        "Spaces":    sum(1 for c in text if c == " "),
        "Special":   sum(1 for c in text if not c.isalnum() and c != " "),
    }
    for cat, cnt in cats.items():
        pct = cnt / total * 100 if total else 0
        b   = bar(pct, 100.0, 25, C.BLUE)
        print(f"  │  {rpad(color(cat + ':', C.CYAN), 16)} {color(f'{pct:.1f}%', C.WHITE):<10} {b}")

    # Byte frequency map
    sh("Byte Frequency Distribution (top 16)")
    byte_counts = collections.Counter(text.encode("utf-8", errors="replace"))
    top_bytes   = byte_counts.most_common(16)
    for byte_val, cnt in top_bytes:
        pct  = cnt / total * 100
        char = chr(byte_val) if 32 <= byte_val < 127 else "·"
        b    = bar(pct, max(v for _, v in top_bytes) / total * 100, 20, C.MAGENTA)
        print(
            f"  │  {color(f'0x{byte_val:02X}', C.CYAN)} "
            f"{color(repr(char), C.DIM):<8} "
            f"{color(str(cnt), C.WHITE):<8} {b} {color(f'{pct:.1f}%', C.DIM)}"
        )

    export_results({
        "input":       text,
        "entropy":     round(ent, 4),
        "ic":          round(ic, 5),
        "chi_squared": round(chi, 2),
        "assessment":  strip_ansi(ent_label),
    }, "oanalyze_entropy")



# ── 14 Encoding Detector ─────────────────────────────────────────────────────
def mod_encoding():
    ph("14 · Encoding Detector — Auto-Detect & Decode")
    text = gi("Enter encoded text: ")
    if not text:
        return

    spinner("Scanning for known encodings…", 0.5)
    results = detect_encoding(text)

    if not results:
        alert("No known encoding detected in input.", "LOW")
        print(color("  Hint: Input may be plaintext or an unknown custom encoding.", C.DIM))
        return

    sh(f"Detected Encodings  ({len(results)} found)")
    for i, r in enumerate(results, 1):
        conf_clr = C.BOLDGREEN if r["confidence"] > 85 else C.YELLOW
        print(f"\n  │  {color(f'[{i}]', C.GREEN)} {color(r['encoding'], C.BOLDCYAN)}  "
              f"Confidence: {color(str(r['confidence']) + '%', conf_clr)}")
        print(f"  │      Decoded: {color(r['decoded'][:120], C.YELLOW)}")

    best = results[0]
    print(f"\n  {color('Best guess:', C.BOLDCYAN)} {color(best['encoding'], C.BOLDGREEN)}")

    # Recursive detection
    if len(results) > 0 and best["decoded"]:
        recurse = gi("Try to detect encoding of decoded result? [Y/N]: ")
        if recurse.upper() == "Y":
            sub_results = detect_encoding(best["decoded"])
            if sub_results:
                print(color(f"\n  [+] Nested encoding found: {sub_results[0]['encoding']}", C.BOLDMAGENTA if hasattr(C,'BOLDMAGENTA') else C.MAGENTA))
                print(f"  Decoded: {color(sub_results[0]['decoded'][:200], C.GREEN)}")
            else:
                print(color("  [–] No further encoding detected.", C.DIM))

    export_results({
        "input":   text,
        "results": results,
    }, "oanalyze_encoding")



# ── 15 Auto Analyze ──────────────────────────────────────────────────────────
def mod_auto():
    ph("15 · Auto Analyze — Full Cryptanalysis Pipeline")
    text = gi("Enter ciphertext: ")
    if not text:
        return

    print(color("\n  [*] Running full analysis pipeline…", C.YELLOW))
    print(LINE)

    letters = [c for c in text.upper() if c.isalpha()]
    ent     = entropy(text)
    ic      = index_of_coincidence(text)
    freq    = letter_freq(text)
    chi     = chi_squared(freq) if any(v > 0 for v in freq.values()) else 0.0
    best_l  = max(freq, key=freq.get) if any(v > 0 for v in freq.values()) else "?"

    sh("Quick Stats")
    row("Length",     color(f"{len(text)} chars, {len(letters)} letters", C.WHITE))
    row("Entropy",    color(f"{ent:.4f}", C.RED if ent > 7 else (C.YELLOW if ent > 5 else C.GREEN)))
    row("IC",         color(f"{ic:.5f}",  C.GREEN if ic > 0.060 else (C.ORANGE if ic > 0.045 else C.RED)))
    row("Chi²",       color(f"{chi:.1f}", C.WHITE))
    row("Top letter", color(f"{best_l} ({freq.get(best_l,0):.1f}%)", C.WHITE))

    # Encoding check first
    enc_results = detect_encoding(text)
    if enc_results and enc_results[0]["confidence"] > 80:
        sh("Encoding Detected")
        r = enc_results[0]
        alert(f"{r['encoding']} detected (confidence {r['confidence']}%)", "OK")
        print(f"  Decoded: {color(r['decoded'][:150], C.BOLDGREEN)}")

    # Cipher-type verdict
    sh("Cipher Type Verdict")
    if ent > 7.5:
        alert("Very high entropy — likely AES/RSA or compressed binary data.", "HIGH")
    elif ic > 0.060:
        alert("IC near English — monoalphabetic cipher (Caesar / ROT / Substitution).", "MED")
        # Try Caesar
        shift, decrypted = freq_caesar_crack(text)
        row("Caesar guess", color(f"shift={shift} → {decrypted[:60]}", C.YELLOW))
        # Try Atbash
        atb = atbash(text)
        atb_ic = index_of_coincidence(atb)
        if atb_ic > 0.055:
            row("Atbash attempt", color(f"IC={atb_ic:.4f} → {atb[:60]}", C.YELLOW))
    elif ic > 0.045:
        alert("IC medium — possibly Vigenere with short key (2–5).", "MED")
        factors, _ = kasiski_test("".join(c.upper() for c in text if c.isalpha()))
        if factors:
            row("Key length hint", color(str(factors[0][0]), C.BOLDGREEN))
            key = crack_vigenere_key("".join(c.upper() for c in text if c.isalpha()), factors[0][0])
            dec = vigenere_decrypt(text, key)
            row("Vigenere guess", color(f"key={key} → {dec[:60]}", C.YELLOW))
    else:
        alert("Low IC — Vigenere with long key, transposition, or modern cipher.", "LOW")
        factors, _ = kasiski_test("".join(c.upper() for c in text if c.isalpha()))
        if factors:
            row("Kasiski hint", color(f"Key length ≈ {factors[0][0]}", C.WHITE))

    # Hash check
    stripped = text.strip()
    if re.match(r'^[a-fA-F0-9]{32,128}$', stripped):
        sh("Hash Candidate")
        hmatches = identify_hash(stripped)
        for m in hmatches[:3]:
            print(f"  │  {color('→', C.CYAN)} {color(m, C.YELLOW)}")

    # ROT-13 quick-check
    rot13_text = rot_n(text, 13)
    rot13_chi  = chi_squared(letter_freq(rot13_text))
    if rot13_chi < 80 and letters:
        sh("ROT-13 Quick Check")
        row("ROT-13 chi²", color(f"{rot13_chi:.1f} — plausible English", C.BOLDGREEN))
        print(f"  │  {color(rot13_text[:100], C.YELLOW)}")

    print(LINE)
    export_results({
        "input":      text,
        "entropy":    round(ent, 4),
        "ic":         round(ic, 5),
        "chi_squared":round(chi, 2),
        "top_letter": best_l,
        "encodings":  enc_results[:2] if enc_results else [],
    }, "oanalyze_auto")




# ══════════════════════════════════════════════════════════════════════════════
#  FILE ANALYSIS MODE
# ══════════════════════════════════════════════════════════════════════════════

def cli_crack(text: str, as_json: bool = False) -> int:
    """Scriptable cipher auto-crack: Caesar + Affine + encoding hint."""
    shift, caesar_pt = freq_caesar_crack(text)
    affine = crack_affine(text)[:3]
    enc = detect_encoding(text[:2000])
    if as_json:
        import json
        print(json.dumps({
            "input": text,
            "caesar": {"shift": shift, "plaintext": caesar_pt},
            "affine": [{"a": a, "b": b, "score": round(s, 3), "plaintext": t} for a, b, s, t in affine],
            "encodings": enc,
        }, ensure_ascii=False, indent=2))
        return 0
    print(color("  OAnalyze — auto-crack", C.CYAN + C.BOLD))
    print(f"  Caesar  : shift {shift} \u2192 {caesar_pt}")
    for a, b, s, t in affine:
        print(f"  Affine  : a={a} b={b} (chi\u00b2 {s:.1f}) \u2192 {t}")
    if enc:
        print(f"  Encoding: {enc[0]['encoding']} ({enc[0]['confidence']}%)")
    return 0


def analyse_file(path: str):
    """Non-interactive full analysis of a text file."""
    p = Path(path)
    if not p.exists():
        print(color(f"[✘] File not found: {path}", C.BOLDRED))
        sys.exit(1)
    if p.stat().st_size > 10 * 1024 * 1024:
        print(color("[!] File exceeds 10 MB limit.", C.YELLOW))
        sys.exit(1)
    text = p.read_text(encoding="utf-8", errors="replace")
    print(color(f"\n[+] Loaded: {path}  ({len(text)} bytes)", C.GREEN))
    # Run a trimmed version of auto-analyze inline
    ent  = entropy(text)
    ic   = index_of_coincidence(text)
    freq = letter_freq(text)
    chi  = chi_squared(freq)
    enc  = detect_encoding(text[:2000])  # first 2 KB for encoding check
    print(f"  Entropy     : {ent:.4f}")
    print(f"  IC          : {ic:.5f}")
    print(f"  Chi²        : {chi:.2f}")
    if enc:
        print(f"  Encoding    : {enc[0]['encoding']} ({enc[0]['confidence']}%)")
    export_results({
        "file": path, "entropy": round(ent,4), "ic": round(ic,5),
        "chi_squared": round(chi,2), "encodings": enc,
    }, "oanalyze_file")




# ── 16 Single-Byte XOR Brute-Force ────────────────────────────────────────────
def mod_xor_brute():
    ph("16 · Single-Byte XOR Brute-Force — Key Recovery")
    text = gi("Enter ciphertext (hex or raw bytes): ")
    if not text:
        return
    stripped = text.strip()
    hexonly  = re.sub(r"\s+", "", stripped)
    data = None
    if hexonly and len(hexonly) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", hexonly):
        try:
            data = bytes.fromhex(hexonly)
        except ValueError:
            data = None
    if data is None:
        data = stripped.encode("utf-8", "replace")
    if not data:
        alert("No data to analyse.", "HIGH"); return

    results = []
    for key in range(256):
        dec = bytes(b ^ key for b in data)
        try:
            txt = dec.decode("utf-8")
        except UnicodeDecodeError:
            txt = dec.decode("latin-1")
        printable = sum(1 for ch in txt if ch.isprintable() or ch in "\n\t") / max(len(txt), 1)
        letters   = sum(1 for ch in txt if ch.isalpha() or ch == " ") / max(len(txt), 1)
        score     = printable * 0.5 + letters * 0.5
        results.append((key, score, txt))
    results.sort(key=lambda x: -x[1])

    sh("Top 10 Candidate Keys  (ranked by printability + letter ratio)")
    print(f"  │  {rpad(color('KEY',C.DIM),14)} {rpad(color('SCORE',C.DIM),10)} {color('PREVIEW',C.DIM)}")
    print(color("  │  " + "─" * 60, C.DIM))
    for rank, (key, score, txt) in enumerate(results[:10]):
        mark = color("  ← best", C.BOLDGREEN) if rank == 0 else ""
        preview = txt[:48].replace("\n", " ")
        print(f"  │  {color(f'0x{key:02x} ({key:3d})', C.CYAN):<24} "
              f"{color(f'{score:.3f}', C.WHITE):<10} {color(preview, C.WHITE)}{mark}")

    best = results[0]
    sh(f"Best Candidate — key = 0x{best[0]:02x} ({best[0]})")
    for line in textwrap.wrap(best[2][:400], width=TERM_WIDTH - 6):
        print(f"  │  {color(line, C.GREEN)}")

    export_results({
        "input":     text,
        "best_key":  best[0],
        "decrypted": best[2][:1000],
        "candidates": [{"key": k, "score": round(sc, 3), "preview": d[:60]} for k, sc, d in results[:10]],
    }, "oanalyze_xor")
