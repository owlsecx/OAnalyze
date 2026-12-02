from .common import *  # noqa: F401,F403



# ── Pattern Detector ─────────────────────────────────────────────────────────
def find_patterns(text: str) -> Dict[str, Any]:
    patterns: Dict[str, Any] = {}
    tlen     = len(text)
    upper    = text.upper()

    # Repeated substrings
    repeats = collections.Counter()
    for l in range(3, min(16, tlen // 2 + 1)):
        seen_subs: set = set()
        for i in range(tlen - l + 1):
            sub = text[i:i+l]
            if sub in seen_subs:
                continue
            seen_subs.add(sub)
            cnt = text.count(sub)
            if cnt > 1:
                repeats[sub] = cnt
    patterns["repeated_substrings"] = dict(repeats.most_common(10))

    alpha_only = "".join(c for c in upper if c.isalpha())
    patterns["total_chars"]   = tlen
    patterns["total_letters"] = len(alpha_only)
    patterns["total_digits"]  = sum(1 for c in text if c.isdigit())
    patterns["total_spaces"]  = text.count(" ")
    patterns["unique_chars"]  = len(set(text))
    patterns["avg_word_len"]  = (
        sum(len(w) for w in text.split()) / len(text.split()) if text.split() else 0
    )

    if len(alpha_only) > 2:
        dg = collections.Counter(alpha_only[i:i+2] for i in range(len(alpha_only) - 1))
        patterns["top_digrams"] = dict(dg.most_common(10))
    if len(alpha_only) > 3:
        tg = collections.Counter(alpha_only[i:i+3] for i in range(len(alpha_only) - 2))
        patterns["top_trigrams"] = dict(tg.most_common(10))
    if len(alpha_only) > 4:
        qg = collections.Counter(alpha_only[i:i+4] for i in range(len(alpha_only) - 3))
        patterns["top_quadgrams"] = dict(qg.most_common(8))

    words = text.split()
    if words:
        patterns["word_length_dist"] = dict(
            collections.Counter(len(w) for w in words).most_common(10)
        )
    return patterns



# ── Encoding Detector ─────────────────────────────────────────────────────────
def detect_encoding(text: str) -> List[Dict[str, Any]]:
    results = []
    s = text.strip()

    # Base64
    if re.match(r'^[A-Za-z0-9+/\n]+=*$', s) and len(s.replace("\n","")) % 4 == 0 and len(s) > 4:
        try:
            decoded = base64.b64decode(s.replace("\n","")).decode("utf-8", errors="replace")
            printable = sum(1 for c in decoded if c.isprintable()) / max(len(decoded),1)
            results.append({
                "encoding":  "Base64",
                "confidence": int(printable * 100),
                "decoded":   decoded[:200],
            })
        except Exception:
            pass

    # Base32
    if re.match(r'^[A-Z2-7=]+$', s) and len(s) % 8 == 0:
        try:
            decoded = base64.b32decode(s).decode("utf-8", errors="replace")
            results.append({
                "encoding":  "Base32",
                "confidence": 90,
                "decoded":   decoded[:200],
            })
        except Exception:
            pass

    # Hex
    clean_hex = s.replace(" ","").replace(":","").replace("-","")
    if re.match(r'^[0-9a-fA-F]+$', clean_hex) and len(clean_hex) % 2 == 0 and len(clean_hex) >= 4:
        try:
            decoded = bytes.fromhex(clean_hex).decode("utf-8", errors="replace")
            printable = sum(1 for c in decoded if c.isprintable()) / max(len(decoded),1)
            results.append({
                "encoding":  "Hexadecimal",
                "confidence": int(printable * 95),
                "decoded":   decoded[:200],
            })
        except Exception:
            pass

    # URL-encoded
    if "%" in s:
        try:
            decoded = urllib.parse.unquote(s)
            if decoded != s:
                results.append({
                    "encoding":  "URL-encoded",
                    "confidence": 95,
                    "decoded":   decoded[:200],
                })
        except Exception:
            pass

    # Binary (space-separated bytes)
    if re.match(r'^[01]{8}(\s[01]{8})*$', s.strip()):
        try:
            bits    = s.strip().split()
            decoded = "".join(chr(int(b, 2)) for b in bits)
            results.append({
                "encoding":  "Binary (8-bit ASCII)",
                "confidence": 99,
                "decoded":   decoded[:200],
            })
        except Exception:
            pass

    # Morse
    if re.match(r'^[.\-/\s]+$', s) and len(s) > 5:
        morse_map = {
            ".-":"A","-...":"B","-.-.":"C","-..":"D",".":"E","..-.":"F","--.":"G",
            "....":"H","..":"I",".---":"J","-.-":"K",".-..":"L","--":"M","-.":"N",
            "---":"O",".--.":"P","--.-":"Q",".-.":"R","...":"S","-":"T","..-":"U",
            "...-":"V",".--":"W","-..-":"X","-.--":"Y","--..":"Z",
            "-----":"0",".----":"1","..---":"2","...--":"3","....--":"",
            "....-":"4",".....":"5","-....":"6","--...":"7","---..":"8","----.":"9",
        }
        words_m  = s.strip().split("   ")  # 3-space word sep
        decoded_parts = []
        ok = True
        for word in words_m:
            chars = word.strip().split(" ")
            decoded_word = ""
            for ch in chars:
                ch = ch.strip()
                if ch in morse_map:
                    decoded_word += morse_map[ch]
                else:
                    ok = False; break
            decoded_parts.append(decoded_word)
            if not ok:
                break
        if ok and decoded_parts:
            results.append({
                "encoding":  "Morse Code",
                "confidence": 97,
                "decoded":   " ".join(decoded_parts),
            })

    return sorted(results, key=lambda x: -x["confidence"])



def identify_hash(h: str) -> List[str]:
    h       = h.strip()
    matches = []
    seen    = set()
    for pattern, name, length in HASH_SIGNATURES:
        if re.match(pattern, h, re.IGNORECASE):
            if (length is None) or (len(h) == length):
                if name not in seen:
                    matches.append(name)
                    seen.add(name)
    return matches or ["Unknown hash type"]



def crack_hash(
    target_hash: str,
    wordlist_path: Optional[str] = None,
    hash_type: str = "md5",
    max_brute_len: int = 4,
) -> Tuple[Optional[str], int, str]:
    target = target_hash.strip().lower()
    hash_funcs = {
        "md5":    lambda p: hashlib.md5(p).hexdigest(),
        "sha1":   lambda p: hashlib.sha1(p).hexdigest(),
        "sha256": lambda p: hashlib.sha256(p).hexdigest(),
        "sha512": lambda p: hashlib.sha512(p).hexdigest(),
        "sha224": lambda p: hashlib.sha224(p).hexdigest(),
        "sha384": lambda p: hashlib.sha384(p).hexdigest(),
    }
    fn    = hash_funcs.get(hash_type.lower(), hash_funcs["md5"])
    tried = 0

    # Common passwords
    for word in COMMON_PASSWORDS:
        tried += 1
        if fn(word.encode()) == target:
            return word, tried, "common_list"
        # Common variants
        for variant in [word.capitalize(), word + "1", word + "!", word + "123"]:
            tried += 1
            if fn(variant.encode()) == target:
                return variant, tried, "common_list (variant)"

    # Wordlist
    if wordlist_path and os.path.isfile(wordlist_path):
        try:
            with open(wordlist_path, "r", errors="ignore", encoding="utf-8") as f:
                for line in f:
                    word = line.strip()
                    if not word or len(word) > 64:
                        continue
                    tried += 1
                    if fn(word.encode()) == target:
                        return word, tried, "wordlist"
                    if tried > 5_000_000:
                        break
        except OSError:
            pass

    # Brute-force (short)
    charset = string.ascii_lowercase + string.digits
    for length in range(1, max_brute_len + 1):
        for combo in itertools.product(charset, repeat=length):
            word = "".join(combo)
            tried += 1
            if fn(word.encode()) == target:
                return word, tried, "brute_force"

    return None, tried, "not_found"
