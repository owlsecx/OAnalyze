from .common import *  # noqa: F401,F403



# ── Letter frequency ──────────────────────────────────────────────────────────
def letter_freq(text: str) -> Dict[str, float]:
    text    = text.upper()
    letters = [c for c in text if c.isalpha()]
    if not letters:
        return {c: 0.0 for c in string.ascii_uppercase}
    total  = len(letters)
    counts = collections.Counter(letters)
    return {c: counts.get(c, 0) / total * 100 for c in string.ascii_uppercase}



# ── Index of Coincidence ──────────────────────────────────────────────────────
def index_of_coincidence(text: str) -> float:
    text = "".join(c.upper() for c in text if c.isalpha())
    n    = len(text)
    if n < 2:
        return 0.0
    counts = collections.Counter(text)
    return sum(v * (v - 1) for v in counts.values()) / (n * (n - 1))



# ── Chi-squared against English ───────────────────────────────────────────────
def chi_squared(observed: Dict[str, float]) -> float:
    return sum(
        (observed.get(c, 0) - EN_FREQ[c]) ** 2 / EN_FREQ[c]
        for c in string.ascii_uppercase
    )



# ── Shannon entropy ───────────────────────────────────────────────────────────
def entropy(text: str) -> float:
    if not text:
        return 0.0
    data   = text.encode("utf-8", errors="replace")
    counts = collections.Counter(data)
    total  = len(data)
    return -sum((v / total) * log2(v / total) for v in counts.values() if v > 0)



# ── English fitness score (log-bigram) ────────────────────────────────────────
def fitness_score(text: str) -> float:
    """Higher = more English-like (used for hill-climbing)."""
    text  = "".join(c.upper() for c in text if c.isalpha())
    score = 0.0
    for i in range(len(text) - 1):
        bg = text[i:i+2]
        score += EN_BIGRAMS.get(bg, 0.01)
    return score



# ── Caesar ciphers ────────────────────────────────────────────────────────────
def caesar_decrypt(text: str, shift: int) -> str:
    result = []
    for ch in text:
        if ch.isalpha():
            base = ord('A') if ch.isupper() else ord('a')
            result.append(chr((ord(ch) - base - shift) % 26 + base))
        else:
            result.append(ch)
    return "".join(result)



def freq_caesar_crack(text: str) -> Tuple[int, str]:
    letters = [c.upper() for c in text if c.isalpha()]
    if not letters:
        return 0, text
    counts      = collections.Counter(letters)
    most_common = counts.most_common(1)[0][0]
    shift       = (ord(most_common) - ord('E')) % 26
    return shift, caesar_decrypt(text, shift)



# ── Vigenere ──────────────────────────────────────────────────────────────────
def vigenere_decrypt(text: str, key: str) -> str:
    key = key.upper().replace(" ", "")
    if not key:
        return text
    result, ki = [], 0
    for ch in text:
        if ch.isalpha():
            base  = ord('A') if ch.isupper() else ord('a')
            shift = ord(key[ki % len(key)]) - ord('A')
            result.append(chr((ord(ch.upper()) - ord('A') - shift) % 26 + base))
            ki += 1
        else:
            result.append(ch)
    return "".join(result)



def vigenere_encrypt(text: str, key: str) -> str:
    key = key.upper().replace(" ", "")
    if not key:
        return text
    result, ki = [], 0
    for ch in text:
        if ch.isalpha():
            base  = ord('A') if ch.isupper() else ord('a')
            shift = ord(key[ki % len(key)]) - ord('A')
            result.append(chr((ord(ch.upper()) - ord('A') + shift) % 26 + base))
            ki += 1
        else:
            result.append(ch)
    return "".join(result)



def crack_vigenere_key(text: str, key_len: int) -> str:
    if key_len < 1:
        return "A"
    alpha = "".join(c.upper() for c in text if c.isalpha())
    key   = []
    for i in range(key_len):
        col      = alpha[i::key_len]
        if not col:
            key.append('A')
            continue
        col_freq = letter_freq(col)
        best_s   = min(
            range(26),
            key=lambda s: chi_squared(
                {chr((ord(c) - ord('A') - s) % 26 + ord('A')): col_freq.get(c, 0)
                 for c in string.ascii_uppercase}
            ),
        )
        key.append(chr(best_s + ord('A')))
    return "".join(key)



# ── Kasiski Test ──────────────────────────────────────────────────────────────
def kasiski_test(text: str, min_len: int = 3) -> Tuple[List[Tuple[int,int]], Dict[str,List[int]]]:
    text    = "".join(c.upper() for c in text if c.isalpha())
    n       = len(text)
    repeats: Dict[str, List[int]] = {}
    seen    = set()
    for i in range(n - min_len):
        tri = text[i:i+min_len]
        if tri in seen:
            continue
        seen.add(tri)
        positions = [j for j in range(i, n - min_len + 1) if text[j:j+min_len] == tri]
        if len(positions) > 1:
            repeats[tri] = positions
    distances: List[int] = []
    for positions in repeats.values():
        for k in range(1, len(positions)):
            d = positions[k] - positions[k-1]
            if d > 0:
                distances.append(d)
    if not distances:
        return [], repeats
    factors: collections.Counter = collections.Counter()
    for d in distances:
        for f in range(2, min(d + 1, 21)):
            if d % f == 0:
                factors[f] += 1
    return sorted(factors.items(), key=lambda x: -x[1]), repeats



# ── Substitution Hill-Climber ─────────────────────────────────────────────────
def _apply_key(ciphertext: str, key_map: Dict[str, str]) -> str:
    return "".join(key_map.get(c.upper(), c) if c.isalpha() else c for c in ciphertext)



def hill_climb_substitution(ciphertext: str, iterations: int = 5000) -> Tuple[Dict[str,str], str, float]:
    """
    Hill-climb monoalphabetic substitution solver.
    Returns (key_map, plaintext, fitness).
    """
    alpha     = list(string.ascii_uppercase)
    shuffled  = alpha[:]
    random.shuffle(shuffled)
    key_map   = dict(zip(alpha, shuffled))

    plain     = _apply_key(ciphertext, key_map)
    score     = fitness_score(plain)
    best_key  = key_map.copy()
    best_score = score
    best_plain = plain

    for _ in range(iterations):
        # Swap two random letters in key
        a, b = random.sample(alpha, 2)
        new_key = key_map.copy()
        new_key[a], new_key[b] = new_key[b], new_key[a]
        new_plain = _apply_key(ciphertext, new_key)
        new_score = fitness_score(new_plain)
        if new_score >= score:
            key_map = new_key
            score   = new_score
            plain   = new_plain
            if new_score > best_score:
                best_score = new_score
                best_key   = new_key.copy()
                best_plain = new_plain

    return best_key, best_plain, best_score



# ── Affine Cipher ─────────────────────────────────────────────────────────────
def _mod_inverse(a: int, m: int) -> Optional[int]:
    for x in range(1, m):
        if (a * x) % m == 1:
            return x
    return None



def affine_decrypt(text: str, a: int, b: int) -> str:
    inv = _mod_inverse(a, 26)
    if inv is None:
        return text
    result = []
    for ch in text:
        if ch.isalpha():
            base = ord('A') if ch.isupper() else ord('a')
            result.append(chr((inv * (ord(ch.upper()) - ord('A') - b)) % 26 + base))
        else:
            result.append(ch)
    return "".join(result)



def crack_affine(text: str) -> List[Tuple[int, int, float, str]]:
    valid_a = [a for a in range(1, 26) if gcd(a, 26) == 1]
    results = []
    for a in valid_a:
        for b in range(26):
            dec  = affine_decrypt(text, a, b)
            chi  = chi_squared(letter_freq(dec))
            results.append((a, b, chi, dec))
    return sorted(results, key=lambda x: x[2])



# ── Atbash ────────────────────────────────────────────────────────────────────
def atbash(text: str) -> str:
    result = []
    for ch in text:
        if ch.isalpha():
            base = ord('A') if ch.isupper() else ord('a')
            result.append(chr(base + 25 - (ord(ch.upper()) - ord('A'))))
        else:
            result.append(ch)
    return "".join(result)



# ── Rail Fence ───────────────────────────────────────────────────────────────
def rail_fence_decode(text: str, rails: int) -> str:
    if rails < 2 or rails >= len(text):
        return text
    n     = len(text)
    fence = [[] for _ in range(rails)]
    rail  = 0
    going_down = True
    for i in range(n):
        fence[rail].append(i)
        if rail == rails - 1:
            going_down = False
        elif rail == 0:
            going_down = True
        rail += (1 if going_down else -1)
    result = [''] * n
    idx    = 0
    for r in fence:
        for pos in r:
            result[pos] = text[idx]
            idx += 1
    return "".join(result)



# ── ROT-N ─────────────────────────────────────────────────────────────────────
def rot_n(text: str, n: int) -> str:
    return caesar_decrypt(text, -n % 26)
