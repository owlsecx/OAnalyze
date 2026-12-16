#!/usr/bin/env python3
# ╔══════════════════════════════════════════════════════════════════════╗
# ║                                                                      ║
# ║    ██████╗  █████╗ ███╗  ██╗ █████╗ ██╗  ██╗   ██╗███████╗███████╗ ║
# ║   ██╔═══██╗██╔══██╗████╗ ██║██╔══██╗██║  ╚██╗ ██╔╝╚══███╔╝██╔════╝ ║
# ║   ██║   ██║███████║██╔██╗██║███████║██║   ╚████╔╝   ███╔╝ █████╗   ║
# ║   ██║   ██║██╔══██║██║╚████║██╔══██║██║    ╚██╔╝   ███╔╝  ██╔══╝   ║
# ║   ╚██████╔╝██║  ██║██║ ╚███║██║  ██║███████╗██║   ███████╗███████╗ ║
# ║    ╚═════╝ ╚═╝  ╚═╝╚═╝  ╚══╝╚═╝  ╚═╝╚══════╝╚═╝   ╚══════╝╚══════╝ ║
# ║                                                                      ║
# ║   Advanced Cryptanalysis Suite  ·  v1.0                             ║
# ║   Author  : khaled.s.haddad                                         ║
# ║   Website : owlsec.org                                              ║
# ║                                                                      ║
# ╚══════════════════════════════════════════════════════════════════════╝

"""
OAnalyze v1.0 — Professional Cryptanalysis Toolkit
===================================================
Modules:
  01. Frequency Analysis        - Letter frequency + English comparison
  02. Index of Coincidence      - Cipher-type detection
  03. Kasiski Test              - Vigenere key-length finder
  04. Vigenere Breaker          - Auto-crack polyalphabetic ciphers
  05. Caesar Breaker            - All-26 shift analysis
  06. Substitution Cracker      - Hill-climb monoalphabetic solver
  07. ROT-N Analyzer            - All rotation variants
  08. Rail Fence Decoder        - Transposition cipher tool
  09. Atbash / Affine Cipher    - Classic substitution modules
  10. Hash Identifier           - Signature-based hash detection
  11. Hash Cracker              - Dictionary + brute force attack
  12. Pattern Detector          - N-grams, repeats, structure
  13. Entropy Analyzer          - Randomness & compression detection
  14. Encoding Detector         - Base64/32/16/URL/Hex detection
  15. Auto Analyze              - Full cryptanalysis pipeline
"""

# ── Standard Library ─────────────────────────────────────────────────────────
import os, sys, re, json, math, string, hashlib, itertools, struct, unicodedata
import collections, argparse, textwrap, time, random, base64, binascii, urllib.parse
from math import gcd, log2
from functools import reduce, lru_cache
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Tuple, Optional, Any



ANSI_RE = re.compile(r'\033\[[0-9;]*[mK]')




# ══════════════════════════════════════════════════════════════════════════════
#  UI PRIMITIVES
# ══════════════════════════════════════════════════════════════════════════════

TERM_WIDTH = min(os.get_terminal_size().columns if sys.stdout.isatty() else 80, 100)




# ══════════════════════════════════════════════════════════════════════════════
#  CORE ANALYSIS ENGINES
# ══════════════════════════════════════════════════════════════════════════════

# English letter frequencies (%)
EN_FREQ: Dict[str, float] = {
    'E':12.70,'T':9.06,'A':8.17,'O':7.51,'I':6.97,'N':6.75,
    'S':6.33, 'H':6.09,'R':5.99,'D':4.25,'L':4.03,'C':2.78,
    'U':2.76, 'M':2.41,'W':2.36,'F':2.23,'G':2.02,'Y':1.97,
    'P':1.93, 'B':1.49,'V':0.98,'K':0.77,'J':0.15,'X':0.15,
    'Q':0.10, 'Z':0.07,
}



# Common English bigrams/trigrams for hill-climbing
EN_BIGRAMS: Dict[str, float] = {
    "TH":3.56,"HE":3.07,"IN":2.43,"ER":2.05,"AN":1.99,"RE":1.85,"ON":1.76,
    "EN":1.75,"AT":1.49,"ES":1.45,"ST":1.25,"NT":1.17,"OU":1.10,"EA":1.00,
    "HI":0.97,"AS":0.87,"IT":0.88,"NG":0.89,"IS":0.76,"ET":0.75,
}


EN_BIGRAMS_SET = set(EN_BIGRAMS)



EN_TRIGRAMS_SET = {
    "THE","AND","ING","ION","ENT","FOR","ERE","HER","ATE","VER",
    "TER","HAT","THA","ERS","ETH","HES","ITH","OUN","TIO","ALL",
}




# ══════════════════════════════════════════════════════════════════════════════
#  HASH ENGINE
# ══════════════════════════════════════════════════════════════════════════════

HASH_SIGNATURES: List[Tuple[str, str, Optional[int]]] = [
    (r'^[a-f0-9]{8}$',                  "CRC-32",                     8),
    (r'^[a-f0-9]{16}$',                 "MySQL3.23 / Half-MD5",       16),
    (r'^[a-zA-Z0-9./]{13}$',            "DES-Crypt",                  13),
    (r'^[a-f0-9]{32}$',                 "MD5",                        32),
    (r'^[a-f0-9]{32}:[a-f0-9]+$',       "MD5 + Salt",                 None),
    (r'^[A-Fa-f0-9]{32}$',              "NTLM",                       32),
    (r'^[A-Za-z0-9+/]{24}={0,2}$',      "Base64-encoded MD5",         None),
    (r'^[a-f0-9]{40}$',                 "SHA-1",                      40),
    (r'^\*[A-F0-9]{40}$',               "MySQL4.1 / SHA-1",           41),
    (r'^[a-f0-9]{48}$',                 "Tiger-192 / SHA3-192",       48),
    (r'^[a-f0-9]{56}$',                 "SHA-224 / SHA3-224",         56),
    (r'^[a-f0-9]{64}$',                 "SHA-256 / SHA3-256",         64),
    (r'^[a-f0-9]{96}$',                 "SHA-384 / SHA3-384",         96),
    (r'^[a-f0-9]{128}$',                "SHA-512 / SHA3-512",         128),
    (r'^\$2[aby]\$\d{2}\$.{53}$',       "bcrypt",                     None),
    (r'^\$1\$',                          "MD5-Crypt",                  None),
    (r'^\$5\$',                          "SHA-256-Crypt",              None),
    (r'^\$6\$',                          "SHA-512-Crypt",              None),
    (r'^\$argon2(i|d|id)\$',            "Argon2",                     None),
    (r'^\$pbkdf2(-sha\d+)?\$',          "PBKDF2",                     None),
    (r'^0x[a-f0-9]+$',                  "MSSQL / Hex Hash",           None),
    (r'^[a-f0-9]{56}:[a-f0-9]+$',       "SHA-224 + Salt",             None),
    (r'^[a-f0-9]{64}:[a-f0-9]+$',       "SHA-256 + Salt",             None),
    (r'^[a-f0-9]{128}:[a-f0-9]+$',      "SHA-512 + Salt",             None),
    (r'^\{SHA\}',                        "SHA-1 (LDAP)",               None),
    (r'^\{SSHA\}',                       "Salted SHA-1 (LDAP)",        None),
    (r'^[a-f0-9]{32}:[a-zA-Z0-9./]+$',  "MD5 + Apache Salt",          None),
    (r'^[a-f0-9]{40}:[0-9a-f]{8}$',     "SHA-1 + 4-byte Salt",        None),
    (r'^U\$[a-z0-9_]+\$.{20,}',         "Drupal (SHA-512)",            None),
    (r'^\$P\$',                          "WordPress / PHPass",         None),
    (r'^\$H\$',                          "PHPass (MD5-Crypt variant)", None),
    (r'^[a-f0-9]{16}:[a-f0-9]{16}$',    "LM Hash",                    None),
    (r'^[A-F0-9]{32}:[A-F0-9]{32}$',    "NTLM v1",                    None),
]



COMMON_PASSWORDS = [
    "password","123456","password123","admin","letmein","welcome","monkey",
    "dragon","master","sunshine","princess","qwerty","abc123","football",
    "iloveyou","1234567890","superman","batman","trustno1","shadow","michael",
    "jessica","password1","hello","test","root","toor","pass","secret",
    "changeme","123456789","12345678","12345","1234","111111","000000",
    "qwerty123","login","pass123","guest","demo","temp","newuser","user",
    "system","info","service","support","oracle","mysql","postgres","admin123",
    "administrator","passw0rd","pa$$w0rd","p@$$w0rd","p@ssword","1q2w3e",
    "qazwsx","zxcvbn","0987654321","1qaz2wsx",
]
