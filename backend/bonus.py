"""
bonus.py
Pure-Python substitution cipher breaker using count-aggregated
325-swap hill climbing with dense bigrams, trigrams, and common words.
"""

import math
import random
import re
import time
from collections import Counter

ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
VOWELS = {0, 4, 8, 14, 20, 24}  # A, E, I, O, U, Y
ENGLISH_ORDER = "ETAOINSHRDLCUMWFGYPBVKJXQZ"

ENGLISH_FREQ = {
    "E": 12.70, "T": 9.06, "A": 8.17, "O": 7.51, "I": 6.97, "N": 6.75,
    "S": 6.33, "H": 6.09, "R": 5.99, "D": 4.25, "L": 4.03, "C": 2.78,
    "U": 2.76, "M": 2.41, "W": 2.36, "F": 2.23, "G": 2.02, "Y": 1.97,
    "P": 1.93, "B": 1.29, "V": 0.98, "K": 0.77, "J": 0.15, "X": 0.15,
    "Q": 0.10, "Z": 0.07,
}
UNIGRAM_W = [math.log(ENGLISH_FREQ[ch] + 0.02) * 0.35 for ch in ALPHABET]

BIGRAMS = {
    "TH": 3.56, "HE": 3.07, "IN": 2.43, "ER": 2.05, "AN": 1.99, "RE": 1.85,
    "ON": 1.76, "AT": 1.49, "EN": 1.45, "ND": 1.35, "TI": 1.34, "ES": 1.34,
    "OR": 1.28, "TE": 1.20, "OF": 1.17, "ED": 1.17, "IS": 1.13, "IT": 1.12,
    "AL": 1.09, "AR": 1.07, "ST": 1.05, "TO": 1.04, "NT": 1.04, "NG": 0.95,
    "SE": 0.93, "HA": 0.93, "AS": 0.87, "OU": 0.87, "IO": 0.83, "LE": 0.83,
    "VE": 0.83, "CO": 0.79, "ME": 0.79, "DE": 0.76, "HI": 0.76, "RI": 0.73,
    "RO": 0.73, "IC": 0.70, "NE": 0.69, "EA": 0.69, "RA": 0.69, "CE": 0.65,
    "LI": 0.62, "CH": 0.60, "LL": 0.58, "BE": 0.58, "MA": 0.57, "SI": 0.55,
    "OM": 0.55, "UR": 0.54, "CA": 0.53, "EL": 0.52, "TA": 0.52, "LA": 0.51,
    "NS": 0.51, "DI": 0.50, "FO": 0.49, "HO": 0.49, "PE": 0.49, "EC": 0.48,
    "PR": 0.47, "NO": 0.47, "CT": 0.46, "US": 0.46, "AC": 0.45, "OT": 0.44,
    "IL": 0.43, "TR": 0.43, "LY": 0.43, "NC": 0.42, "ET": 0.41, "UT": 0.41,
    "SS": 0.41, "SO": 0.40, "RS": 0.40, "UN": 0.39, "LO": 0.39, "WA": 0.39,
    "GE": 0.39, "IE": 0.38, "WH": 0.38, "EE": 0.38, "WI": 0.37, "EM": 0.37,
    "AD": 0.37, "OL": 0.37, "RT": 0.36, "PO": 0.36, "WE": 0.36, "NA": 0.35,
    "UL": 0.35, "NI": 0.35, "TS": 0.34, "MO": 0.34, "OW": 0.33, "PA": 0.33,
    "IM": 0.32, "MI": 0.32, "AI": 0.32, "SH": 0.32, "IR": 0.32, "SU": 0.31,
    "ID": 0.30, "OS": 0.29, "IV": 0.29, "IA": 0.29, "AM": 0.29, "FI": 0.29,
    "CI": 0.28, "VI": 0.28, "PL": 0.26, "IG": 0.26, "TU": 0.26, "EV": 0.26,
    "LD": 0.25, "RY": 0.25, "MP": 0.25, "FE": 0.24, "BL": 0.24, "AB": 0.23,
    "GH": 0.23, "TY": 0.23, "OP": 0.22, "WO": 0.22, "SA": 0.22, "AY": 0.22,
    "EX": 0.21, "KE": 0.21, "FR": 0.21, "OO": 0.21, "AV": 0.21, "AG": 0.21,
    "IF": 0.20, "AP": 0.20, "GR": 0.20, "OD": 0.20, "BO": 0.20, "SP": 0.19,
    "RD": 0.19, "DO": 0.19, "UC": 0.19, "BU": 0.19, "QU": 0.26, "CK": 0.22,
    "EW": 0.18, "AW": 0.16, "AK": 0.18, "UG": 0.17, "OV": 0.18, "EP": 0.18,
    "OB": 0.15, "RM": 0.18, "RN": 0.17, "RL": 0.16, "RP": 0.14, "RB": 0.14,
    "RG": 0.15, "RF": 0.13, "RK": 0.13, "DS": 0.15, "DL": 0.13, "DR": 0.14,
    "DU": 0.14, "UP": 0.16, "UM": 0.16, "UE": 0.16, "UA": 0.15, "UI": 0.14,
    "CR": 0.18, "CL": 0.15, "CU": 0.15, "TW": 0.14, "BY": 0.18, "MY": 0.15,
    "SY": 0.14, "YS": 0.13, "YN": 0.12, "YP": 0.14, "PT": 0.16, "PH": 0.16,
    "PP": 0.14, "TT": 0.18, "FF": 0.15, "CC": 0.12, "MM": 0.12, "NN": 0.12,
    "RR": 0.12, "DD": 0.12, "GG": 0.10, "BB": 0.08, "EY": 0.16, "OA": 0.12,
    "OE": 0.08, "OI": 0.10, "AU": 0.12, "EO": 0.10, "EU": 0.08, "SL": 0.12,
    "SM": 0.11, "SN": 0.09, "SC": 0.14, "SK": 0.08, "SW": 0.09, "BR": 0.12,
    "FL": 0.12, "GL": 0.10, "GN": 0.09, "KN": 0.10, "WR": 0.08, "HR": 0.10,
    "HT": 0.16, "HS": 0.09, "LS": 0.15, "LT": 0.15, "LF": 0.10, "LG": 0.08,
    "LK": 0.09, "LM": 0.09, "LN": 0.08, "LP": 0.09, "LV": 0.08, "MS": 0.12,
    "MB": 0.10, "MN": 0.08, "NF": 0.10, "NK": 0.11, "NM": 0.09, "NP": 0.09,
    "NR": 0.08, "NV": 0.09, "NW": 0.08, "NY": 0.12, "PS": 0.11, "RC": 0.12,
    "RW": 0.09, "TC": 0.10, "TL": 0.12, "TM": 0.10, "TN": 0.08, "TP": 0.08,
    "VA": 0.12, "VO": 0.10, "VY": 0.08, "WS": 0.12, "WT": 0.08, "WN": 0.10,
    "XT": 0.10, "XP": 0.09, "YC": 0.09, "YE": 0.10, "YL": 0.09, "YO": 0.15,
    "YT": 0.08, "ZE": 0.08, "DA": 0.16, "DY": 0.11, "FA": 0.15, "FU": 0.11,
    "GA": 0.14, "GI": 0.13, "GO": 0.14, "GU": 0.11, "GY": 0.08, "HU": 0.11,
    "HY": 0.08, "IB": 0.10, "IK": 0.11, "IP": 0.12, "IW": 0.07, "IZ": 0.08,
    "JE": 0.08, "JO": 0.08, "JU": 0.09, "KA": 0.09, "KI": 0.11, "KO": 0.07,
    "LU": 0.11, "MU": 0.12, "NU": 0.10, "OC": 0.14, "OG": 0.13, "OK": 0.12,
    "OY": 0.09, "PI": 0.13, "PU": 0.11, "RU": 0.13, "UB": 0.11, "UD": 0.11,
    "UF": 0.08, "UK": 0.07, "UO": 0.07, "UX": 0.06, "XA": 0.07, "XC": 0.07,
    "XE": 0.08, "XI": 0.08, "XO": 0.06, "XU": 0.06,
}
_BG_TABLE = [[-2.2] * 26 for _ in range(26)]
for _bg, _w in BIGRAMS.items():
    _BG_TABLE[ord(_bg[0]) - 65][ord(_bg[1]) - 65] = math.log(_w + 0.06) * 1.9 + 1.8

TRIGRAMS = {
    "THE": 5.0, "AND": 3.5, "ING": 3.2, "HER": 2.4, "HAT": 2.2, "HIS": 2.1,
    "THA": 2.1, "ERE": 2.0, "FOR": 2.0, "ENT": 2.0, "ION": 2.0, "TER": 1.9,
    "WAS": 1.9, "YOU": 1.9, "ITH": 1.8, "VER": 1.8, "ALL": 1.8, "WIT": 1.7,
    "THI": 1.7, "TIO": 1.7, "NCE": 1.6, "OFT": 1.5, "STH": 1.5, "MEN": 1.5,
    "NOT": 1.5, "ARE": 1.5, "EST": 1.4, "ERS": 1.4, "ATI": 1.4, "ATE": 1.4,
    "ORE": 1.3, "RES": 1.3, "ONT": 1.3, "PRO": 1.3, "OUR": 1.3, "EAR": 1.3,
    "ONE": 1.3, "CON": 1.3, "COM": 1.3, "BUT": 1.2, "OUT": 1.2, "WHO": 1.2,
    "SHE": 1.2, "CAN": 1.2, "HAS": 1.2, "ESS": 1.2, "EVE": 1.2, "IVE": 1.2,
    "INT": 1.2, "STR": 1.2, "MAN": 1.2, "PER": 1.1, "STA": 1.1, "ECT": 1.1,
    "TIN": 1.1, "OVE": 1.1, "IGH": 1.1, "GHT": 1.1, "NDE": 1.1, "OME": 1.0,
    "USE": 1.0, "ACT": 1.0, "DER": 1.0, "AIN": 1.0, "HEN": 1.0, "WHE": 1.0,
    "AGE": 1.0, "OUS": 1.0, "BLE": 1.0, "ANY": 1.0, "DAY": 1.0, "MAY": 1.0,
    "WAY": 1.0, "SAY": 1.0, "NOW": 1.0, "HOW": 1.0, "NEW": 1.0, "ITS": 1.0,
    "HIM": 1.0, "DID": 1.0, "GET": 1.0, "LET": 1.0, "PUT": 1.0, "SET": 1.0,
    "OLD": 1.0, "TOO": 1.0, "TWO": 1.0, "SEE": 1.0, "OWN": 1.0, "OFF": 1.0,
    "END": 1.0, "PRE": 1.1, "DIS": 1.0, "SUB": 1.0, "TOR": 1.0, "IST": 1.0,
    "ISE": 1.0, "IZE": 1.0, "URE": 1.0, "ARY": 1.0, "ERY": 1.0, "ORY": 1.0,
    "ANT": 1.0, "ANC": 1.0, "ENC": 1.0, "IND": 1.0, "UND": 1.0, "ULD": 1.2,
    "OUL": 1.2, "WOU": 1.1, "COU": 1.1, "SHO": 1.1, "HOU": 1.1, "FRO": 1.2,
    "ROM": 1.2, "HAV": 1.2, "AVE": 1.2, "WER": 1.2, "BEE": 1.0, "EEN": 1.1,
    "MOR": 1.1, "SOM": 1.1, "TIM": 1.1, "IME": 1.1, "QUE": 1.1, "QUI": 1.0,
}
_TG_INT = {tuple(ord(c) - 65 for c in k): v * 2.0 for k, v in TRIGRAMS.items()}

COMMON_WORDS = {
    "A", "I", "OF", "TO", "IN", "IS", "IT", "ON", "BE", "AT", "AS", "OR", "BY", "HE",
    "WE", "SO", "NO", "AN", "IF", "DO", "UP", "MY", "GO", "ME", "US", "AM",
    "THE", "AND", "FOR", "NOT", "ARE", "BUT", "YOU", "ALL", "CAN", "HAD",
    "HER", "WAS", "ONE", "OUR", "OUT", "HAS", "HIS", "HOW", "ITS", "MAY",
    "NEW", "NOW", "OLD", "SEE", "TWO", "WAY", "WHO", "DID", "GET", "LET",
    "PUT", "SAY", "SHE", "TOO", "USE", "ANY", "DAY", "MAN", "OWN", "SET",
    "BAD", "BIG", "END", "FAR", "FEW", "GOT", "HOT", "JOB", "LOW", "MEN",
    "OFF", "PAY", "RUN", "SAT", "SAW", "SIX", "TEN", "TOP", "TRY", "WAR",
    "WIN", "YES", "YET", "AGO", "AIR", "ASK", "BOY", "CAR", "CUT", "EYE",
    "THAT", "WITH", "HAVE", "THIS", "FROM", "THEY", "WILL", "WHAT", "WHEN",
    "MAKE", "LIKE", "TIME", "JUST", "HIM", "KNOW", "TAKE", "INTO", "YOUR",
    "GOOD", "SOME", "THEM", "THAN", "THEN", "LOOK", "ONLY", "COME", "OVER",
    "ALSO", "BACK", "WORK", "WELL", "EVEN", "WANT", "MOST", "WERE", "BEEN",
    "DOES", "EACH", "VERY", "LONG", "MORE", "MUCH", "SUCH", "WORD", "TEXT",
    "DATA", "CODE", "HERE", "USED", "PART", "BOTH", "DOWN", "MUST", "MADE",
    "FIND", "GIVE", "TELL", "CALL", "KEEP", "NEED", "FEEL", "MEAN", "SEEM",
    "HELP", "SHOW", "HEAR", "PLAY", "MOVE", "LIVE", "TURN", "REAL", "LEFT",
    "BEST", "TRUE", "HARD", "OPEN", "NEXT", "HIGH", "LAST", "SELF", "HOME",
    "THERE", "THEIR", "WHICH", "WOULD", "COULD", "ABOUT", "AFTER", "OTHER",
    "FIRST", "THESE", "THOSE", "WHERE", "WHILE", "NEVER", "AGAIN", "FOUND",
    "MIGHT", "SHALL", "GREAT", "SMALL", "PLACE", "USING", "WORDS", "SHORT",
    "VALUE", "ORDER", "LEVEL", "GROUP", "CLASS", "BASED", "STATE", "COUNT",
    "POINT", "RIGHT", "LIGHT", "NIGHT", "THING", "THINK", "STILL", "WORLD",
    "UNDER", "BEING", "EVERY", "ALWAYS", "HOUSE", "WATER", "MONEY", "STORY",
    "PEOPLE", "SHOULD", "BEFORE", "AROUND", "DURING", "WITHOUT", "BETWEEN",
    "BECAUSE", "THROUGH", "ANOTHER", "NOTHING", "AGAINST", "PROBLEM",
    "SYSTEM", "NUMBER", "CHANGE", "METHOD", "SINGLE", "DOUBLE", "SIMPLE",
}
_COMMON_WORDS_INT = {tuple(ord(c) - 65 for c in w) for w in COMMON_WORDS}
_ALL_SWAPS = [(i, j) for i in range(26) for j in range(i + 1, 26)]


def apply_substitution(text: str, mapping: dict[str, str]) -> str:
    out = []
    for ch in text:
        up = ch.upper()
        if up in mapping:
            m = mapping[up]
            out.append(m if ch.isupper() else m.lower())
        else:
            out.append(ch)
    return "".join(out)


def _build_features(raw_upper: str):
    alpha = [ord(ch) - 65 for ch in raw_upper if "A" <= ch <= "Z"]
    n = len(alpha)
    uni = list(Counter(alpha).items())
    bg = [(a, b, c) for (a, b), c in Counter((alpha[i], alpha[i + 1]) for i in range(n - 1)).items()]
    tg = [(a, b, c, cnt) for (a, b, c), cnt in Counter((alpha[i], alpha[i + 1], alpha[i + 2]) for i in range(n - 2)).items()]
    words = [(w, cnt, len(w)) for w, cnt in Counter(tuple(ord(ch) - 65 for ch in w) for w in re.findall(r"[A-Z]+", raw_upper)).items()]
    return n, uni, bg, tg, words


def _score(uni, bg, tg, words, key: list[int]) -> float:
    score = 0.0
    for c, cnt in uni:
        score += UNIGRAM_W[key[c]] * cnt
    for a, b, cnt in bg:
        score += _BG_TABLE[key[a]][key[b]] * cnt
    for a, b, c, cnt in tg:
        w = _TG_INT.get((key[a], key[b], key[c]))
        if w is not None:
            score += w * cnt
    for w_tup, cnt, wl in words:
        if wl == 1:
            score += (7.0 if key[w_tup[0]] in (0, 8) else -8.0) * cnt
        else:
            dw = tuple(key[c] for c in w_tup)
            if dw in _COMMON_WORDS_INT:
                score += (5.0 + wl * 1.5) * cnt
            elif wl >= 4 and not any(ch in VOWELS for ch in dw):
                score -= 6.0 * cnt
    return score


def _hill_climb(uni, bg, tg, words, start: list[int], max_passes: int = 10):
    curr = list(start)
    best = _score(uni, bg, tg, words, curr)
    swaps = list(_ALL_SWAPS)
    for _ in range(max_passes):
        improved = False
        random.shuffle(swaps)
        for i, j in swaps:
            curr[i], curr[j] = curr[j], curr[i]
            cand = _score(uni, bg, tg, words, curr)
            if cand > best + 1e-9:
                best = cand
                improved = True
            else:
                curr[i], curr[j] = curr[j], curr[i]
        if not improved:
            break
    return curr, best


def break_substitution_cipher(ciphertext: str, restarts: int = 12) -> dict:
    t0 = time.perf_counter()
    if not ciphertext.strip():
        raise ValueError("Enter ciphertext first.")

    raw_upper = ciphertext.upper()
    letter_count, uni, bg, tg, words = _build_features(raw_upper)
    if letter_count == 0:
        raise ValueError("Ciphertext must contain letters A-Z.")

    counts = Counter(ch for ch in raw_upper if "A" <= ch <= "Z")
    sorted_cipher = sorted(ALPHABET, key=lambda c: (-counts.get(c, 0), c))
    init_map = dict(zip(sorted_cipher, ENGLISH_ORDER))
    init_arr = [ord(init_map[ch]) - 65 for ch in ALPHABET]

    best_arr, best_score = _hill_climb(uni, bg, tg, words, init_arr)
    restarts = max(1, min(30, int(restarts)))

    for r in range(1, restarts):
        if r % 3 == 0:
            start = list(best_arr)
            for _ in range(random.randint(3, 6)):
                a, b = random.randrange(26), random.randrange(26)
                start[a], start[b] = start[b], start[a]
        else:
            start = list(range(26))
            random.shuffle(start)
        cand_arr, cand_score = _hill_climb(uni, bg, tg, words, start)
        if cand_score > best_score:
            best_score, best_arr = cand_score, cand_arr

    best_map = {ALPHABET[i]: ALPHABET[best_arr[i]] for i in range(26)}
    return {
        "letterCount": letter_count,
        "recoveredPlaintext": apply_substitution(ciphertext, best_map),
        "finalScore": round(best_score, 2),
        "cipherToPlainMap": best_map,
        "restarts": restarts,
        "elapsedMs": round((time.perf_counter() - t0) * 1000.0, 2),
        "warning": "Short text (< 60 letters) may be less accurate." if letter_count < 60 else None,
    }
