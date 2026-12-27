"""Break a Caesar cipher by trying all 26 shifts.

Each candidate is scored with the chi-squared statistic: how far its letter
counts are from the counts we would expect in English text. A small bonus for
common English words helps on short messages. Lower score = more English-like.
"""
import math
import re

from algorithms.caesar import decrypt as caesar_decrypt

# Relative letter frequencies in English, in percent (a..z).
ENGLISH_FREQ = [
    8.167, 1.492, 2.782, 4.253, 12.702, 2.228, 2.015, 6.094, 6.966, 0.153,
    0.772, 4.025, 2.406, 6.749, 7.507, 1.929, 0.095, 5.987, 6.327, 9.056,
    2.758, 0.978, 2.360, 0.150, 1.974, 0.074,
]

COMMON_WORDS = set("""
the be to of and a in that have i it for not on with he as you do at this but his by
from they we say her she or an will my one all would there their what so up out if
about who get which go me when make can like time no just him know take people into
year your good some could them see other than then now look only come its over think
also back after use two how our work first well way even new want because any these
give day most us is are was were has had been am did said very more here where why
""".split())

MAX_TEXT = 20000


def letter_counts(text):
    """Count the 26 English letters (case-insensitive); everything else is ignored."""
    counts = [0] * 26
    for ch in text.lower():
        if "a" <= ch <= "z":
            counts[ord(ch) - 97] += 1
    return counts


def chi_squared(counts):
    total = sum(counts)
    if total == 0:
        return math.inf
    return sum((c - total * f / 100) ** 2 / (total * f / 100)
               for c, f in zip(counts, ENGLISH_FREQ))


def word_ratio(text):
    """Share of the words in `text` that are in our list of common English words."""
    words = re.findall(r"[a-z]+", text.lower())
    if not words:
        return 0.0
    return sum(w in COMMON_WORDS for w in words) / len(words)


def percentages(counts):
    total = sum(counts) or 1
    return [round(100 * c / total, 2) for c in counts]


def break_caesar(text):
    if not text.strip():
        raise ValueError("Text is empty")
    if len(text) > MAX_TEXT:
        raise ValueError(f"Text is too long (max {MAX_TEXT} characters).")
    cipher_counts = letter_counts(text)
    letters = sum(cipher_counts)
    if letters == 0:
        raise ValueError("The text has no English letters (A-Z), so there is nothing to break.")

    candidates = []
    for shift in range(26):
        plain = caesar_decrypt(text, shift)
        counts = letter_counts(plain)
        chi = chi_squared(counts)
        words = word_ratio(plain)
        candidates.append({
            "shift": shift,
            "text": plain,
            "chi2": round(chi, 2),
            "words": round(words, 2),
            # common words lower (improve) the score by up to a factor of 3
            "score": round(chi / (1 + 2 * words), 2),
            "freq": percentages(counts),
        })

    ranked = sorted(candidates, key=lambda c: c["score"])
    best, second = ranked[0], ranked[1]
    confidence, note = _judge(letters, best, second)
    return {
        "letters": letters,
        "best": best["shift"],
        "confidence": confidence,
        "note": note,
        "english": ENGLISH_FREQ,
        "cipher_freq": percentages(cipher_counts),
        "candidates": candidates,            # in shift order 0..25
        "ranking": [c["shift"] for c in ranked],
    }


def _judge(letters, best, second):
    """Be honest about how much the ranking can be trusted."""
    per_letter = best["chi2"] / letters      # typical English: well below 1
    gap = second["score"] / best["score"] if best["score"] else math.inf
    if letters < 8:
        return "low", (f"Only {letters} letters: far too short for frequency analysis. "
                       "The top result is a guess, so read the other candidates too.")
    if per_letter > 1.2 and best["words"] < 0.3:
        return "low", ("Even the best candidate does not look like English. The text may be "
                       "in another language, not a Caesar cipher, or too unusual to rank.")
    if letters < 30:
        return "medium", (f"Only {letters} letters: letter counts are noisy on short text, "
                          "so check the next candidates before trusting the result.")
    if gap < 1.5:
        return "medium", (f"The runner-up scores almost as well ({gap:.1f}x), "
                          "so read it too before trusting the result.")
    return "high", (f"{letters} letters, and the best shift is clearly ahead of the others "
                    f"({gap:.1f}x better than the runner-up).")
