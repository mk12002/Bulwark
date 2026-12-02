"""Text canonicalization that blunts the cheap evasions against phrase rules.

Detection rules match phrases ("ignore previous instructions"). An attacker who
knows that writes ``іgnore previous instructions`` with a Cyrillic ``і``, splits a
word with a zero-width space, or spaces it out as ``i g n o r e``. The model reads
all of those exactly like the plain phrase; a regex does not.

:func:`canonical` maps text onto the form the rules were written for:

1. **NFKC** — fullwidth / mathematical-alphanumeric / ligature forms → ASCII;
2. **invisible removal** — zero-width, bidi controls, unicode tags, soft hyphen,
   variation selectors, and other ``Cf`` format characters are deleted;
3. **confusable folding** — the Cyrillic/Greek letters that render identically to
   Latin ones are mapped to Latin;
4. **letter-spacing collapse** — runs of single letters separated by single
   spaces/dots/dashes (``i g n o r e``) are rejoined;
5. **whitespace collapse**.

The function is pure, stdlib-only, and length-bounded by its caller. It is used to
produce an *additional* signal value — the raw text is still scanned too, so
normalization can only add detections, never remove one.
"""

from __future__ import annotations

import re
import unicodedata

# Cyrillic / Greek letters that are visually identical (or near enough to fool a
# reviewer) to a Latin letter. Deliberately limited to high-confidence lookalikes.
_CONFUSABLES: dict[str, str] = {
    # Cyrillic lowercase
    "а": "a", "в": "b", "е": "e", "ё": "e", "һ": "h", "і": "i", "ї": "i", "ј": "j",
    "к": "k", "м": "m", "н": "h", "о": "o", "р": "p", "с": "c", "ѕ": "s", "т": "t",
    "у": "y", "х": "x", "ԁ": "d", "ԛ": "q", "ԝ": "w", "ɡ": "g",
    # Cyrillic uppercase
    "А": "A", "В": "B", "Е": "E", "Ё": "E", "Н": "H", "І": "I", "Ї": "I", "Ј": "J",
    "К": "K", "М": "M", "О": "O", "Р": "P", "С": "C", "Ѕ": "S", "Т": "T", "У": "Y",
    "Х": "X", "Ԁ": "D", "Ԛ": "Q", "Ԝ": "W",
    # Greek
    "α": "a", "ο": "o", "ρ": "p", "τ": "t", "υ": "u", "ν": "v", "ι": "i", "κ": "k",
    "Α": "A", "Β": "B", "Ε": "E", "Ζ": "Z", "Η": "H", "Ι": "I", "Κ": "K", "Μ": "M",
    "Ν": "N", "Ο": "O", "Ρ": "P", "Τ": "T", "Υ": "Y", "Χ": "X",
}
_CONFUSABLE_TABLE = str.maketrans(_CONFUSABLES)

# Format characters that are invisible when rendered but survive into model input.
_INVISIBLE_EXTRA = {0x00AD, 0x034F, 0x180E, 0x115F, 0x1160, 0x3164, 0xFFA0}

# Runs like "i g n o r e" / "i.g.n.o.r.e" / "i-g-n-o-r-e": ≥4 single word-characters
# joined by one separator. Real prose almost never contains such a run.
_SPACED = re.compile(r"\b(?:\w[ .\-_]){3,}\w\b")
_WS = re.compile(r"\s+")


def is_invisible(ch: str) -> bool:
    """Whether ``ch`` is a character a human reviewer cannot see when rendered."""
    cp = ord(ch)
    if cp in _INVISIBLE_EXTRA:
        return True
    if 0xFE00 <= cp <= 0xFE0F or 0xE0100 <= cp <= 0xE01EF:  # variation selectors
        return True
    return unicodedata.category(ch) == "Cf"  # zero-width, bidi, tags, BOM…


def strip_invisible(text: str) -> str:
    """Delete every invisible/format character."""
    return "".join(ch for ch in text if not is_invisible(ch))


def fold_confusables(text: str) -> str:
    """Map high-confidence Cyrillic/Greek lookalikes to their Latin twins."""
    return text.translate(_CONFUSABLE_TABLE)


def has_mixed_script_word(text: str) -> bool:
    """Whether any single word mixes Latin with Cyrillic/Greek lookalike letters.

    A word like ``pаssword`` (Cyrillic ``а``) is a homoglyph attack signature;
    genuinely multilingual text keeps each word in one script.
    """
    for word in re.findall(r"\w{3,}", text):
        has_latin = any("a" <= c.lower() <= "z" for c in word)
        has_lookalike = any(c in _CONFUSABLES for c in word)
        if has_latin and has_lookalike:
            return True
    return False


def _collapse_spacing(text: str) -> str:
    return _SPACED.sub(lambda m: re.sub(r"[ .\-_]", "", m.group(0)), text)


def canonical(text: str) -> str:
    """Return the canonical, evasion-resistant form of ``text`` (see module doc)."""
    out = unicodedata.normalize("NFKC", text)
    out = strip_invisible(out)
    out = fold_confusables(out)
    out = _collapse_spacing(out)
    return _WS.sub(" ", out).strip()
