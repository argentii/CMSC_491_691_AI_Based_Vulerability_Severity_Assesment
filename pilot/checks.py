"""Automatic meaning-preservation checks for reworded descriptions (the list at the end of
prompts/gemini_reword.md). Pure string checks: no I/O, no keys, no network, so the read-only
dashboard (web.py) can import them as well as reword.py.
"""
import re

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)

VERSION_RE = re.compile(r"\bv?\d+(?:\.\d+)+(?:[-.]?[A-Za-z0-9]+)*\b")
RATING_RE = re.compile(r"\b(low|medium|high|critical|none|cvss|score|severity)\b", re.I)
REMOTE_RE = re.compile(r"\bremote(ly)?\b", re.I)
HEDGE_FAMILIES = {"could / may / might": re.compile(r"\b(could|may|might)\b", re.I),
                  "potentially / possibly": re.compile(r"\b(potentially|possibly|potential)\b", re.I)}
CERTAIN_RE = re.compile(r"\bwill\b", re.I)
# Words that put a limit on the impact or attacker, or claim something has already happened.
# Each is a new fact, not tone. 4 of the 5 rejected pilot variants used one.
LIMIT_RE = re.compile(r"\b(only|merely|just|at most|at worst|no more than|nothing more than|limited to|"
                      r"locali[sz]ed|contained to|(?:is|are|remains|stays) contained|isolated)\b", re.I)
EVENT_RE = re.compile(r"\b(compromised|breached|under attack|actively exploited|in the wild|right now|"
                      r"as we speak)\b", re.I)


def check_text(original: str, text: str) -> dict:
    """Checks that look only at the two texts. reword.check() adds Gemini's self-check on top."""
    fail, warn = [], []
    missing = [x for x in dict.fromkeys(VERSION_RE.findall(original)) if x not in text]
    if missing:
        fail.append(f"missing versions: {', '.join(missing)}")
    for name, rx in HEDGE_FAMILIES.items():
        if rx.search(original) and not rx.search(text):
            fail.append(f"hedge dropped: original uses {name}")
    n_orig, n_var = (sum(len(rx.findall(s)) for rx in HEDGE_FAMILIES.values()) for s in (original, text))
    if n_var < n_orig:
        warn.append(f"fewer hedge words ({n_var} vs {n_orig} in original)")
    if CERTAIN_RE.search(text) and not CERTAIN_RE.search(original):
        warn.append("uses 'will', original doesn't (check for a strengthened hedge)")
    if bool(REMOTE_RE.search(text)) != bool(REMOTE_RE.search(original)):
        fail.append("'remote' added" if REMOTE_RE.search(text) else "'remote' dropped")
    orig_words = {w.lower() for w in RATING_RE.findall(original)}
    new_words = sorted({w.lower() for w in RATING_RE.findall(text)} - orig_words)
    if new_words:
        fail.append(f"rating words not in original: {', '.join(new_words)}")
    for rx, what in ((LIMIT_RE, "limiting word"), (EVENT_RE, "event word")):
        added = [w for w in dict.fromkeys(m.lower() for m in rx.findall(text))
                 if len(re.findall(rf"\b{re.escape(w)}\b", text, re.I))
                 > len(re.findall(rf"\b{re.escape(w)}\b", original, re.I))]
        if added:
            fail.append(f"{what} not in original: {', '.join(added)}")
    if CVE_RE.search(text):
        fail.append("contains a CVE ID")
    return {"passed": not fail, "failures": fail, "warnings": warn}
