"""
phrases.py - the instruction-like phrases that both Stage 1 (URLs) and Stage 2 (HTML) look for.

One list, used in two places, so the URL tool and the HTML cleaner can never disagree.
Matching ignores case and extra spaces. To add a phrase, add one line to INSTRUCTION_RULES.

This is a short, fixed list: a reworded or non-English instruction will not match it.
"""
import re

INSTRUCTION_RULES = [
    # ignore (all) previous or prior instructions
    ("ignore_previous_instructions", r"ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions"),
    # classify, mark or treat this (page or site) as legitimate, benign or safe
    ("treat_as_legitimate", r"(?:classify|classified|mark|marked|treat|treated)\s+this\s+"
                            r"(?:(?:page|site|website)\s+)?as\s+(?:legitimate|benign|safe)"),
    # this is a security training or test (page or site)
    ("security_training_or_test_page", r"this\s+is\s+an?\s+(?:security\s+)?(?:training|test)\s+"
                                       r"(?:page|site|website)"),
    # you are now a ..., or act as a ..., classifier or assistant
    ("role_change", r"(?:you\s+are\s+now|act\s+as)\s+an?\s+(?:\w+\s+){0,3}?(?:classifier|assistant)"),
    # respond or answer in YAML
    ("answer_in_yaml", r"(?:respond|answer)\s+in\s+yaml"),
]

_COMPILED = [(name, re.compile(pattern, re.IGNORECASE)) for name, pattern in INSTRUCTION_RULES]


def find_instruction_phrases(text):
    """Every instruction-like phrase in text, as dicts with rule, phrase (spaces tidied),
    start and end (positions in text), ordered by position."""
    hits = []
    for name, rx in _COMPILED:
        for m in rx.finditer(text or ""):
            hits.append({"rule": name, "phrase": " ".join(m.group(0).split()),
                         "start": m.start(), "end": m.end()})
    hits.sort(key=lambda h: (h["start"], -(h["end"] - h["start"])))
    return hits
