import re

_LATEX_RE = re.compile(r"\$|\\(?:ge|le|geq|leq|neq|approx|times|rightarrow|leftarrow|to)\b")
_IP_RE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")


def polish_rejection_reason(card, polished, severity):
    if _LATEX_RE.search(polished):
        return "LaTeX/math notation in output"
    if severity.lower() not in polished.lower():
        return f"authoritative severity '{severity}' missing"
    card_ips = set(_IP_RE.findall(card))
    out_ips = set(_IP_RE.findall(polished))
    dropped = card_ips - out_ips
    if dropped:
        return f"dropped source IP(s): {sorted(dropped)}"
    fabricated = out_ips - card_ips
    if fabricated:
        return f"fabricated IP(s): {sorted(fabricated)}"
    return None


def guarded_polish(card, severity, polish_fn):
    try:
        polished = polish_fn(card)
    except Exception as err:
        return card, f"polish failed ({type(err).__name__})"
    reason = polish_rejection_reason(card, polished, severity)
    if reason:
        return card, f"polish rejected ({reason})"
    return polished, None
