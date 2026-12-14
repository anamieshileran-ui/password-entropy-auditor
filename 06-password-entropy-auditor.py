"""06-password-entropy-auditor.py — Python port of the JavaScript auditor.

Estimates password entropy (bits) from character classes, converts entropy
into a brute-force crack-time estimate at a given guesses-per-second rate,
and flags common pattern weaknesses (repeats, sequences, keyboard walks,
years, leetspeak dictionary words).

Run with:  python 20-unique-codes/06-password-entropy-auditor.py
Standard library only (``math``, ``re``).
"""

import math
import re

# Common passwords / dictionary stems checked after leetspeak normalisation.
COMMON = [
    "password", "letmein", "qwerty", "admin", "welcome", "monkey", "dragon",
    "football", "iloveyou", "sunshine", "princess", "shadow", "master",
    "hello", "secret", "computer", "internet", "superman", "trustno1",
]

SEQUENCE_RE = re.compile(
    r"(abc|bcd|cde|def|efg|fgh|ghi|hij|ijk|jkl|klm|lmn|mno|nop|opq|pqr|qrs"
    r"|rst|stu|tuv|uvw|vwx|wxy|xyz|012|123|234|345|456|567|678|789)",
    re.IGNORECASE,
)


def character_classes(password: str) -> dict:
    """Detect which character classes a password uses and their pool sizes.

    Args:
        password: Password to analyse.

    Returns:
        Flags plus ``poolSize`` (lower 26, upper 26, digits 10, symbols 33).
    """
    found = {
        "lowercase": bool(re.search(r"[a-z]", password)),
        "uppercase": bool(re.search(r"[A-Z]", password)),
        "digits": bool(re.search(r"\d", password)),
        "symbols": bool(re.search(r"[^a-zA-Z0-9]", password)),
    }
    pool = 0
    if found["lowercase"]:
        pool += 26
    if found["uppercase"]:
        pool += 26
    if found["digits"]:
        pool += 10
    if found["symbols"]:
        pool += 33
    found["poolSize"] = pool
    return found


def find_weaknesses(password: str) -> list[str]:
    """Find pattern weaknesses in a password.

    Args:
        password: Password to inspect.

    Returns:
        Human-readable weakness descriptions (possibly empty).
    """
    weaknesses: list[str] = []
    if len(password) < 8:
        weaknesses.append("shorter than 8 characters")
    if re.search(r"(.)\1{2,}", password):
        weaknesses.append("repeated characters (aaa)")
    if SEQUENCE_RE.search(password):
        weaknesses.append("contains an alphabetical/numeric sequence")
    if re.search(r"qwerty|asdf|zxcv", password, re.IGNORECASE):
        weaknesses.append("contains a keyboard walk")
    if re.search(r"(19|20)\d{2}", password):
        weaknesses.append("contains a year")
    lowered = (
        password.lower()
        .replace("@", "a").replace("4", "a").replace("8", "b")
        .replace("3", "e").replace("1", "i").replace("!", "i")
        .replace("0", "o").replace("5", "s").replace("$", "s")
        .replace("7", "t")
    )
    for word in COMMON:
        if word.replace("1", "i") in lowered:
            weaknesses.append(f'contains a common word (normalised: "{word}")')
            break
    if len(password) < 6 and len(set(password)) == len(password):
        weaknesses.append("very low character variety")
    return weaknesses


def format_duration(seconds: float) -> str:
    """Format a duration in seconds as a human-readable string.

    Args:
        seconds: Duration in seconds.

    Returns:
        e.g. ``"3.2 years"``, ``"5 minutes"``, ``"instant"``.
    """
    if not math.isfinite(seconds):
        return "effectively never"
    if seconds < 1:
        return "instant"
    units = [
        (31_557_600, "year"), (2_592_000, "month"), (604_800, "week"),
        (86_400, "day"), (3_600, "hour"), (60, "minute"), (1, "second"),
    ]
    for size, name in units:
        if seconds >= size:
            value = seconds / size
            shown = str(round(value)) if value >= 100 else f"{value:.1f}"
            return f"{shown} {name}{'s' if value >= 2 else ''}"
    return "instant"


def audit_password(password: str, guesses_per_second: float = 1e10) -> dict:
    """Audit a password.

    Args:
        password: Password to audit.
        guesses_per_second: Offline brute-force rate (default 10 billion/s).

    Returns:
        Report dict with length, pool size, entropy bits, average crack
        seconds, human crack time, strength label, and weaknesses.
        Crack time uses the average case (half the keyspace).

    Raises:
        TypeError: If ``password`` is not a non-empty string.
        ValueError: If ``guesses_per_second`` is not positive.
    """
    if not isinstance(password, str) or not password:
        raise TypeError("password must be a non-empty string")
    if not guesses_per_second > 0:
        raise ValueError("guessesPerSecond must be positive")
    pool_size = character_classes(password)["poolSize"]
    entropy_bits = len(password) * math.log2(max(pool_size, 1))
    combinations = 2 ** entropy_bits
    average_seconds = combinations / 2 / guesses_per_second
    if entropy_bits >= 128:
        strength = "excellent"
    elif entropy_bits >= 90:
        strength = "strong"
    elif entropy_bits >= 60:
        strength = "fair"
    elif entropy_bits >= 36:
        strength = "weak"
    else:
        strength = "very weak"
    return {
        "length": len(password),
        "poolSize": pool_size,
        "entropyBits": round(entropy_bits * 10) / 10,
        "averageCrackSeconds": average_seconds,
        "crackTime": format_duration(average_seconds),
        "strength": strength,
        "weaknesses": find_weaknesses(password),
    }


def main() -> None:
    """Demo entry point. Sample passwords are fictional teaching examples."""
    samples = ["123456", "P@55w0rd!", "qwerty123", "Tr7$k9!mQ2#z",
               "correct horse battery staple"]
    print("=== Password entropy auditor (offline attack at 10^10 guesses/sec) ===")
    for sample in samples:
        report = audit_password(sample)
        print(f'\n"{sample}"  [{report["strength"]}]')
        print(f'  length={report["length"]} pool={report["poolSize"]} '
              f'entropy={report["entropyBits"]} bits')
        print(f'  average crack time: {report["crackTime"]}')
        weaknesses = report["weaknesses"]
        print(f'  weaknesses: {"; ".join(weaknesses) if weaknesses else "none detected"}')


if __name__ == "__main__":
    main()
