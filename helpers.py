import secrets, string, re
from dataclasses import dataclass


@dataclass
class Strength:
    score: int
    label: str
    advice: str


def gen_password(length=16, use_symbols=True) -> str:
    # Normaliza longitud: mínimo 8, máximo 128
    try:
        length = int(length or 16)
    except Exception:
        length = 16
    length = max(8, min(128, length))
    alphabet = string.ascii_letters + string.digits
    if use_symbols:
        alphabet += "!@#$%^&*()-_=+[]{};:,.?/"
    return ''.join(secrets.choice(alphabet) for _ in range(length))


def estimate_strength(pw: str) -> Strength:
    classes = sum(bool(re.search(r, pw)) for r in [r"[a-z]", r"[A-Z]", r"[0-9]", r"[^A-Za-z0-9]"])
    length = len(pw)
    score = 0
    if length >= 8: score += 1
    if length >= 12: score += 1
    if length >= 16: score += 1
    score += max(0, classes - 1)
    score = min(score, 5)
    labels = ["muy débil","débil","aceptable","fuerte","muy fuerte","excelente"]
    adv = [
        "Usa más caracteres y mezcla mayúsculas, minúsculas, números y símbolos.",
        "Súmale longitud y variedad de caracteres.",
        "Podrías mejorar la longitud (12+) y agregar símbolos.",
        "Bien. Si puedes, sube a 16+ y evita patrones.",
        "Muy bien. Mantén longitud y evita reutilización.",
        "Excelente. No la reutilices y considera un gestor."
    ]
    return Strength(score, labels[score], adv[score])


