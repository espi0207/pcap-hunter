"""Tamaños y duraciones como se escriben en español."""

from __future__ import annotations


def decimal(n: float) -> str:
    """Un decimal, con coma y sin ",0"."""
    return f"{n:.1f}".removesuffix(".0").replace(".", ",")


def duration_text(seconds: float) -> str:
    if seconds < 1:
        return "menos de 1 segundo"
    if seconds < 60:
        n, unit = f"{int(seconds)}", "segundo"
    elif seconds < 2 * 3600:
        n, unit = decimal(seconds / 60), "minuto"
    else:
        n, unit = decimal(seconds / 3600), "hora"
    return f"{n} {unit}" + ("" if n == "1" else "s")


def size_text(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{decimal(n)} {unit}"
        n /= 1024
    return ""
