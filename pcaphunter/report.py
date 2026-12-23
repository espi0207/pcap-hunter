"""Informe en texto (terminal) y JSON."""

from __future__ import annotations

import json
from datetime import datetime

from .analysis import Analysis
from .ansi import clean, paint
from .detectors import Severity
from .units import duration_text, size_text

COLOR = {Severity.CRITICAL: "bright_red", Severity.HIGH: "red", Severity.MEDIUM: "yellow", Severity.LOW: "blue"}
INDENT = " " * 10
CUT = "La captura está cortada: falta el final. Solo se ha mirado lo que hay antes del corte."


def _time(ts: float) -> str:
    return datetime.fromtimestamp(ts).strftime("%H:%M:%S")


def to_text(analysis: Analysis, source: str) -> str:
    out = [paint(f"pcap-hunter: {source}", "bold", "cyan")]
    if analysis.packets:
        start = datetime.fromtimestamp(analysis.packets[0].ts)
        out.append(
            paint(f"{start:%Y-%m-%d %H:%M:%S} (hora local), {duration_text(analysis.duration)} de tráfico", "gray")
        )
    total_bytes = sum(p.length for p in analysis.packets)
    protocols = ", ".join(f"{name} {n}" for name, n in analysis.protocols().most_common(6))
    out.append(
        f"{paint(str(len(analysis.packets)), 'bold')} paquetes ({size_text(total_bytes)})"
        + (f": {protocols}" if protocols else "")
    )
    if analysis.truncated:
        out.append(paint(CUT, "yellow"))
    if analysis.malformed:
        out.append(paint(f"{analysis.malformed} paquete(s) mal formados se han saltado", "yellow"))
    for linktype, n in analysis.unsupported.items():
        out.append(paint(f"{n} paquete(s) con un tipo de enlace que no sé leer ({linktype})", "yellow"))
    out.append("")

    if not analysis.packets:
        out.append(paint("No hay ningún paquete que analizar.", "yellow"))
    elif not analysis.findings:
        out.append(paint("Sin hallazgos.", "green"))
    for f in analysis.findings:
        tag = paint(f"[{f.severity.label}]".ljust(len(INDENT)), "bold", COLOR[f.severity])
        span = _time(f.first_seen) + (f" -> {_time(f.last_seen)}" if f.last_seen - f.first_seen >= 1 else "")
        out.append(f"{tag}{paint(clean(f.title), 'bold')}")
        out.append(INDENT + paint(span + (f"  ({f.mitre})" if f.mitre else ""), "gray"))
        out.append(INDENT + clean(f.details))
        if f.wireshark:
            out.append(INDENT + paint(f"Wireshark: {clean(f.wireshark)}", "gray"))
        out.append("")

    talkers = ", ".join(f"{ip} ({size_text(n)})" for ip, n in analysis.top_talkers())
    if talkers:
        out.append(f"{paint('Quién más envía:', 'bold')}      {talkers}")
    domains = ", ".join(f"{clean(d)} ({n})" for d, n in analysis.top_domains())
    if domains:
        out.append(f"{paint('Dominios más pedidos:', 'bold')}  {domains}")
    return "\n".join(out).rstrip()


def to_json(analysis: Analysis, source: str) -> str:
    return json.dumps(
        {
            "source": source,
            "packets": len(analysis.packets),
            "malformed": analysis.malformed,
            "truncated": analysis.truncated,
            "duration": analysis.duration,
            "protocols": dict(analysis.protocols()),
            "top_talkers": analysis.top_talkers(),
            "top_domains": analysis.top_domains(),
            "findings": [f.to_dict() for f in analysis.findings],
        },
        indent=2,
        ensure_ascii=False,
    )
