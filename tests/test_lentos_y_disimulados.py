"""Quien va despacio para no ser visto: escaneos de horas y latidos con mucha variación."""

import random

from pcaphunter.decode import ACK, PSH, RST, SYN, Packet
from pcaphunter.detectors import Severity, run_detectors

PC, SERVER = "10.0.0.9", "10.0.0.5"


def tcp(ts, src, dst, sport, dport, flags, payload=b""):
    return Packet(
        ts=ts, length=60, proto="TCP", src=src, dst=dst, sport=sport, dport=dport, flags=flags, payload=payload
    )


def attempt(ts, dst, sport, dport, answer):
    """Un intento de conexión y lo que contesta el otro: abierto, cerrado o nada."""
    out = [tcp(ts, PC, dst, sport, dport, SYN)]
    if answer == "abierto":
        out += [
            tcp(ts + 0.01, dst, PC, dport, sport, SYN | ACK),
            tcp(ts + 0.02, PC, dst, sport, dport, PSH | ACK, b"hola"),
        ]
    elif answer == "cerrado":
        out.append(tcp(ts + 0.01, dst, PC, dport, sport, RST | ACK))
    return out


def found(packets):
    return {f.rule: f for f in run_detectors(packets)}


def beacon(variation, count=60, seed=1):
    rng, t, out = random.Random(seed), 0.0, []
    for i in range(count):
        out += attempt(t, "203.0.113.9", 40000 + i, 443, "abierto")
        t += 60 * (1 + rng.uniform(-variation, variation))
    return out


def test_un_puerto_cada_medio_minuto_tambien_es_un_escaneo():
    packets = [p for i in range(60) for p in attempt(i * 30.0, SERVER, 40000 + i, 1 + i, "cerrado")]
    scan = found(packets)["port_scan"]
    assert scan.src == PC and scan.dst == SERVER and "lento" in scan.title


def test_buscar_un_puerto_en_la_red_despacio_tambien_es_un_barrido():
    packets = [
        p
        for i in range(60)
        for p in attempt(i * 30.0, f"10.0.1.{i}", 40000 + i, 445, "cerrado" if i % 9 else "abierto")
    ]
    sweep = found(packets)["network_sweep"]
    assert sweep.src == PC and "lento" in sweep.title


def test_un_escaneo_rapido_no_sale_dos_veces():
    packets = [p for i in range(200) for p in attempt(i * 0.01, SERVER, 40000 + i, 1 + i, "cerrado")]
    assert [f.rule for f in run_detectors(packets)].count("port_scan") == 1


def test_muchos_puertos_que_contestan_no_son_un_escaneo_lento():
    """Un FTP pasivo o un servidor de juegos: cada conexión va a un puerto distinto, pero abierto."""
    packets = [p for i in range(60) for p in attempt(i * 30.0, SERVER, 40000 + i, 50000 + i, "abierto")]
    assert "port_scan" not in found(packets)


def test_navegar_toda_la_manana_no_es_un_barrido():
    rng = random.Random(3)
    packets = [
        p for i in range(300) for p in attempt(i * 20.0, f"198.51.100.{rng.randrange(200)}", 40000 + i, 443, "abierto")
    ]
    assert "network_sweep" not in found(packets)


def test_una_captura_de_un_solo_sentido_no_inventa_un_barrido():
    """Si no se ven las respuestas de nadie, no se sabe si contestaron."""
    packets = [tcp(i * 20.0, PC, f"198.51.100.{i}", 40000 + i, 443, SYN) for i in range(100)]
    assert "network_sweep" not in found(packets)


def test_latidos_con_mucha_variacion():
    for variation in (0.3, 0.5):
        for seed in range(20):
            finding = found(beacon(variation, seed=seed)).get("beaconing")
            assert finding and finding.severity == Severity.MEDIUM, (variation, seed)
    assert found(beacon(0.05))["beaconing"].severity == Severity.HIGH


def test_con_pocas_conexiones_la_variacion_no_dice_nada():
    assert "beaconing" not in found(beacon(0.5, count=12))


def test_una_persona_que_vuelve_a_la_misma_web_no_es_un_latido():
    for seed in range(200):
        rng, t, packets = random.Random(seed), 0.0, []
        for i in range(60):
            packets += attempt(t, "203.0.113.9", 40000 + i, 443, "abierto")
            t += rng.expovariate(1 / 60)
        assert "beaconing" not in found(packets), seed
