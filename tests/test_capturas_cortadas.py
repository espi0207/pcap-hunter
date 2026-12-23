"""Una captura a medias no puede acabar en «Sin hallazgos» como si se hubiera mirado entera."""

import json
import re
import struct

import pytest

from pcaphunter.__main__ import main
from pcaphunter.analysis import Analysis, analyze_capture
from pcaphunter.pcapfile import write_pcap
from pcaphunter.report import to_text
from pcaphunter.sample import write_sample
from pcaphunter.units import duration_text


def _pcapng(path, packets: int, cut: int = 0):
    def block(kind, body):
        total = struct.pack("<I", 12 + len(body))
        return struct.pack("<I", kind) + total + body + total

    data = block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)) + block(1, struct.pack("<HHI", 1, 0, 0))
    for i in range(packets):
        data += block(6, struct.pack("<IIIII", 0, 0, i, 60, 60) + b"\x00" * 60)
    path.write_bytes(data[: len(data) - cut])


@pytest.mark.parametrize("cut", [1, 10, 70])
def test_un_pcap_cortado_se_avisa_y_se_analiza_lo_que_hay(tmp_path, cut):
    path = tmp_path / "c.pcap"
    write_pcap(path, [(1.0, b"\x00" * 60), (2.0, b"\x00" * 60)])
    path.write_bytes(path.read_bytes()[:-cut])
    analysis = analyze_capture(path)
    assert analysis.truncated and len(analysis.packets) == 1
    assert "cortada" in to_text(analysis, "c.pcap")


@pytest.mark.parametrize("cut", [1, 30, 90])
def test_un_pcapng_cortado_se_avisa(tmp_path, cut):
    path = tmp_path / "c.pcapng"
    _pcapng(path, 2, cut)
    analysis = analyze_capture(path)
    assert analysis.truncated and len(analysis.packets) == 1


def test_las_enteras_no_avisan(tmp_path):
    _pcapng(tmp_path / "a.pcapng", 2)
    write_sample(tmp_path / "b.pcap")
    write_pcap(tmp_path / "vacia.pcap", [])
    for name in ("a.pcapng", "b.pcap", "vacia.pcap"):
        analysis = analyze_capture(tmp_path / name)
        assert not analysis.truncated
        assert "cortada" not in to_text(analysis, name)


def test_si_no_se_ha_leido_nada_no_dice_sin_hallazgos(tmp_path, capsys):
    path = tmp_path / "c.pcap"
    write_pcap(path, [(1.0, b"\x00" * 60)])
    path.write_bytes(path.read_bytes()[:50])
    assert main([str(path)]) == 2
    out = capsys.readouterr().out
    assert "Sin hallazgos" not in out and "cortada" in out


def test_un_enlace_que_no_se_sabe_leer_tampoco(tmp_path, capsys):
    path = tmp_path / "c.pcap"
    write_pcap(path, [(1.0, b"\x00" * 60)], linktype=147)
    assert main([str(path)]) == 2
    assert "Sin hallazgos" not in capsys.readouterr().out


def test_una_vacia_de_verdad_no_es_un_error(tmp_path, capsys):
    path = tmp_path / "c.pcap"
    write_pcap(path, [])
    assert main([str(path)]) == 0
    assert "Sin hallazgos" not in capsys.readouterr().out


def test_una_mala_no_deja_sin_mirar_las_siguientes(tmp_path, capsys):
    bad, good = tmp_path / "a.pcap", tmp_path / "b.pcap"
    bad.write_bytes(b"\xd4\xc3\xb2\xa1")
    write_sample(good)
    assert main([str(bad), str(good)]) == 2
    captured = capsys.readouterr()
    assert "a.pcap" in captured.err and "b.pcap" in captured.out


def test_el_json_dice_si_estaba_cortada(tmp_path, capsys):
    path = tmp_path / "c.pcap"
    write_pcap(path, [(1.0, b"\x00" * 60), (2.0, b"\x00" * 60)])
    path.write_bytes(path.read_bytes()[:-5])
    main([str(path), "--format", "json"])
    assert json.loads(capsys.readouterr().out)["truncated"] is True


@pytest.mark.parametrize(
    ("seconds", "text"),
    [
        (0, "menos de 1 segundo"),
        (1, "1 segundo"),
        (5.2, "5 segundos"),
        (90, "1,5 minutos"),
        (2400, "40 minutos"),
        (9000, "2,5 horas"),
    ],
)
def test_la_duracion_se_lee_bien(seconds, text):
    assert duration_text(seconds) == text


def test_los_tamanos_llevan_coma(tmp_path):
    write_sample(tmp_path / "b.pcap")
    text = to_text(analyze_capture(tmp_path / "b.pcap"), "b.pcap")
    assert " KB" in text and not re.search(r"\d\.\d+ [KM]B", text)
    assert Analysis([]).truncated is False
