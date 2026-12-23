"""El aviso de contraseña sin cifrar dice a qué web iba (la cabecera Host), no solo a qué IP."""

import pytest

from pcaphunter.creds import CredentialSniffer
from pcaphunter.decode import Packet
from pcaphunter.detectors import Config, detect_cleartext_credentials

FORM = "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: 21\r\n\r\n"


def tcp(payload: str, dport: int = 80, ts: float = 1.0) -> Packet:
    data = payload.encode()
    return Packet(
        ts=ts, length=len(data), proto="TCP", src="192.168.1.10", dst="203.0.113.77", sport=50000, dport=dport,
        payload=data,
    )  # fmt: skip


def avisos(*packets: Packet):
    return detect_cleartext_credentials(list(packets), Config())


def post(host: str) -> str:
    return f"POST /renovar HTTP/1.1\r\nHost: {host}\r\n{FORM}"


def test_dice_a_que_web_iba():
    (f,) = avisos(tcp(post("intranet.nublo.example.acceso-nublo.example") + "user=ana&pass=Secreta"))
    assert "intranet.nublo.example.acceso-nublo.example" in f.details


def test_tambien_si_el_cuerpo_llega_en_otro_paquete():
    (f,) = avisos(tcp(post("web.example")), tcp("user=ana&pass=Secreta"))
    assert "web.example" in f.details


def test_dos_webs_en_la_misma_ip_son_dos_avisos():
    body = "user=ana&pass=Secreta"
    assert len(avisos(tcp(post("a.example") + body), tcp(post("b.example") + body, ts=2.0))) == 2
    assert len(avisos(tcp(post("a.example") + body), tcp(post("A.example:80") + body, ts=2.0))) == 1


def test_sin_cabecera_o_si_solo_repite_la_ip_no_dice_nada():
    for head in ("POST / HTTP/1.1\r\n", "POST / HTTP/1.1\r\nHost: 203.0.113.77\r\n", "POST / HTTP/1.1\r\nHost:\r\n"):
        (f,) = avisos(tcp(head + FORM + "user=ana&pass=Secreta"))
        assert "web" not in f.details


def test_lo_que_no_es_http_sigue_igual():
    (f,) = avisos(tcp("USER ana\r\nPASS Secreta\r\n", dport=21))
    assert "web" not in f.details


def test_un_nombre_larguisimo_se_recorta():
    (f,) = avisos(tcp(post("a" * 5000) + "user=ana&pass=Secreta"))
    assert len(f.details) < 400


def test_basic_tambien_lleva_la_web():
    (c,) = CredentialSniffer().feed(
        tcp("GET / HTTP/1.1\r\nHost: router.example\r\nAuthorization: Basic YW5hOng=\r\n\r\n")
    )
    assert c.host == "router.example"


@pytest.mark.parametrize("depth, size", [(1_390, 1_400), (100_000, 1_400), (60_000, 60_000)])
def test_un_json_con_miles_de_corchetes_no_tumba_el_analisis(depth, size):
    """Lo escribe el atacante: sin controlarlo, dejaba sin analizar toda la captura. El tercero es un paquete
    grande, de los que junta la tarjeta de red; con Python antiguo basta el primero."""
    head = f"POST / HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: {depth}\r\n\r\n"
    body = [tcp("[" * min(size, depth - i), ts=1 + i / 1e6) for i in range(0, depth, size)]
    ftp = tcp("USER ana\r\nPASS Secreta\r\n", dport=21, ts=9.0)
    assert [f.title.split(":")[0] for f in avisos(tcp(head), *body, ftp)] == ["Contraseña en claro por FTP"]
