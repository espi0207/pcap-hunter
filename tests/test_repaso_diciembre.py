"""Repaso del 23 de diciembre: LDAP, Telnet, formularios en dos paquetes y Responder."""

import struct

import pytest

from pcaphunter.craft import dns_answer, dns_query
from pcaphunter.creds import CredentialSniffer
from pcaphunter.decode import Packet
from pcaphunter.detectors import run_detectors

PC, SERVER, EVIL, ALL = "192.168.1.10", "192.168.1.2", "192.168.1.66", "192.168.1.255"


def tcp(payload: bytes, dport: int, back: bool = False, sport: int = 50000) -> Packet:
    src, dst, sp, dp = (SERVER, PC, dport, sport) if back else (PC, SERVER, sport, dport)
    return Packet(ts=1.0, length=len(payload), proto="TCP", src=src, dst=dst, sport=sp, dport=dp, payload=payload)


def udp(ts: float, src: str, dst: str, sport: int, dport: int, payload: bytes) -> Packet:
    return Packet(ts=ts, length=100, proto="UDP", src=src, dst=dst, sport=sport, dport=dport, payload=payload)


def creds(*packets: Packet):
    sniffer = CredentialSniffer()
    return [(c.protocol, c.user, c.secret) for p in packets for c in sniffer.feed(p)]


def ber(tag: int, value: bytes, windows: bool = False) -> bytes:
    return bytes([tag]) + (b"\x84" + struct.pack("!I", len(value)) if windows else bytes([len(value)])) + value


def bind(user: bytes, password: bytes, auth: int = 0x80, windows: bool = False) -> bytes:
    body = ber(0x02, b"\x03") + ber(0x04, user) + ber(auth, password)
    return ber(0x30, ber(0x02, b"\x01") + ber(0x60, body, windows), windows)


@pytest.mark.parametrize("windows", [False, True])
def test_ldap_simple_bind(windows):
    packet = tcp(bind(b"CN=ana,DC=empresa,DC=local", b"Secreta1", windows=windows), 389)
    assert creds(packet) == [("LDAP", "CN=ana,DC=empresa,DC=local", "Secreta1")]


def test_ldap_without_a_password_in_the_clear():
    assert creds(tcp(bind(b"", b""), 389)) == []  # anónimo
    assert creds(tcp(bind(b"", b"GSS-SPNEGO", auth=0xA3), 389)) == []  # SASL


def test_ldap_garbage_does_not_break_it():
    good = bind(b"CN=ana", b"Secreta1", windows=True)
    for cut in range(len(good)):
        creds(tcp(good[:cut], 389))
    creds(tcp(b"\x30\xff\xff\xff\xff", 389), tcp(bytes(range(256)), 389))


HEAD = (
    b"POST /login HTTP/1.1\r\nHost: x\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 21\r\n\r\n"
)


def test_form_whose_body_comes_in_another_packet():
    assert creds(tcp(HEAD, 80), tcp(b"user=ana&pass=Secreta", 80)) == [("formulario HTTP", "ana", "Secreta")]
    assert creds(tcp(HEAD, 80), tcp(b"user=ana&", 80), tcp(b"pass=Secreta", 80)) == [
        ("formulario HTTP", "ana", "Secreta")
    ]


def test_header_credentials_are_not_repeated_when_the_body_arrives():
    head = HEAD.replace(b"Host: x", b"Authorization: Basic YW5hOmNsYXZl")
    assert creds(tcp(head, 80), tcp(b"user=ana&pass=Secreta", 80)) == [
        ("HTTP Basic", "ana", "clave"),
        ("formulario HTTP", "ana", "Secreta"),
    ]


def test_body_of_another_connection_is_not_mixed():
    assert creds(tcp(HEAD, 80), tcp(b"user=ana&pass=Secreta", 80, sport=50001)) == []


def test_telnet_key_by_key():
    keys = lambda text: [tcp(bytes([c]), 23) for c in text]  # noqa: E731
    session = [
        tcp(b"\xff\xfd\x18\xff\xfb\x01", 23),
        tcp(b"\xff\xfb\x03Router1 login: ", 23, back=True),
        *keys(b"anx\x7fa\r"),
        tcp(b"\r\nPassword: ", 23, back=True),
        *keys(b"Secreta1\r"),
        tcp(b"\r\nLast login: hoy\r\n$ ", 23, back=True),
        *keys(b"ls\r"),
    ]
    assert creds(*session) == [("Telnet", "ana", "Secreta1")]


def netbios(name: str, response: bool, kind: int = 0x20) -> bytes:
    raw = name.upper().ljust(15).encode() + b"\0"
    encoded = bytes(x for c in raw for x in (0x41 + (c >> 4), 0x41 + (c & 15)))
    counts = (0, 1, 0, 0) if response else (1, 0, 0, 0)
    head = struct.pack("!HH4H", 7, 0x8500 if response else 0x0110, *counts)
    return head + b"\x20" + encoded + b"\0" + struct.pack("!HH", kind, 1) + bytes(12)


def rules(packets):
    return [f.rule for f in run_detectors(packets)]


def test_responder_over_llmnr():
    packets = []
    for i, name in enumerate(["servidro", "impresora", "nas"]):
        packets.append(udp(i, PC, "224.0.0.252", 50000 + i, 5355, dns_query(i, name)))
        packets.append(udp(i + 0.1, EVIL, PC, 5355, 50000 + i, dns_answer(i, name, EVIL)))
    [finding] = run_detectors(packets)
    assert finding.rule == "name_poisoning" and finding.src == EVIL and "impresora" in finding.details
    assert finding.wireshark == f"ip.src=={EVIL} && (llmnr || nbns)"


def test_responder_over_netbios():
    packets = []
    for i, name in enumerate(["servidro", "impresora", "nas"]):
        packets.append(udp(i, PC, ALL, 137, 137, netbios(name, False)))
        packets.append(udp(i + 0.1, EVIL, PC, 137, 137, netbios(name, True)))
    assert rules(packets) == ["name_poisoning"]


def test_answering_wpad_is_enough():
    assert rules([udp(0, EVIL, PC, 5355, 50000, dns_answer(1, "wpad", EVIL))]) == ["name_poisoning"]


def test_a_computer_answering_for_itself_is_normal():
    assert rules([udp(i, SERVER, PC, 5355, 50000, dns_answer(i, "nas", SERVER)) for i in range(9)]) == []


def test_a_wins_server_is_normal():
    packets = []
    for i, name in enumerate(["uno", "dos", "tres", "cuatro"]):
        packets.append(udp(i, PC, SERVER, 137, 137, netbios(name, False)))
        packets.append(udp(i + 0.1, SERVER, PC, 137, 137, netbios(name, True)))
    assert rules(packets) == []
