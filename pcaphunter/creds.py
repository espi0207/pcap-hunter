"""Credenciales que viajan en claro por protocolos sin cifrar.

Cualquiera que esté en la misma red (una wifi pública, un switch con el puerto espejo,
un equipo comprometido haciendo ARP spoofing) puede leerlas igual que las lee esto.

No se reconstruyen los flujos TCP: se mira cada paquete por separado. Para casi todo lo
que se busca aquí vale, porque estos comandos son cortos y caben en un solo segmento. Las
dos excepciones se juntan a mano: el formulario web que llega en un paquete aparte de sus
cabeceras y Telnet, que manda cada tecla por separado.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
from dataclasses import dataclass, replace
from urllib.parse import parse_qs

from .decode import Packet

HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"PATCH ", b"DELETE ", b"HEAD ", b"OPTIONS ")
PASSWORD_FIELDS = ("password", "passwd", "pass", "pwd", "contrasena", "clave")
USER_FIELDS = ("username", "user", "login", "email", "usuario")
MAX_BODY = 64 * 1024  # un login no ocupa más; una subida de archivos sí, y no interesa
# Lo que pregunta el servidor de Telnet antes de cada dato.
TELNET_USER = re.compile(r"(?:login|username|user name|usuario)\s*:\s*$", re.IGNORECASE)
TELNET_PASSWORD = re.compile(r"(?:password|contrase\S{1,2}a|clave)\s*:\s*$", re.IGNORECASE)
TELNET_COMMAND = re.compile(rb"\xff(?:\xfa.*?\xff\xf0|[\xfb-\xfe].|.)", re.DOTALL)  # negociación (RFC 854)
IMAP_LOGIN = re.compile(r'^\S+ LOGIN ("[^"]*"|\S+) ("[^"]*"|\S+)', re.IGNORECASE)


@dataclass(frozen=True)
class Credential:
    protocol: str
    user: str | None
    secret: str
    kind: str = "contraseña"  # o "token"
    host: str | None = None  # a qué web iba (la cabecera Host), si era HTTP


def _b64(text: str) -> str | None:
    try:
        return base64.b64decode(text.strip(), validate=True).decode("utf-8", errors="replace")
    except (binascii.Error, ValueError):
        return None


def _field(form: dict[str, str], names: tuple[str, ...], extra: tuple[str, ...] = ()) -> str | None:
    """El valor del campo que se llama como alguno de `names`, o que acaba así: muchas webs
    les ponen algo delante (user_password, j_password, login_email...)."""
    for name in names + extra:
        if form.get(name):
            return form[name]
    for key, value in form.items():
        # Los nombres cortos (pass, user...) solo valen detrás de un separador: "bypass" no es una clave.
        if value and any(key.endswith(n) and (len(n) > 5 or not key[-len(n) - 1].isalnum()) for n in names):
            return value
    return None


def _login(form: dict, protocol: str) -> list[Credential]:
    form = {str(k).lower(): v for k, v in form.items() if isinstance(v, str)}
    password = _field(form, PASSWORD_FIELDS)
    if not password:
        return []
    return [Credential(protocol, _field(form, USER_FIELDS, ("log",)), password)]


def _host(header: str) -> str | None:
    """El nombre de la web, sin el puerto y en minúsculas. Lo escribe quien hace la petición: se recorta."""
    name = re.sub(r":\d+$", "", header.strip()).lower().rstrip(".")
    return name[:120] or None


def _http(payload: bytes) -> list[Credential]:
    head, _, body = payload.partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    headers = {}
    for line in lines[1:]:
        name, sep, value = line.partition(":")
        if sep:
            headers[name.strip().lower()] = value.strip()
    found = []
    # La del proxy va en su propia cabecera y se manda en cada petición, también en claro.
    for header, where in (("authorization", "HTTP"), ("proxy-authorization", "proxy HTTP")):
        scheme, _, value = headers.get(header, "").partition(" ")
        if scheme.lower() == "basic" and (decoded := _b64(value)) and ":" in decoded:
            user, _, password = decoded.partition(":")
            found.append(Credential(f"{where} Basic", user, password))
        elif scheme.lower() == "bearer" and value:
            found.append(Credential(f"{where} Bearer", None, value, kind="token"))
    text = body.decode("utf-8", errors="replace")
    content_type = headers.get("content-type", "").lower()
    if lines[0].startswith(("POST ", "PUT ", "PATCH ")):
        if "x-www-form-urlencoded" in content_type:
            found += _login({k: v[0] for k, v in parse_qs(text).items()}, "formulario HTTP")
        elif "json" in content_type:  # las webs de ahora mandan el login como JSON
            try:
                data = json.loads(text)
            except (ValueError, RecursionError):  # miles de "[" seguidos: lo escribe quien manda el paquete
                data = None
            if isinstance(data, dict):
                found += _login(data, "formulario HTTP (JSON)")
    # Contraseña en la propia dirección (?user=admin&password=...): cámaras, routers y APIs viejas.
    target = lines[0].split(" ")[1] if lines[0].count(" ") >= 1 else ""
    if "?" in target:
        query = parse_qs(target.partition("?")[2].partition("#")[0])
        found += _login({k: v[0] for k, v in query.items()}, "dirección HTTP")
    host = _host(headers.get("host", ""))
    return [replace(c, host=host) for c in found]


class CredentialSniffer:
    """Busca credenciales paquete a paquete. Guarda estado por conexión: en FTP y POP3 el
    usuario y la contraseña van en dos comandos (USER y PASS), y en SMTP AUTH LOGIN van
    en dos líneas en base64 después del comando."""

    def __init__(self) -> None:
        self._pending_user: dict[tuple, str] = {}
        self._smtp_login: dict[tuple, list[str]] = {}
        self._smtp_plain: set[tuple] = set()  # "AUTH PLAIN" sin datos: llegan en la línea siguiente
        self._http_part: dict[tuple, tuple[bytes, list[Credential]]] = {}  # petición a medias y lo ya visto
        self._telnet: dict[tuple, dict] = {}  # qué ha preguntado el servidor y qué se lleva tecleado

    def feed(self, pkt: Packet) -> list[Credential]:
        if pkt.proto == "UDP" and pkt.dport in (161, 162) and pkt.payload:
            return _snmp(pkt.payload)
        if pkt.proto != "TCP" or not pkt.payload:
            return []
        payload = pkt.payload
        conn = (pkt.src, pkt.sport, pkt.dst, pkt.dport)
        if pkt.sport == 23:
            self._telnet_prompt((pkt.dst, pkt.dport, pkt.src, pkt.sport), payload)
            return []
        if pkt.dport == 23:
            return self._telnet_keys(conn, payload)
        if pkt.dport in (389, 3268):
            return _ldap_bind(payload)
        if payload.startswith(HTTP_METHODS):
            found = _http(payload)
            self._http_part.pop(conn, None)
            if _body_missing(payload) and not any("formulario" in c.protocol for c in found):
                self._http_part[conn] = (payload, found)
            return found
        if conn in self._http_part:
            head, seen = self._http_part.pop(conn)
            if _body_missing(head + payload):
                self._http_part[conn] = (head + payload, seen)
                return []
            return [c for c in _http(head + payload) if c not in seen]
        # Un segmento puede llevar varios comandos ("USER ana\r\nPASS secreto\r\n"): uno a uno.
        found = []
        for line in payload.decode("latin-1").splitlines():
            if line := line.strip():
                found += self._line(conn, pkt.dport, line)
        return found

    def _telnet_prompt(self, conn: tuple, payload: bytes) -> None:
        text = TELNET_COMMAND.sub(b"", payload).decode("utf-8", errors="replace")
        asked = "password" if TELNET_PASSWORD.search(text) else "user" if TELNET_USER.search(text) else None
        if asked:
            state = self._telnet.setdefault(conn, {"user": None})
            state.update(asked=asked, typed="")

    def _telnet_keys(self, conn: tuple, payload: bytes) -> list[Credential]:
        state = self._telnet.get(conn)
        if not state or not state["asked"]:
            return []
        for char in TELNET_COMMAND.sub(b"", payload).decode("utf-8", errors="replace"):
            if char in "\r\n":
                asked, typed = state["asked"], state["typed"]
                state.update(asked=None, typed="")
                if asked == "user":
                    state["user"] = typed
                    return []
                return [Credential("Telnet", state["user"], typed)] if typed else []
            if char in "\b\x7f":  # la tecla de borrar
                state["typed"] = state["typed"][:-1]
            elif char.isprintable() and len(state["typed"]) < 256:
                state["typed"] += char
        return []

    def _line(self, conn: tuple, dport: int | None, text: str) -> list[Credential]:
        command, _, arg = text.partition(" ")
        command = command.upper()

        if dport in (21, 110):  # FTP y POP3
            protocol = "FTP" if dport == 21 else "POP3"
            if command == "USER":
                self._pending_user[conn] = arg
            elif command == "PASS":
                user = self._pending_user.pop(conn, None)
                # el FTP anónimo no tiene secreto (en POP3 "ftp" es una cuenta como otra)
                if protocol != "FTP" or (user or "").lower() not in ("anonymous", "ftp"):
                    return [Credential(protocol, user, arg)]
        elif dport == 143:  # IMAP: "a1 LOGIN usuario contraseña"
            if m := IMAP_LOGIN.match(text):
                return [Credential("IMAP", m.group(1).strip('"'), m.group(2).strip('"'))]
        elif dport in (25, 587):  # SMTP
            if conn in self._smtp_plain:
                self._smtp_plain.discard(conn)
                return _smtp_plain(text)
            if conn in self._smtp_login:
                self._smtp_login[conn].append(_b64(text) or text)
                if len(self._smtp_login[conn]) == 2:
                    user, password = self._smtp_login.pop(conn)
                    return [Credential("SMTP AUTH LOGIN", user, password)]
            elif command == "AUTH":
                mechanism, _, initial = arg.partition(" ")
                if mechanism.upper() == "PLAIN":
                    if initial and initial != "=":
                        return _smtp_plain(initial)
                    self._smtp_plain.add(conn)  # el cliente espera el "334" y lo manda después
                elif mechanism.upper() == "LOGIN":
                    # El usuario puede venir ya en el mismo comando ("AUTH LOGIN dXN1YXJpbw==").
                    self._smtp_login[conn] = [_b64(initial) or initial] if initial else []
        return []


def _body_missing(request: bytes) -> bool:
    """¿Es un envío con un cuerpo que todavía no ha llegado entero?"""
    head, end, body = request.partition(b"\r\n\r\n")
    length = re.search(rb"\r\ncontent-length:\s*(\d{1,9})", head, re.IGNORECASE)
    return bool(end and length and len(body) < int(length[1]) <= MAX_BODY)


def _smtp_plain(blob: str) -> list[Credential]:
    # PLAIN: base64 de "\0usuario\0contraseña" (RFC 4616)
    decoded = _b64(blob)
    parts = decoded.split("\0") if decoded else []
    return [Credential("SMTP AUTH PLAIN", parts[1], parts[2])] if len(parts) == 3 else []


def _ber_length(data: bytes, pos: int) -> tuple[int, int]:
    """Longitud BER (forma corta o larga) en `pos`: devuelve (longitud, dónde empieza el valor)."""
    first = data[pos]
    if first < 0x80:
        return first, pos + 1
    n = first & 0x7F
    if not 1 <= n <= 4 or pos + 1 + n > len(data):
        raise ValueError("longitud BER rara")
    return int.from_bytes(data[pos + 1 : pos + 1 + n], "big"), pos + 1 + n


def _ldap_bind(payload: bytes) -> list[Credential]:
    """LDAP con autenticación simple y sin TLS: la contraseña del dominio va tal cual.

    BindRequest (RFC 4511): SEQUENCE { INTEGER id, [APPLICATION 0] { INTEGER versión,
    OCTET STRING nombre, [0] contraseña } }. Con SASL (Kerberos, NTLM) la última marca es otra.
    """

    def value(tag: int, pos: int) -> tuple[bytes, int]:
        if payload[pos] != tag:
            raise ValueError("no es un bind simple")
        length, start = _ber_length(payload, pos + 1)
        if start + length > len(payload):
            raise ValueError("mensaje cortado")
        return payload[start : start + length], start + length

    try:
        if payload[0] != 0x30:
            return []
        _, pos = value(0x02, _ldap_length(payload, 1))
        if payload[pos] != 0x60:
            return []
        _, pos = value(0x02, _ldap_length(payload, pos + 1))
        name, pos = value(0x04, pos)
        password, _ = value(0x80, pos)
    except (IndexError, ValueError):
        return []
    if not password:  # bind anónimo
        return []
    return [Credential("LDAP", name.decode("utf-8", errors="replace"), password.decode("utf-8", errors="replace"))]


def _ldap_length(data: bytes, pos: int) -> int:
    """Dónde empieza el contenido. Windows escribe siempre la longitud en 4 bytes (84 00 00 00 xx)."""
    return pos + 1 + (data[pos] & 0x7F if data[pos] & 0x80 else 0)


def _snmp(payload: bytes) -> list[Credential]:
    """SNMP v1 y v2c mandan la "comunidad" (que hace de contraseña) en claro en cada paquete.

    El mensaje es BER: SEQUENCE { INTEGER versión, OCTET STRING comunidad, ... } (RFC 1157).
    """
    try:
        if payload[0] != 0x30:
            return []
        _, pos = _ber_length(payload, 1)
        if payload[pos : pos + 2] != b"\x02\x01" or payload[pos + 2] not in (0, 1):
            return []  # v3 no lleva comunidad
        version = "SNMPv1" if payload[pos + 2] == 0 else "SNMPv2c"
        if payload[pos + 3] != 0x04:
            return []
        length, start = _ber_length(payload, pos + 4)
        community = payload[start : start + length]
        if len(community) != length or not community:
            return []
    except (IndexError, ValueError):
        return []
    return [Credential(version, None, community.decode("utf-8", errors="replace"), "comunidad")]


def mask(secret: str) -> str:
    return f"{secret[:1]}… ({len(secret)} caracteres)" if secret else "(vacía)"
