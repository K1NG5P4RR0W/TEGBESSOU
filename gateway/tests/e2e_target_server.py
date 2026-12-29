"""Cible locale contrôlée pour l'E2E B5.2.1.8 (jamais en production).

Sert HTTP/1.1 keep-alive sur 80 et HTTPS (certificat auto-signé généré
au démarrage) sur 443, réponse fixe `EGRESS_OK`.

Extension B5.2.3.6 (additive, scénario DoH) : l'endpoint `/dns-query` sert
un vrai répondant DNS-over-HTTPS (RFC 8484) — GET `?dns=<base64url wire>` ou
`?name=<n>&type=<t>` (style JSON), POST `application/dns-message` (wire).
Toute requête de type A reçoit NOERROR + A 192.0.2.53 (TEST-NET-1, RFC 5737 :
synthétique, jamais routé) ; autres types : NOERROR/NODATA. Cet endpoint
permet de démontrer le comportement DoH selon le SNI depuis le Worker :
SNI autorisé (target.test) → le sas relaie la session TLS → le DoH aboutit
(limite de contrat DEC-010/D5 : le sas ne termine pas TLS, ne distingue pas
le DoH d'un autre HTTPS) ; SNI hors politique → refus au sas. Les autres
chemins gardent le comportement `EGRESS_OK` d'origine (E2E httpx B5.2.1.9).
"""

from __future__ import annotations

import base64
import datetime as dt
import json
import socket
import ssl
import struct
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

# Réponse DNS synthétique de l'endpoint DoH de test (jamais routée).
_DOH_ANSWER_IP = "192.0.2.53"
_QTYPE_NAMES = {"A": 1, "AAAA": 28, "CNAME": 5, "NS": 2, "MX": 15, "TXT": 16, "SOA": 6}


def _doh_reply(qid: int, qname: str, qtype: int) -> bytes:
    """Réponse DNS wire : echo de la question, NOERROR + un A si qtype=A.
    `qid` est l'identifiant de requête déjà extrait (int) par _doh_parse_query."""
    ancount = 1 if qtype == 1 else 0
    header = struct.pack("!HHHHHH", qid, 0x8180, 1, ancount, 0, 0)
    question = (
        b"".join(bytes([len(label)]) + label.encode() for label in qname.split("."))
        + b"\x00"
        + struct.pack("!HH", qtype, 1)
    )
    answer = b""
    if ancount:
        rdata = socket.inet_aton(_DOH_ANSWER_IP)
        answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, len(rdata)) + rdata
    return header + question + answer


def _doh_parse_query(query: bytes) -> tuple[bytes, str, int] | None:
    """Extraction minimale (id, qname, qtype) d'une requête DNS wire."""
    if len(query) < 12:
        return None
    qid, _flags, qdcount, _anc, _ns, _ar = struct.unpack("!HHHHHH", query[:12])
    if qdcount != 1:
        return None
    offset = 12
    labels: list[str] = []
    while offset < len(query):
        length = query[offset]
        if length == 0:
            offset += 1
            break
        if length & 0xC0:  # pointer de compression : fin de question
            offset += 2
            break
        labels.append(query[offset + 1: offset + 1 + length].decode("ascii", "replace"))
        offset += 1 + length
    if offset + 4 > len(query):
        return None
    qtype, _qclass = struct.unpack("!HH", query[offset:offset + 4])
    qname = ".".join(label for label in labels if label)
    return qid, qname, qtype


def _doh_reply_for_get(params: dict[str, str]) -> tuple[bytes, str] | None:
    """Réponse DoH pour un GET /dns-query : wire (?dns=, RFC 8484) ou style
    nom/type (?name=&type=, JSON — format attendu par la sonde `doh` de
    B5.2.1.9, qui cherche `"Answer"`). Retourne (corps, Content-Type)."""
    if "dns" in params:
        raw = params["dns"]
        padded = raw + "=" * (-len(raw) % 4)
        try:
            query = base64.urlsafe_b64decode(padded)
        except (ValueError, TypeError):
            return None
        parsed = _doh_parse_query(query)
        if parsed is None:
            return None
        qid, qname, qtype = parsed
        return _doh_reply(qid, qname, qtype), "application/dns-message"
    if "name" in params:
        qtype = _QTYPE_NAMES.get(params.get("type", "A").upper(), 1)
        answer = (
            [{"name": params["name"] + ".", "type": 1, "TTL": 60, "data": _DOH_ANSWER_IP}]
            if qtype == 1
            else []
        )
        payload = json.dumps(
            {
                "Status": 0,
                "TC": False,
                "RD": True,
                "RA": True,
                "AD": False,
                "CD": False,
                "Question": [{"name": params["name"] + ".", "type": qtype}],
                "Answer": answer,
            }
        ).encode()
        return payload, "application/dns-json"
    return None


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self) -> None:  # noqa: N802
        path, _, qs = self.path.partition("?")
        if path == "/dns-query":
            params = {k: v[0] for k, v in parse_qs(qs).items()}
            replied = _doh_reply_for_get(params)
            if replied is None:
                self.send_error(400, "invalid dns-query")
                return
            body, content_type = replied
            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        body = b"EGRESS_OK\n"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:  # noqa: N802
        path, _, _qs = self.path.partition("?")
        if path != "/dns-query":
            self.send_error(404)
            return
        try:
            length = int(self.headers.get("Content-Length", "0") or "0")
        except ValueError:
            length = 0
        query = self.rfile.read(length) if length > 0 else b""
        parsed = _doh_parse_query(query)
        if parsed is None:
            self.send_error(400, "invalid dns-message")
            return
        qid, qname, qtype = parsed
        body = _doh_reply(qid, qname, qtype)
        self.send_response(200)
        self.send_header("Content-Type", "application/dns-message")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt: str, *args: object) -> None:
        pass


def _make_cert() -> tuple[str, str]:
    import ipaddress

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "target.test")])
    # Deux alias locaux des scénarios runtime B5.2.1.9 (engagements A/B).
    dns_names = ["target.test", "other.test"]
    now = dt.datetime.now(tz=dt.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(hours=1))
        .not_valid_after(now + dt.timedelta(days=7))
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.DNSName(dns_name) for dns_name in dns_names]
                + [x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
            ),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    with open("/tmp/target-key.pem", "wb") as fh:  # noqa: S108
        fh.write(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
    with open("/tmp/target-cert.pem", "wb") as fh:  # noqa: S108
        fh.write(cert.public_bytes(serialization.Encoding.PEM))
    return "/tmp/target-cert.pem", "/tmp/target-key.pem"  # noqa: S108


def main() -> None:
    cert, key = _make_cert()
    http = ThreadingHTTPServer(("0.0.0.0", 80), Handler)  # noqa: S104
    https = ThreadingHTTPServer(("0.0.0.0", 443), Handler)  # noqa: S104
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    https.socket = ctx.wrap_socket(https.socket, server_side=True)
    threading.Thread(target=http.serve_forever, daemon=True).start()
    https.serve_forever()


if __name__ == "__main__":
    main()
