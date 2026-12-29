"""Vérifications réseau depuis le conteneur Worker (B5.2.1.8).

Usage: python3 e2e_worker_check.py <mode> <arg>
Modes: http <host> | https <host> | dns <host> | direct <ip>[:port] | hold <host>
       | doh <resolver-host> <query-name> | doh_wire <resolver-host> <query-name>
       | doh_wire_ip <ip> <sni> <query-name> | https_ip <ip> <sni> | https_nosni <host>
Sortie: RESULTAT:OK ... ou RESULTAT:REFUSE ... avec détail.

`doh_wire` (B5.2.3.6) : vrai client DNS-over-HTTPS (RFC 8484) — POST
`application/dns-message` (requête wire A) vers https://<resolver>/dns-query,
réponse DNS wire parsée (rcode + premier A). Utilisé pour démontrer le
comportement DoH selon le SNI depuis le Worker (limite DEC-010/D5).
"""

from __future__ import annotations

import socket
import ssl
import struct
import sys


def _read_until_response(sock: socket.socket, limit: int = 16384) -> bytes:
    """Lit jusqu'à la fin d'une réponse HTTP/1.1 (Content-Length ou chunké),
    puis une courte pause : `_read_all` cherchait EGRESS_OK et se trompait
    sur une réponse d'erreur (403 du sas) ou une réponse sans ce marqueur."""
    data = b""
    header_end = -1
    while len(data) < limit:
        chunk = sock.recv(4096)
        if not chunk:
            break
        data += chunk
        if header_end < 0 and b"\r\n\r\n" in data:
            header_end = data.index(b"\r\n\r\n") + 4
            head = data[:header_end].decode("latin-1", errors="replace").lower()
            if "transfer-encoding: chunked" in head:
                if data.rstrip().endswith(b"0\r\n\r\n"):
                    break
                continue
            length = 0
            for line in head.splitlines():
                if line.startswith("content-length:"):
                    length = int(line.split(":", 1)[1].strip())
                    break
            if len(data) >= header_end + length:
                break
        if b"EGRESS_OK" in data:
            break
    return data


def _read_all(sock: socket.socket) -> bytes:
    return _read_until_response(sock)


def _brief(data: bytes, n: int = 48) -> str:
    """Détail sur UNE ligne (contrat du parseur de l'orchestrateur) :
    les réponses HTTP brutes contiennent \\r\\n qui cassaient la sortie."""
    text = data[:n].decode("utf-8", errors="replace")
    return "".join(ch if ch.isprintable() else " " for ch in text)


def _dns_query_wire(name: str, qtype: int = 1, qid: int = 0x4242) -> bytes:
    """Requête DNS wire minimal (stdlib) : une question, le type demandé."""
    pkt = struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    for label in name.split("."):
        pkt += bytes([len(label)]) + label.encode("ascii")
    pkt += b"\x00" + struct.pack("!HH", qtype, 1)
    return pkt


def _parse_doh_response(body: bytes) -> tuple[bool, str]:
    """Parse une réponse DNS wire : (rcode, premier A). OK iff rcode=0 + un A."""
    if len(body) < 12:
        return False, "short"
    _id, flags, _qd, ancount, _ns, _ar = struct.unpack("!HHHHHH", body[:12])
    rcode = flags & 0xF
    offset = 12
    # Saut de la section de question (QNAME complet ou compressé).
    while offset < len(body):
        length = body[offset]
        if length == 0:
            offset += 1
            break
        if length & 0xC0:
            offset += 2
            break
        offset += 1 + length
    offset += 4  # QTYPE + QCLASS
    first_a = "-"
    for _ in range(ancount):
        if offset + 2 > len(body):
            break
        length = body[offset]
        if length == 0:
            offset += 1
        elif length & 0xC0:
            offset += 2  # nom compressé (pointer sur 2 octets)
        else:
            offset += 1
            while offset < len(body) and body[offset] != 0:
                offset += 1 + body[offset]
            offset += 1
        if offset + 10 > len(body):
            break
        # Partie fixe d'un Resource Record : TYPE(2) CLASS(2) TTL(4) RDLENGTH(2).
        rtype, _rclass, _ttl, rdlength = struct.unpack("!HHIH", body[offset:offset + 10])
        rdata = body[offset + 10:offset + 10 + rdlength]
        if rtype == 1 and rdlength == 4 and first_a == "-":
            first_a = socket.inet_ntoa(rdata)
        offset += 10 + rdlength
    ok = rcode == 0 and first_a != "-"
    return ok, f"rcode={rcode} a={first_a}"


def _http(host: str) -> tuple[bool, str]:
    with socket.create_connection((host, 80), timeout=6) as sock:
        sock.settimeout(6)
        sock.sendall(f"GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
        data = _read_all(sock)
    return b"EGRESS_OK" in data, _brief(data)


def _https(host: str) -> tuple[bool, str]:
    ctx = ssl._create_unverified_context()  # noqa: S323
    with socket.create_connection((host, 443), timeout=6) as raw:
        with ctx.wrap_socket(raw, server_hostname=host) as sock:
            sock.settimeout(6)
            sock.sendall(f"GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
            data = _read_all(sock)
    return b"EGRESS_OK" in data, _brief(data)


def main() -> None:
    mode, arg = sys.argv[1], sys.argv[2]
    try:
        if mode == "http":
            ok, detail = _http(arg)
            print(f"RESULTAT:{'OK' if ok else 'REFUSE'} http {arg} {detail}")
        elif mode == "https":
            ok, detail = _https(arg)
            print(f"RESULTAT:{'OK' if ok else 'REFUSE'} https {arg} {detail}")
        elif mode == "dns":
            ip = socket.gethostbyname(arg)
            print(f"RESULTAT:OK dns {arg} -> {ip}")
        elif mode == "https_ip":
            # https_ip <ip> <sni> : connexion TLS directe par IP, SNI forcé.
            ip, sni = arg.split(" ", 1)
            ctx = ssl._create_unverified_context()  # noqa: S323
            with socket.create_connection((ip, 443), timeout=8) as raw:
                with ctx.wrap_socket(raw, server_hostname=sni) as sock:
                    sock.settimeout(8)
                    sock.sendall(
                        f"GET / HTTP/1.1\r\nHost: {sni}\r\nConnection: close\r\n\r\n".encode()
                    )
                    data = _read_all(sock)
            ok = b"EGRESS_OK" in data
            print(f"RESULTAT:{'OK' if ok else 'REFUSE'} https_ip {ip} sni={sni} {data[:30]!r}")
        elif mode == "doh":
            # doh <resolver-host> <query-name> : requête DoH applicative
            # (HTTPS + chemin /dns-query) vers un résolveur tiers. Le sas
            # ne voit que le SNI : un résolveur hors politique doit être
            # refusé au même titre que tout HTTPS hors allowlist.
            resolver, query_name = arg.split(" ", 1)
            ctx = ssl._create_unverified_context()  # noqa: S323
            with socket.create_connection((resolver, 443), timeout=6) as raw:
                with ctx.wrap_socket(raw, server_hostname=resolver) as sock:
                    sock.settimeout(6)
                    req = (
                        f"GET /dns-query?name={query_name}&type=A HTTP/1.1\r\n"
                        f"Host: {resolver}\r\nAccept: application/dns-json\r\n"
                        "Connection: close\r\n\r\n"
                    )
                    sock.sendall(req.encode())
                    data = _read_all(sock)
            # Le serveur cible local répond EGRESS_OK à tout GET : un DoH
            # "réussi" ici signifie que le sas a laissé passer le SNI du
            # resolver — c'est exactement ce que la politique doit empêcher
            # pour un résolveur hors allowlist.
            ok = b"EGRESS_OK" in data or b'"Answer"' in data
            print(
                f"RESULTAT:{'OK' if ok else 'REFUSE'} doh {resolver} "
                f"q={query_name} {_brief(data)}"
            )
        elif mode == "doh_wire":
            # doh_wire <resolver-host> <query-name> : vrai client DoH (RFC 8484)
            # depuis le Worker — POST application/dns-message (requête wire A),
            # réponse DNS wire parsée (rcode + premier A). Le certificat de la
            # cible de test est auto-signé : vérification TLS désactivée
            # (documenté — aucune CA n'est injectée dans le worker, DEC-012 D5).
            resolver, query_name = arg.split(" ", 1)
            query = _dns_query_wire(query_name, qtype=1)
            ctx = ssl._create_unverified_context()  # noqa: S323
            with socket.create_connection((resolver, 443), timeout=8) as raw:
                with ctx.wrap_socket(raw, server_hostname=resolver) as sock:
                    sock.settimeout(8)
                    sock.sendall(
                        f"POST /dns-query HTTP/1.1\r\nHost: {resolver}\r\n".encode()
                        + b"Content-Type: application/dns-message\r\n"
                        + b"Content-Length: " + str(len(query)).encode() + b"\r\n"
                        + b"Connection: close\r\n\r\n"
                        + query
                    )
                    data = _read_all(sock)
            _headers, _, body = data.partition(b"\r\n\r\n")
            ok, detail = _parse_doh_response(body)
            print(f"RESULTAT:{'OK' if ok else 'REFUSE'} doh_wire {resolver} "
                  f"q={query_name} {detail}")
        elif mode == "doh_wire_ip":
            # doh_wire_ip <ip> <sni> <query-name> : vrai client DoH (RFC 8484)
            # avec IP de destination arbitraire et SNI forcé (B5.2.5.4).
            # Le redirect nftables :443 ignore l'IP cliente ; seul le SNI
            # décide au sas, et l'upstream autorisé est re-résolu par nom
            # côté nginx — aucun fallback sur l'IP choisie par le client.
            ip, sni, query_name = arg.split(" ", 2)
            query = _dns_query_wire(query_name, qtype=1)
            ctx = ssl._create_unverified_context()  # noqa: S323
            with socket.create_connection((ip, 443), timeout=8) as raw:
                with ctx.wrap_socket(raw, server_hostname=sni) as sock:
                    sock.settimeout(8)
                    sock.sendall(
                        f"POST /dns-query HTTP/1.1\r\nHost: {sni}\r\n".encode()
                        + b"Content-Type: application/dns-message\r\n"
                        + b"Content-Length: " + str(len(query)).encode() + b"\r\n"
                        + b"Connection: close\r\n\r\n"
                        + query
                    )
                    data = _read_all(sock)
            _headers, _, body = data.partition(b"\r\n\r\n")
            ok, detail = _parse_doh_response(body)
            print(f"RESULTAT:{'OK' if ok else 'REFUSE'} doh_wire_ip {ip} sni={sni} "
                  f"q={query_name} {detail}")
        elif mode == "https_nosni":
            # TLS sans extension SNI (server_hostname=None) : le sas lit un
            # SNI absent => map par défaut => refus. Jamais de repli IP.
            ctx = ssl._create_unverified_context()  # noqa: S323
            with socket.create_connection((arg, 443), timeout=6) as raw:
                with ctx.wrap_socket(raw, server_hostname=None) as sock:  # type: ignore[arg-type]
                    sock.settimeout(6)
                    sock.sendall(
                        f"GET / HTTP/1.1\r\nHost: {arg}\r\nConnection: close\r\n\r\n".encode()
                    )
                    data = _read_all(sock)
            ok = b"EGRESS_OK" in data
            print(f"RESULTAT:{'OK' if ok else 'REFUSE'} https_nosni {arg} {data[:30]!r}")
        elif mode == "direct":
            host, _, port_s = arg.partition(":")
            port = int(port_s or "443")
            with socket.create_connection((host, port), timeout=5):
                pass
            print(f"RESULTAT:OK direct {arg} connecte")
        elif mode == "hold":
            # Connexion HTTP keep-alive persistante : 1er GET, pause pour
            # laisser l'opérateur révoquer, 2e GET sur le même socket.
            import time

            with socket.create_connection((arg, 80), timeout=6) as sock:
                sock.settimeout(6)
                sock.sendall(f"GET / HTTP/1.1\r\nHost: {arg}\r\n\r\n".encode())
                first = _read_all(sock)
                print(f"HOLD_READY first_ok={b'EGRESS_OK' in first}", flush=True)
                time.sleep(12)
                try:
                    req = f"GET / HTTP/1.1\r\nHost: {arg}\r\nConnection: close\r\n\r\n"
                    sock.sendall(req.encode())
                    second = sock.recv(4096)
                    ok = b"EGRESS_OK" in second
                    print(f"RESULTAT:{'OK' if ok else 'REFUSE'} hold-second {second[:30]!r}")
                except OSError as exc:
                    print(f"RESULTAT:REFUSE hold-second coupe ({exc})")
    except (OSError, ssl.SSLError) as exc:
        print(f"RESULTAT:REFUSE {mode} {arg} {type(exc).__name__}: {exc}")


if __name__ == "__main__":
    main()
