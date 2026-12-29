"""Installe `dig` (BIND 9 — paquet Debian bookworm `bind9-dnsutils`, version
épinglée) dans l'image worker, avec vérification sha256 des artefacts
téléchargés (DEC-012 D3, même exigence d'épinglage que subfinder/httpx/dnsx).

Provenance et méthode :
- `dig` est distribué par Debian dans le paquet binaire `bind9-dnsutils`
  (suite source `bind9`, livré aussi via le méta-paquet `dnsutils`) ; la
  version est épinglée dans le Dockerfile (ARG), jamais « latest ».
- Les sha256 des trois .deb téléchargés (`bind9-dnsutils`, `bind9-libs`,
  `libjemalloc2`) sont vérifiés AVANT installation ; les dépendances
  transitives restantes proviennent des dépôts Debian signés via apt
  (modèle Repsign).
- Vérification post-installation : `dig -v` doit reporter la version épinglée.
"""

from __future__ import annotations

import glob
import hashlib
import os
import shutil
import subprocess
import sys

# (préfixe des variables d'ENV, nom du paquet) — versions et sha256 fournis
# par le Dockerfile (ARG/ENV), épinglés.
PINS: tuple[tuple[str, str], ...] = (
    ("BIND9_DNSUTILS", "bind9-dnsutils"),
    ("BIND9_LIBS", "bind9-libs"),
    ("JEMALLOC", "libjemalloc2"),
)


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(  # noqa: S603
        list(args), check=False, capture_output=True, text=True
    )
    if proc.returncode != 0:
        sys.exit(f"commande échouée : {args!r}\n{proc.stdout}\n{proc.stderr}")
    return proc


def _sha256(path: str) -> str:
    with open(path, "rb") as handle:
        return hashlib.sha256(handle.read()).hexdigest()


def main() -> None:
    pins: list[tuple[str, str, str]] = []
    for prefix, package in PINS:
        version = os.environ[f"{prefix}_VERSION"]
        expected_sha256 = os.environ[f"{prefix}_SHA256"]
        pins.append((package, version, expected_sha256))

    _run("apt-get", "update", "-qq")

    downloaded: list[str] = []
    for package, version, expected_sha256 in pins:
        _run("apt-get", "download", "-q", f"{package}={version}")
        # apt-get download échappe ':' en '%3a' dans le nom du fichier ;
        # un seul .deb par paquet est présent au moment du glob.
        matches = sorted(glob.glob(f"{package}_*.deb"))
        if len(matches) != 1:
            sys.exit(f"attendu exactement un .deb pour {package} : {matches}")
        path = matches[0]
        actual_sha256 = _sha256(path)
        if actual_sha256 != expected_sha256:
            sys.exit(
                f"sha256 mismatch for {path}: "
                f"got {actual_sha256}, expected {expected_sha256}"
            )
        downloaded.append(path)

    # Installation des .deb épinglés/vérifiés ; apt résout les dépendances
    # transitives restantes depuis les dépôts Debian signés. Chemins ABSOLUS :
    # sans préfixe de chemin, apt-get interpréterait le nom de fichier comme
    # un nom de paquet.
    _run(
        "apt-get", "install", "-y", "--no-install-recommends",
        "-o", "Dpkg::Options::=--force-confdef",
        *[os.path.abspath(path) for path in downloaded],
    )

    # Vérification que dig est réellement exécutable et reporte la version
    # épinglée (sans epoch Docker/Debian : "1:9.18.49-..." -> "9.18.49-...").
    expected_version = dict((package, version) for package, version, _ in pins)[
        "bind9-dnsutils"
    ].removeprefix("1:")
    probe = _run("dig", "-v")
    if expected_version not in probe.stdout + probe.stderr:
        sys.exit(
            f"dig -v ne reporte pas la version épinglée {expected_version!r} : "
            f"{probe.stdout!r}{probe.stderr!r}"
        )

    # Nettoyage : caches apt et .deb téléchargés (image minimale).
    for path in downloaded:
        os.remove(path)
    _run("apt-get", "clean")
    shutil.rmtree("/var/lib/apt/lists", ignore_errors=True)


if __name__ == "__main__":
    main()
