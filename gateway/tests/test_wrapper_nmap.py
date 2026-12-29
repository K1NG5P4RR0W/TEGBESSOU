"""Tests pour le wrapper nmap."""

import pytest

from app.wrappers.base import WrapperResult
from app.wrappers.nmap import InvalidTargetError, NmapWrapper

# Sortie XML réaliste de nmap (-oX -)
SAMPLE_XML = """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<nmaprun scanner="nmap" args="nmap -oX - -p 1-1000 -sV -T4 example.com" version="7.94"
         xmloutputversion="1.04">  # noqa: E501
<scaninfo type="syn" protocol="tcp" numservices="1000" services="1-1000"/>
<verbose level="0"/>
<debugging level="0"/>
<host>
  <state state="up" reason="syn-ack" reason_ttl="64"/>
  <address addr="192.0.2.1" addrtype="ipv4"/>
  <hostnames>
    <hostname name="example.com" type="PTR"/>
  </hostnames>
  <ports>
    <extraports state="closed" count="994"/>
    <port portid="22" protocol="tcp">
      <state state="open" reason="syn-ack" reason_ttl="64"/>
      <service name="ssh" product="OpenSSH" version="8.9p1" extrainfo="Ubuntu 22.04"
               method="probed" conf="10"/>  # noqa: E501
    </port>
    <port portid="80" protocol="tcp">
      <state state="open" reason="syn-ack" reason_ttl="64"/>
      <service name="http" product="nginx" version="1.18.0" extrainfo=""
               method="probed" conf="10"/>  # noqa: E501
    </port>
    <port portid="443" protocol="tcp">
      <state state="open" reason="syn-ack" reason_ttl="64"/>
      <service name="https" product="nginx" version="1.18.0" extrainfo=""
               method="probed" conf="10"/>  # noqa: E501
    </port>
  </ports>
</host>
<host>
  <state state="up" reason="syn-ack" reason_ttl="64"/>
  <address addr="192.0.2.2" addrtype="ipv4"/>
  <ports>
    <extraports state="closed" count="997"/>
    <port portid="8080" protocol="tcp">
      <state state="open" reason="syn-ack" reason_ttl="64"/>
      <service name="http-proxy" product="Apache httpd" version="2.4.52" extrainfo=""
               method="probed" conf="10"/>  # noqa: E501
    </port>
  </ports>
</host>
<runstats>
  <finished time="1700000000" timestr="Fri Nov 15 12:00:00 2024" elapsed="5.23"
            summary="Up 2 hosts, 4 open ports" exit="success"/>  # noqa: E501
</runstats>
</nmaprun>"""

SAMPLE_XML_NO_SERVICE = """<?xml version="1.0" encoding="UTF-8"?>
<nmaprun>
<host>
  <address addr="10.0.0.1" addrtype="ipv4"/>
  <ports>
    <port portid="22" protocol="tcp">
      <state state="open"/>
      <service name="ssh"/>
    </port>
  </ports>
</host>
</nmaprun>"""

SAMPLE_XML_FILTERED = """<?xml version="1.0" encoding="UTF-8"?>
<nmaprun>
<host>
  <address addr="10.0.0.1" addrtype="ipv4"/>
  <ports>
    <port portid="22" protocol="tcp">
      <state state="filtered"/>
      <service name="ssh"/>
    </port>
  </ports>
</host>
</nmaprun>"""

SAMPLE_XML_IPV6 = """<?xml version="1.0" encoding="UTF-8"?>
<nmaprun>
<host>
  <address addr="2001:db8::1" addrtype="ipv6"/>
  <ports>
    <port portid="80" protocol="tcp">
      <state state="open"/>
      <service name="http" product="nginx" version="1.20.0"/>
    </port>
  </ports>
</host>
</nmaprun>"""

SAMPLE_XML_HOSTNAME_ONLY = """<?xml version="1.0" encoding="UTF-8"?>
<nmaprun>
<host>
  <hostnames>
    <hostname name="scanme.nmap.org" type="PTR"/>
  </hostnames>
  <address addr="45.33.32.156" addrtype="ipv4"/>
  <ports>
    <port portid="80" protocol="tcp">
      <state state="open"/>
      <service name="http"/>
    </port>
  </ports>
</host>
</nmaprun>"""


def test_build_args_basic() -> None:
    w = NmapWrapper()
    args = w.build_args("example.com")
    assert args[:5] == ["nmap", "-oX", "-", "-p", "1-1000"]
    assert "-sV" in args
    assert "-T4" in args


def test_build_args_ping_scan() -> None:
    w = NmapWrapper(ping_scan=True)
    args = w.build_args("192.168.1.1")
    assert "-sn" in args
    assert "-sV" not in args


def test_build_args_custom_ports() -> None:
    w = NmapWrapper(ports="22,80,443")
    args = w.build_args("example.com")
    assert "-p" in args
    assert args[args.index("-p") + 1] == "22,80,443"


def test_build_args_timing() -> None:
    w = NmapWrapper(timing="T3")
    args = w.build_args("example.com")
    assert "-T3" in args


def test_build_args_no_service_scan() -> None:
    w = NmapWrapper(service_scan=False)
    args = w.build_args("example.com")
    assert "-sV" not in args


def test_build_args_is_a_list_no_shell() -> None:
    w = NmapWrapper()
    args = w.build_args("example.com")
    assert isinstance(args, list)
    assert "example.com" in args
    # La cible est un élément séparé
    idx = args.index("example.com")
    assert idx > 0


def test_build_args_rejects_bad_targets() -> None:
    w = NmapWrapper()
    for bad in ["", "a;rm -rf /", "host&id", "host|ls", "`id`", "$PATH", "(ls)", "<script>"]:
        with pytest.raises(InvalidTargetError):
            w.build_args(bad)


def test_parse_extracts_host_port_service_version() -> None:
    result = NmapWrapper().parse(SAMPLE_XML, "example.com")
    assert isinstance(result, WrapperResult)
    assert result.tool == "nmap"
    assert result.target == "example.com"

    values = {i.value for i in result.items}
    expected = {
        "192.0.2.1:22/tcp",
        "192.0.2.1:80/tcp",
        "192.0.2.1:443/tcp",
        "192.0.2.2:8080/tcp",
    }
    assert values == expected

    # Vérifier les métadonnées du premier item
    ssh = next(i for i in result.items if i.value == "192.0.2.1:22/tcp")
    assert ssh.kind == "port"
    assert ssh.metadata["ip"] == "192.0.2.1"
    assert ssh.metadata["port"] == 22
    assert ssh.metadata["protocol"] == "tcp"
    assert ssh.metadata["service"] == "ssh"
    assert ssh.metadata["version"] == "OpenSSH 8.9p1 Ubuntu 22.04"


def test_parse_dedupes_by_ip_port_protocol() -> None:
    # Dupliquer un port dans le XML
    xml_dup = SAMPLE_XML.replace(
        "</nmaprun>",
        '<host><address addr="192.0.2.1" addrtype="ipv4"/><ports>'
        '<port portid="22" protocol="tcp"><state state="open"/>'
        '<service name="ssh"/></port></ports></host></nmaprun>',
    )
    result = NmapWrapper().parse(xml_dup, "example.com")
    values = [i.value for i in result.items]
    assert values.count("192.0.2.1:22/tcp") == 1


def test_parse_skips_filtered_ports() -> None:
    result = NmapWrapper().parse(SAMPLE_XML_FILTERED, "example.com")
    assert result.items == []


def test_parse_works_without_version_info() -> None:
    result = NmapWrapper().parse(SAMPLE_XML_NO_SERVICE, "example.com")
    assert len(result.items) == 1
    item = result.items[0]
    assert item.metadata["service"] == "ssh"
    assert "version" not in item.metadata


def test_parse_ipv6() -> None:
    result = NmapWrapper().parse(SAMPLE_XML_IPV6, "example.com")
    assert len(result.items) == 1
    item = result.items[0]
    assert item.metadata["ip"] == "2001:db8::1"
    assert item.value == "2001:db8::1:80/tcp"


def test_parse_hostname_in_metadata() -> None:
    result = NmapWrapper().parse(SAMPLE_XML_HOSTNAME_ONLY, "example.com")
    assert len(result.items) == 1
    item = result.items[0]
    assert item.metadata["ip"] == "45.33.32.156"


def test_parse_empty() -> None:
    assert NmapWrapper().parse("", "example.com").items == []


def test_parse_malformed_xml_returns_empty() -> None:
    result = NmapWrapper().parse("not xml at all", "example.com")
    assert result.items == []


def test_parse_missing_address_skips_host() -> None:
    xml = """<?xml version="1.0"?>
<nmaprun><host><ports><port portid="80" protocol="tcp">
<state state="open"/></port></ports></host></nmaprun>"""  # noqa: E501
    result = NmapWrapper().parse(xml, "example.com")
    assert result.items == []
