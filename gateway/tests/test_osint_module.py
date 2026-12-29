"""Test du module OSINT M1."""
import asyncio

from app.modules.recon_m1_osint import OSINTModule, create_osint_module_spec
from app.execution.inmemory_adapter import InMemoryAdapter


async def test_osint_module_creation():
    """Teste la création du module OSINT."""
    adapter = InMemoryAdapter()
    module = OSINTModule(adapter)

    assert module.name == "recon.m01_osint"
    assert "whois" in module.WRAPPER_CLASSES
    assert "rdap" in module.WRAPPER_CLASSES
    assert "amass-intel" in module.WRAPPER_CLASSES
    assert "crt.sh" in module.WRAPPER_CLASSES
    assert "dig" in module.WRAPPER_CLASSES
    assert "dnsx" in module.WRAPPER_CLASSES
    assert "spf_dmarc" in module.WRAPPER_CLASSES
    assert "analytics" in module.WRAPPER_CLASSES
    assert "favicon_hash" in module.WRAPPER_CLASSES
    assert "github-subdomains" in module.WRAPPER_CLASSES
    assert "gitdorker" in module.WRAPPER_CLASSES
    assert "githound" in module.WRAPPER_CLASSES

    print("✓ Module OSINT créé avec succès")
    print(f"  Outils disponibles: {list(module.WRAPPER_CLASSES.keys())}")


async def test_osint_module_spec():
    """Teste la spécification du module."""
    spec = create_osint_module_spec()

    assert spec["id"] == "recon.m01_osint"
    assert spec["agent"] == "recon"
    assert spec["ordering"] == 10
    assert "whois" in spec["config_json"]["tools"]
    assert "rdap" in spec["config_json"]["tools"]
    assert "amass-intel" in spec["config_json"]["tools"]
    assert "crt.sh" in spec["config_json"]["tools"]
    assert "dig" in spec["config_json"]["tools"]
    assert "dnsx" in spec["config_json"]["tools"]
    assert "spf_dmarc" in spec["config_json"]["tools"]
    assert "analytics" in spec["config_json"]["tools"]
    assert "favicon_hash" in spec["config_json"]["tools"]
    assert "github-subdomains" in spec["config_json"]["deep_tools"]
    assert "gitdorker" in spec["config_json"]["deep_tools"]
    assert spec["config_json"]["llm_step"] is True

    print("✓ Spécification du module OSINT valide")


async def test_wrappers_instantiation():
    """Teste l'instanciation des wrappers."""
    from app.modules.recon_m1_osint import OSINTModule

    adapter = InMemoryAdapter()
    module = OSINTModule(adapter)

    # Tester quelques wrappers
    whois_wrapper = module._create_wrapper(module.WRAPPER_CLASSES["whois"], "whois", {})
    rdap_wrapper = module._create_wrapper(module.WRAPPER_CLASSES["rdap"], "rdap", {})
    amass_wrapper = module._create_wrapper(module.WRAPPER_CLASSES["amass-intel"], "amass-intel", {})
    crtsh_wrapper = module._create_wrapper(module.WRAPPER_CLASSES["crt.sh"], "crt.sh", {})
    dig_wrapper = module._create_wrapper(module.WRAPPER_CLASSES["dig"], "dig", {})
    dnsx_wrapper = module._create_wrapper(module.WRAPPER_CLASSES["dnsx"], "dnsx", {})

    assert whois_wrapper is not None
    assert rdap_wrapper is not None
    assert amass_wrapper is not None
    assert crtsh_wrapper is not None
    assert dig_wrapper is not None
    assert dnsx_wrapper is not None

    print("✓ Wrappers instanciés avec succès")


async def test_deduplication():
    """Teste la déduplication des assets."""
    adapter = InMemoryAdapter()
    module = OSINTModule(adapter)

    assets = [
        {"kind": "domain", "value": "example.com", "source": "whois"},
        {"kind": "domain", "value": "example.com", "source": "rdap"},
        {"kind": "ip", "value": "1.2.3.4", "source": "dig"},
        {"kind": "ip", "value": "1.2.3.4", "source": "dnsx"},
        {"kind": "asn", "value": "AS12345", "source": "amass-intel"},
    ]

    deduped = module._deduplicate_assets(assets)

    assert len(deduped) == 3
    print("✓ Déduplication fonctionne")


async def main():
    await test_osint_module_creation()
    await test_osint_module_spec()
    await test_wrappers_instantiation()
    await test_deduplication()
    print("\n✅ Tous les tests OSINT passent !")


if __name__ == "__main__":
    asyncio.run(main())
