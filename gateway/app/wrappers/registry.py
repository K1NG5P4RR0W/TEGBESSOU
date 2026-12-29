"""Registre des wrappers d'outils (E2-3).

Point unique pour récupérer un wrapper par son nom, afin que le worker/la
gateway n'aient pas à connaître les classes concrètes. Ajouter un outil =
une ligne ici, rien d'autre à modifier.
"""

from __future__ import annotations

from app.wrappers.amass_enum import AmassEnumWrapper
from app.wrappers.asn_intel import AmassIntelWrapper, IrrWrapper, RdapIpWrapper
from app.wrappers.alterx import AlterxPermutationWrapper, AlterxWrapper
from app.wrappers.assetfinder import AssetfinderWrapper
from app.wrappers.base import ToolWrapper
from app.wrappers.cert_transparency import CertSpotterWrapper, CrtShWrapper
from app.wrappers.censys_subdomain import CensysSubdomainWrapper
from app.wrappers.chaos import ChaosWrapper
from app.wrappers.dns import DnsWrapper, DnsxWrapper, SpfDmarcWrapper
from app.wrappers.findomain import FindomainWrapper
from app.wrappers.gau import GauWrapper
from app.wrappers.github_leaks import GitDorkerWrapper, GithoundWrapper, GitHubSubdomainsWrapper
from app.wrappers.httpx import HttpxWrapper
from app.wrappers.katana import KatanaWrapper
from app.wrappers.linked_assets import AnalyticsWrapper, FaviconHashWrapper, LinkedAssetsWrapper
from app.wrappers.nmap import NmapWrapper
from app.wrappers.puredns import PurednsResolverWrapper, PurednsWrapper
from app.wrappers.subdominator import SubdominatorWrapper
from app.wrappers.subfinder import SubfinderWrapper
from app.wrappers.whois_rdap import RdapWrapper, WhoisRdapWrapper


class UnknownWrapperError(KeyError):
    pass


_REGISTRY: dict[str, ToolWrapper] = {
    # Recon M1 - OSINT
    WhoisRdapWrapper().name: WhoisRdapWrapper(),
    RdapWrapper().name: RdapWrapper(),
    AmassIntelWrapper().name: AmassIntelWrapper(),
    RdapIpWrapper().name: RdapIpWrapper(),
    IrrWrapper().name: IrrWrapper(),
    CrtShWrapper().name: CrtShWrapper(),
    CertSpotterWrapper().name: CertSpotterWrapper(),
    DnsWrapper().name: DnsWrapper(),
    DnsxWrapper().name: DnsxWrapper(),
    SpfDmarcWrapper().name: SpfDmarcWrapper(),
    AnalyticsWrapper().name: AnalyticsWrapper(),
    FaviconHashWrapper().name: FaviconHashWrapper(),
    LinkedAssetsWrapper().name: LinkedAssetsWrapper(),
    GitHubSubdomainsWrapper().name: GitHubSubdomainsWrapper(),
    GitDorkerWrapper().name: GitDorkerWrapper(),
    GithoundWrapper().name: GithoundWrapper(),
    # Recon M2 - Subdomains
    SubfinderWrapper().name: SubfinderWrapper(),
    AmassEnumWrapper().name: AmassEnumWrapper(),
    AssetfinderWrapper().name: AssetfinderWrapper(),
    FindomainWrapper().name: FindomainWrapper(),
    ChaosWrapper().name: ChaosWrapper(),
    SubdominatorWrapper().name: SubdominatorWrapper(),
    CensysSubdomainWrapper().name: CensysSubdomainWrapper(),
    PurednsWrapper().name: PurednsWrapper(),
    PurednsResolverWrapper().name: PurednsResolverWrapper(),
    AlterxWrapper().name: AlterxWrapper(),
    AlterxPermutationWrapper().name: AlterxPermutationWrapper(),
    # Autres
    HttpxWrapper().name: HttpxWrapper(),
    NmapWrapper().name: NmapWrapper(),
    KatanaWrapper().name: KatanaWrapper(),
    GauWrapper().name: GauWrapper(),
}


def get_wrapper(name: str) -> ToolWrapper:
    """Renvoie le wrapper enregistré sous `name`, ou lève UnknownWrapperError."""
    try:
        return _REGISTRY[name]
    except KeyError as exc:
        raise UnknownWrapperError(f"wrapper inconnu : {name!r}") from exc


def available_wrappers() -> list[str]:
    """Liste triée des noms de wrappers enregistrés."""
    return sorted(_REGISTRY)
