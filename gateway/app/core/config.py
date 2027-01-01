from pathlib import Path

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(extra="ignore")

    # Base de données
    postgres_host: str = "postgres"
    postgres_port: int = 5432
    postgres_db: str = "tegbessou"
    postgres_user: str = "tegbessou_app"
    postgres_password: str = ""
    redis_url: str = "redis://redis:6379/0"

    # Chiffrement (Credential Vault) — base64 de 32 octets
    master_key: str = Field(default="", validation_alias="TEGBESSOU_MASTER_KEY")

    # JWT (Ed25519) : chemin du fichier PEM de la clé privée.
    # Si le chemin est vide ou le fichier absent, clé éphémère générée au démarrage.
    jwt_private_key_path: str = Field(default="", validation_alias="JWT_PRIVATE_KEY_PATH")
    access_ttl_seconds: int = 900  # 15 min
    refresh_ttl_seconds: int = 604800  # 7 jours

    # MFA TOTP : désactivée par défaut (usage local). À activer via REQUIRE_MFA=true
    # en production. Le compose prod doit setter cette variable.
    require_mfa: bool = Field(default=False, validation_alias="REQUIRE_MFA")

    # Coffre de fichiers (autorisations) — répertoire du volume + limite de taille
    file_vault_dir: str = Field(default="/data/authorizations", validation_alias="FILE_VAULT_DIR")
    max_upload_bytes: int = 10 * 1024 * 1024  # 10 Mo

    # Signature des politiques Egress (DEC-010) : chemin PEM dédié, distinct
    # de la clé JWT. Vide/absent => aucune signature possible (fail-closed
    # côté générateur, jamais de clé éphémère ni de réutilisation JWT).
    egress_policy_private_key_path: str = Field(
        default="", validation_alias="EGRESS_POLICY_PRIVATE_KEY_PATH"
    )

    # Volume partagé des accusés d'activation Egress (P1a.5.3, conception
    # §9.2) : Egress écrit, Gateway lit (miroir du volume politique).
    # Vide/absent/inaccessible => le cycle de politique refuse de confirmer
    # une activation (fail-closed : pas d'accusé = activation incertaine).
    egress_receipts_dir: str = Field(
        default="/etc/egress/receipts", validation_alias="EGRESS_RECEIPTS_DIR"
    )

    # Volume partagé des politiques Egress (DEC-010 §B) : la Gateway y est
    # seule écrivaine (montage rw), le sas en lecture seule.
    egress_policy_dir: str = Field(
        default="/etc/egress/dynamic", validation_alias="EGRESS_POLICY_DIR"
    )

    # Liste curée des sources OSINT approuvées (allowlist B) lue par le
    # générateur de politiques — lecture seule, jamais écrite (DEC-010).
    egress_osint_allowlist_path: str = Field(
        default="/etc/egress/policy/allowlist-osint.conf",
        validation_alias="EGRESS_OSINT_ALLOWLIST_PATH",
    )

    # TTL des politiques Egress publiées par le cycle de production (P1a.5.3,
    # arbitrage D-02 : durée liée au run + marge technique, dans les limites
    # DEC-010 MAX_POLICY_TTL = 7 jours). Valeur fixée par V1-E2 : 1 h par
    # défaut — bornée par run, renouvelée par run suivant ; jamais un TTL
    # éternel ni dérivé d'une clé éphémère. Plafonnée à MAX_POLICY_TTL.
    egress_policy_ttl_seconds: int = Field(
        default=3600, validation_alias="EGRESS_POLICY_TTL_SECONDS", ge=1
    )

    # Timeout borné de confirmation d'activation par accusé (§9.3) et de
    # confirmation de désactivation/révocation (§10.2). Dépassement =
    # échec fermé (run failed / incident de révocation), jamais ouverture.
    egress_activation_timeout_seconds: float = Field(
        default=30.0, validation_alias="EGRESS_ACTIVATION_TIMEOUT_SECONDS", gt=0
    )

    # Mode Egress effectif côté Gateway (miroir de la variable compose
    # EGRESS_DYNAMIC, source de vérité unique — conception P1a.5.0 §12.2/C6).
    # Défaut False = statique, fail-closed : un lancement de phase contenant
    # des modules réseau est refusé tant que le mode dynamique n'est pas
    # explicitement déclaré. En cas d'incertitude sur le mode, refus (C6).
    #
    # Canonicalisation stricte (P1a.5.2-S5, réserve R3 de la revue S4.1) :
    # la SEULE représentation admise depuis l'environnement est la chaîne
    # canonique "0" (statique) ou "1" (dynamique) — exactement celle que le
    # sas Egress compare dans `entrypoint.sh`. Toute autre valeur ("true",
    # "false", "yes", "", "01", " 1", inconnue) est REJETÉE explicitement
    # (ValidationError au démarrage) plutôt qu'interprétée silencieusement
    # par le parsing booléen Pydantic, qui acceptait des représentations que
    # le sas, lui, traitait comme statique. Variable absente = défaut sûr
    # "0"/False (les Compose transmettent `${EGRESS_DYNAMIC-0}`).
    egress_dynamic: bool = Field(default=False, validation_alias="EGRESS_DYNAMIC")

    @field_validator("egress_dynamic", mode="before")
    @classmethod
    def _validate_egress_dynamic_canonical(cls, value: object) -> object:
        if isinstance(value, bool):
            # Valeur programmatique (jamais issue de l'environnement) :
            # déjà canonique en mémoire.
            return value
        if value == "0":
            return False
        if value == "1":
            return True
        raise ValueError(
            "EGRESS_DYNAMIC doit valoir exactement '0' (statique) ou '1' "
            f"(dynamique), canonique commune Gateway/Egress — reçu : {value!r}"
        )

    @property
    def egress_policy_private_key_pem(self) -> str:
        if not self.egress_policy_private_key_path:
            return ""
        pem_path = Path(self.egress_policy_private_key_path)
        if not pem_path.is_file():
            return ""
        return pem_path.read_text(encoding="utf-8")

    @property
    def jwt_private_key(self) -> str:
        if not self.jwt_private_key_path:
            return ""
        pem_path = Path(self.jwt_private_key_path)
        if not pem_path.is_file():
            return ""
        return pem_path.read_text(encoding="utf-8")

    # Autorité exclusive de la Gateway (P1a.5.2-S5, D-10) : par défaut le
    # bail de contrôle PostgreSQL est EXIGÉ au démarrage du lifespan
    # (instance unique, refus fail-closed si PostgreSQL injoignable ou
    # verrou détenu). La désactivation (`=false`) n'existe que comme mode
    # de test explicite branché par les fixtures (tests sans PostgreSQL /
    # clients ASGI contournant le lifespan) — jamais en production.
    gateway_control_lock_required: bool = Field(
        default=True, validation_alias="GATEWAY_CONTROL_LOCK_REQUIRED"
    )

    @property
    def async_dsn(self) -> str:
        return (
            f"postgresql+asyncpg://{self.postgres_user}:{self.postgres_password}"
            f"@{self.postgres_host}:{self.postgres_port}/{self.postgres_db}"
        )

    @property
    def sync_dsn(self) -> str:
        return (
            f"postgresql+psycopg://{self.postgres_user}:{self.postgres_password}"
            f"@{self.postgres_host}:{self.postgres_port}/{self.postgres_db}"
        )


settings = Settings()


def egress_dynamic_enabled() -> bool:
    """Mode Egress effectif du Gateway — source de vérité unique (H1).

    Run API (`app/api/runs.py`) et chemins legacy (`app/api/tasks.py`)
    lisent CETTE source : `settings.egress_dynamic`, alimenté par la
    variable d'environnement `EGRESS_DYNAMIC` transmise au service
    Gateway dans les fichiers Compose. Aucune surcharge `app.state` :
    un Gateway ne peut plus croire être en mode statique pendant que
    le sas est en mode dynamique (ni l'inverse par divergence de source).

    Défaut `False` (statique, fail-closed) tant que `EGRESS_DYNAMIC`
    n'est pas explicitement déclaré.
    """
    return bool(settings.egress_dynamic)


# Garde réseau prioritaire (P1a.5.2-S4.1 §4, S5/R1 ; mise à jour V1-E2) :
# le cycle complet de politique Egress (publication signée sous bail,
# accusé watcher, sonde Worker, révocation — P1a.5.3) est CÂBLÉ par la
# composition de production (V1-E2) uniquement en mode dynamique
# explicitement déclaré (`EGRESS_DYNAMIC=1` canonique) et provisionné
# (clé privée Ed25519, volumes politiques/accusés, sources OSINT) —
# `app.services.egress_policy_cycle.build_egress_policy_cycle` retourne
# alors les hooks `egress_policy_activate/probe/revoke` du PhaseRunner.
#
# CE FLAG RESTE `False` : il marque la DISPONIBILITÉ VALIDÉE du cycle
# (parcours Run API/PhaseRunner sans condition de mode). Son flip est la
# dernière opération du lot V1-E2, après revue indépendante et preuve
# complète (programme PROGRAMME_V1_RECON_EGRESS §V1-E2) — il n'est PAS
# levé par le simple câblage, ni par la canonicalisation `EGRESS_DYNAMIC`
# (R3). Tant qu'il est False ET que le cycle n'est pas câblé pour ce
# Gateway, AUCUN module classé réseau (`ModuleSpec.requires_network`,
# fail-closed) n'atteint le Worker (gardes S4.1/S5 R1) ; en mode statique,
# le refus réseau C6 s'applique toujours.
EGRESS_POLICY_CYCLE_AVAILABLE = False
