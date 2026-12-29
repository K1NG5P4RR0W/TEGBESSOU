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


# Garde réseau prioritaire (P1a.5.2-S4.1 §4, S5/R1) : le cycle complet de
# politique Egress (publication signée sous bail, accusé watcher, sonde
# Worker, révocation — P1a.5.3) n'est PAS intégré au parcours production :
# aucun hook `egress_policy_activate/probe/revoke` n'est câblé par la
# composition. Tant que ce cycle est absent, AUCUN module classé réseau
# (`ModuleSpec.requires_network`, fail-closed) ne peut atteindre le Worker,
# ni via la Run API, ni via PhaseRunner (réassertion au point d'exécution,
# S5/R1). La canonicalisation `EGRESS_DYNAMIC` (R3) ne prouve aucune
# disponibilité du cycle et ne lève pas cette garde.
EGRESS_POLICY_CYCLE_AVAILABLE = False
