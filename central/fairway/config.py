"""Configuration parsing from environment variables."""

from dataclasses import dataclass
import os

VALID_CONFIG_SYNC_MODES = ("seed", "merge", "reconcile")


def _env_bool(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


def allow_private_feeds_enabled() -> bool:
    """Return True when FAIRWAY_ALLOW_PRIVATE_FEEDS allows non-public feed targets."""
    return _env_bool("FAIRWAY_ALLOW_PRIVATE_FEEDS", False)


@dataclass(frozen=True)
class Config:
    seed_dir: str
    public_url: str
    oidc_issuer_url: str
    oidc_client_id: str
    oidc_client_secret: str
    oidc_cookie_secret: str
    oidc_allowed_groups: str
    oidc_email_domains: str
    oidc_allowed_emails: str
    dev_no_auth: bool
    enroll_token: str
    disable_background: bool
    allow_private_feeds: bool = False
    database_url: str = ""
    logs_database_url: str = ""
    redis_url: str = ""
    redis_prefix: str = "fairway"
    config_sync_mode: str = "seed"
    flask_secret_key: str = ""
    pow_secret: str = ""

    @property
    def seed_file(self) -> str:
        """Backward-compatible alias for seed_dir (accepts colon-separated dirs or files)."""
        return self.seed_dir

    @classmethod
    def from_env(cls, overrides: dict | None = None) -> "Config":
        overrides = overrides or {}
        if "seed_dir" in overrides:
            seed_path = str(overrides["seed_dir"] or "")
        elif "seed_file" in overrides:
            seed_path = str(overrides["seed_file"] or "")
        else:
            seed_path = (
                os.environ.get("FAIRWAY_SEED_DIR", "").strip()
                or os.environ.get("FAIRWAY_SEED_FILE", "").strip()
            )

        sync_mode = (
            str(
                overrides.get(
                    "config_sync_mode",
                    os.environ.get("FAIRWAY_CONFIG_SYNC_MODE", "seed"),
                )
                or "seed"
            )
            .strip()
            .lower()
        )
        if sync_mode not in VALID_CONFIG_SYNC_MODES:
            raise ValueError(
                f"Invalid FAIRWAY_CONFIG_SYNC_MODE {sync_mode!r}; expected one of: {', '.join(VALID_CONFIG_SYNC_MODES)}"
            )

        redis_prefix = (
            str(
                overrides.get(
                    "redis_prefix",
                    os.environ.get("FAIRWAY_REDIS_PREFIX", "fairway"),
                )
                or "fairway"
            )
            .strip()
            .rstrip(":")
            or "fairway"
        )

        return cls(
            seed_dir=seed_path,
            public_url=str(
                overrides.get(
                    "public_url",
                    os.environ.get("FAIRWAY_PUBLIC_URL", "http://localhost:5000"),
                )
                or "http://localhost:5000"
            ).rstrip("/"),
            oidc_issuer_url=str(
                overrides.get(
                    "oidc_issuer_url", os.environ.get("FAIRWAY_OIDC_ISSUER_URL", "")
                )
                or ""
            ),
            oidc_client_id=str(
                overrides.get(
                    "oidc_client_id", os.environ.get("FAIRWAY_OIDC_CLIENT_ID", "")
                )
                or ""
            ),
            oidc_client_secret=str(
                overrides.get(
                    "oidc_client_secret", os.environ.get("FAIRWAY_OIDC_CLIENT_SECRET", "")
                )
                or ""
            ),
            oidc_cookie_secret=str(
                overrides.get(
                    "oidc_cookie_secret", os.environ.get("FAIRWAY_OIDC_COOKIE_SECRET", "")
                )
                or ""
            ),
            oidc_allowed_groups=str(
                overrides.get(
                    "oidc_allowed_groups", os.environ.get("FAIRWAY_OIDC_ALLOWED_GROUPS", "")
                )
                or ""
            ),
            oidc_email_domains=str(
                overrides.get(
                    "oidc_email_domains", os.environ.get("FAIRWAY_OIDC_EMAIL_DOMAINS", "*")
                )
                or "*"
            ),
            oidc_allowed_emails=str(
                overrides.get(
                    "oidc_allowed_emails", os.environ.get("FAIRWAY_OIDC_ALLOWED_EMAILS", "")
                )
                or ""
            ),
            dev_no_auth=bool(
                overrides.get("dev_no_auth", _env_bool("FAIRWAY_DEV_NO_AUTH", False))
            ),
            enroll_token=str(
                overrides.get("enroll_token", os.environ.get("FAIRWAY_ENROLL_TOKEN", ""))
                or ""
            ),
            disable_background=bool(
                overrides.get(
                    "disable_background", _env_bool("FAIRWAY_DISABLE_BACKGROUND", False)
                )
            ),
            allow_private_feeds=bool(
                overrides.get(
                    "allow_private_feeds", _env_bool("FAIRWAY_ALLOW_PRIVATE_FEEDS", False)
                )
            ),
            database_url=str(
                overrides.get("database_url", os.environ.get("FAIRWAY_DATABASE_URL", ""))
                or ""
            ).strip(),
            logs_database_url=str(
                overrides.get(
                    "logs_database_url",
                    os.environ.get("FAIRWAY_LOGS_DATABASE_URL", ""),
                )
                or ""
            ).strip(),
            redis_url=str(
                overrides.get("redis_url", os.environ.get("FAIRWAY_REDIS_URL", "")) or ""
            ).strip(),
            redis_prefix=redis_prefix,
            config_sync_mode=sync_mode,
            flask_secret_key=str(
                overrides.get(
                    "flask_secret_key", os.environ.get("FAIRWAY_FLASK_SECRET_KEY", "")
                )
                or ""
            ),
            pow_secret=str(
                overrides.get("pow_secret", os.environ.get("FAIRWAY_POW_SECRET", ""))
                or ""
            ),
        )
