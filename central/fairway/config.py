"""Configuration parsing from environment variables."""

from dataclasses import dataclass
import os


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
    data_dir: str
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

    @property
    def seed_file(self) -> str:
        """Backward-compatible alias for seed_dir (accepts either directory or file path)."""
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
        return cls(
            data_dir=overrides.get("data_dir", os.environ.get("FAIRWAY_DATA_DIR", "/data")),
            seed_dir=seed_path,
            public_url=overrides.get(
                "public_url", os.environ.get("FAIRWAY_PUBLIC_URL", "http://localhost:5000")
            ).rstrip("/"),
            oidc_issuer_url=overrides.get(
                "oidc_issuer_url", os.environ.get("FAIRWAY_OIDC_ISSUER_URL", "")
            ),
            oidc_client_id=overrides.get(
                "oidc_client_id", os.environ.get("FAIRWAY_OIDC_CLIENT_ID", "")
            ),
            oidc_client_secret=overrides.get(
                "oidc_client_secret", os.environ.get("FAIRWAY_OIDC_CLIENT_SECRET", "")
            ),
            oidc_cookie_secret=overrides.get(
                "oidc_cookie_secret", os.environ.get("FAIRWAY_OIDC_COOKIE_SECRET", "")
            ),
            oidc_allowed_groups=overrides.get(
                "oidc_allowed_groups", os.environ.get("FAIRWAY_OIDC_ALLOWED_GROUPS", "")
            ),
            oidc_email_domains=overrides.get(
                "oidc_email_domains", os.environ.get("FAIRWAY_OIDC_EMAIL_DOMAINS", "*")
            ),
            oidc_allowed_emails=overrides.get(
                "oidc_allowed_emails", os.environ.get("FAIRWAY_OIDC_ALLOWED_EMAILS", "")
            ),
            dev_no_auth=bool(
                overrides.get("dev_no_auth", _env_bool("FAIRWAY_DEV_NO_AUTH", False))
            ),
            enroll_token=overrides.get(
                "enroll_token", os.environ.get("FAIRWAY_ENROLL_TOKEN", "")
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
                overrides.get("database_url", os.environ.get("FAIRWAY_DATABASE_URL", "")) or ""
            ).strip(),
            logs_database_url=str(
                overrides.get(
                    "logs_database_url", os.environ.get("FAIRWAY_LOGS_DATABASE_URL", "")
                )
                or ""
            ).strip(),
        )
