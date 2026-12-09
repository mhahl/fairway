"""Shared pytest fixtures for fairway-central PostgreSQL + Redis tests."""

import os
import sys

import pytest

CENTRAL_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
REPO_ROOT = os.path.abspath(os.path.join(CENTRAL_DIR, ".."))
DEPLOY_RULES_DIR = os.path.join(REPO_ROOT, "deploy", "k8s", "base", "rules")
if CENTRAL_DIR not in sys.path:
    sys.path.insert(0, CENTRAL_DIR)

from fairway.app import create_app
from fairway.config import Config
from fairway.db import DatabaseManager
from fairway.redis_store import RedisStore

DEFAULT_TEST_DATABASE_URL = (
    "postgresql+psycopg://fairway:fairway@127.0.0.1:5432/fairway_test"
)
DEFAULT_TEST_REDIS_URL = "redis://127.0.0.1:6379/15"
DEFAULT_TEST_REDIS_PREFIX = "fairway_test"


def get_test_database_url() -> str:
    return (
        os.environ.get("FAIRWAY_TEST_DATABASE_URL", "").strip()
        or DEFAULT_TEST_DATABASE_URL
    )


def get_test_logs_database_url() -> str:
    return os.environ.get("FAIRWAY_TEST_LOGS_DATABASE_URL", "").strip()


def get_test_redis_url() -> str:
    return (
        os.environ.get("FAIRWAY_TEST_REDIS_URL", "").strip()
        or DEFAULT_TEST_REDIS_URL
    )


def reset_postgres_and_redis(
    database_url: str,
    redis_url: str,
    *,
    logs_database_url: str = "",
    redis_prefix: str = DEFAULT_TEST_REDIS_PREFIX,
) -> None:
    """Truncate/delete all PostgreSQL tables and flush prefixed Redis test keys."""
    pre_db = DatabaseManager(database_url, logs_database_url=logs_database_url)
    try:
        pre_db.reset_all_tables()
    finally:
        pre_db.close_all()

    pre_redis = RedisStore(redis_url, prefix=redis_prefix)
    try:
        pre_redis.flush_prefix()
    finally:
        pre_redis.close()


@pytest.fixture()
def test_db_url() -> str:
    return get_test_database_url()


@pytest.fixture()
def test_logs_db_url() -> str:
    return get_test_logs_database_url()


@pytest.fixture()
def test_redis_url() -> str:
    return get_test_redis_url()


@pytest.fixture()
def test_redis_prefix() -> str:
    return DEFAULT_TEST_REDIS_PREFIX


@pytest.fixture()
def clean_backend(test_db_url, test_logs_db_url, test_redis_url, test_redis_prefix):
    """Ensure a clean PostgreSQL + Redis slate before and after a test."""
    reset_postgres_and_redis(
        test_db_url,
        test_redis_url,
        logs_database_url=test_logs_db_url,
        redis_prefix=test_redis_prefix,
    )
    yield {
        "database_url": test_db_url,
        "logs_database_url": test_logs_db_url,
        "redis_url": test_redis_url,
        "redis_prefix": test_redis_prefix,
    }
    reset_postgres_and_redis(
        test_db_url,
        test_redis_url,
        logs_database_url=test_logs_db_url,
        redis_prefix=test_redis_prefix,
    )


@pytest.fixture()
def app(clean_backend):
    overrides = {
        "database_url": clean_backend["database_url"],
        "logs_database_url": clean_backend["logs_database_url"],
        "redis_url": clean_backend["redis_url"],
        "redis_prefix": clean_backend["redis_prefix"],
        "seed_dir": DEPLOY_RULES_DIR,
        "config_sync_mode": "seed",
        "dev_no_auth": True,
        "enroll_token": "enr_test_secret_token",
        "disable_background": True,
    }
    cfg = Config.from_env(overrides)
    flask_app = create_app(cfg, start_background=False)
    flask_app.config["TESTING"] = True
    # Production default is auto_approve_nodes=false; enable in test fixture so existing
    # wire-API tests can enroll nodes concisely (dedicated tests assert the strict default).
    flask_app.extensions["fairway"]["db"].set_setting("auto_approve_nodes", "true")
    try:
        yield flask_app
    finally:
        ctx = flask_app.extensions["fairway"]
        ctx["notifier"].stop()
        ctx["redis"].close()
        ctx["db"].close_all()


@pytest.fixture()
def client(app):
    return app.test_client()


@pytest.fixture()
def fairway_ctx(app):
    return app.extensions["fairway"]
