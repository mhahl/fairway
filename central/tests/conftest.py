"""Shared pytest fixtures for fairway-central tests."""

import os
import sys
import pytest

CENTRAL_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
REPO_ROOT = os.path.abspath(os.path.join(CENTRAL_DIR, ".."))
DEPLOY_RULES_DIR = os.path.join(REPO_ROOT, "deploy", "rules")
if CENTRAL_DIR not in sys.path:
    sys.path.insert(0, CENTRAL_DIR)

from fairway.app import create_app
from fairway.config import Config
from fairway.db import DatabaseManager


@pytest.fixture()
def tmp_data_dir(tmp_path):
    return str(tmp_path / "data")


@pytest.fixture()
def app(tmp_data_dir):
    test_db_url = os.environ.get("FAIRWAY_TEST_DATABASE_URL", "").strip()
    test_logs_url = os.environ.get("FAIRWAY_TEST_LOGS_DATABASE_URL", "").strip()
    if test_db_url:
        # Ensure clean slate before create_app seeds defaults on shared Postgres instance
        pre_db = DatabaseManager(
            tmp_data_dir,
            database_url=test_db_url,
            logs_database_url=test_logs_url,
        )
        try:
            pre_db.reset_all_tables()
        finally:
            pre_db.close_all()

    overrides = {
        "data_dir": tmp_data_dir,
        "seed_dir": DEPLOY_RULES_DIR,
        "dev_no_auth": True,
        "enroll_token": "enr_test_secret_token",
        "disable_background": True,
    }
    if test_db_url:
        overrides["database_url"] = test_db_url
    if test_logs_url:
        overrides["logs_database_url"] = test_logs_url

    cfg = Config.from_env(overrides)
    flask_app = create_app(cfg, start_background=False)
    flask_app.config["TESTING"] = True
    yield flask_app
    db = flask_app.extensions["fairway"]["db"]
    if test_db_url:
        db.reset_all_tables()
    db.close_all()


@pytest.fixture()
def client(app):
    return app.test_client()


@pytest.fixture()
def fairway_ctx(app):
    return app.extensions["fairway"]
