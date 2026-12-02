"""Shared pytest fixtures for fairway-central tests."""

import os
import sys
import pytest

CENTRAL_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if CENTRAL_DIR not in sys.path:
    sys.path.insert(0, CENTRAL_DIR)

from fairway.app import create_app
from fairway.config import Config


@pytest.fixture()
def tmp_data_dir(tmp_path):
    return str(tmp_path / "data")


@pytest.fixture()
def app(tmp_data_dir):
    cfg = Config.from_env(
        {
            "data_dir": tmp_data_dir,
            "dev_no_auth": True,
            "enroll_token": "enr_test_secret_token",
            "disable_background": True,
        }
    )
    flask_app = create_app(cfg, start_background=False)
    flask_app.config["TESTING"] = True
    yield flask_app
    flask_app.extensions["fairway"]["db"].close_all()


@pytest.fixture()
def client(app):
    return app.test_client()


@pytest.fixture()
def fairway_ctx(app):
    return app.extensions["fairway"]
