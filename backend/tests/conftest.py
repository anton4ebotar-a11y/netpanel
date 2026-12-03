import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app

H = {"Authorization": "Bearer t"}


@pytest.fixture
def client(tmp_path):
    s = Settings(mode="mock", token="t", db_path=str(tmp_path / "t.db"), out_dir=str(tmp_path / "out"))
    with TestClient(create_app(s)) as c:
        yield c
