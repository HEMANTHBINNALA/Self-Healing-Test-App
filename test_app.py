import pytest

import app as application_module


@pytest.fixture()
def client(tmp_path, monkeypatch):
    database = tmp_path / "test.db"
    monkeypatch.setattr(application_module, "DATABASE_PATH", database)

    application_module.init_db()

    application_module.app.config["TESTING"] = True

    with application_module.app.test_client() as test_client:
        yield test_client


def test_home(client):
    response = client.get("/")
    assert response.status_code == 200


def test_health(client):
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json["status"] == "healthy"


def test_normal_user_lookup(client):
    response = client.get("/users?username=alice")
    assert response.status_code == 200
    assert len(response.json) == 1
    assert response.json[0]["username"] == "alice"


def test_calculator(client):
    response = client.post(
        "/calculate",
        json={"expression": "10 + 20"}
    )
    assert response.status_code == 200
    assert response.json["result"] == 30


def test_command_endpoint(client):
    response = client.get("/run-command?filename=demo.txt")
    assert response.status_code == 200
    assert "demo.txt" in response.json["output"]
