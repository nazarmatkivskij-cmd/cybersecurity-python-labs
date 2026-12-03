import pytest

from labs.lab04 import api_client


@pytest.fixture(autouse=True)
def _isolate_env_and_network(monkeypatch: pytest.MonkeyPatch) -> None:
    """Ізолювати тести від NVD_API_KEY та випадкових реальних запитів до мережі."""
    monkeypatch.delenv("NVD_API_KEY", raising=False)

    def _forbidden_get(*args: object, **kwargs: object) -> object:
        raise AssertionError("Real network call is forbidden in unit tests.")

    monkeypatch.setattr(api_client.requests, "get", _forbidden_get)
