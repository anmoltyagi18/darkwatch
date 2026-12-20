import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

import app


@pytest.fixture
def client():
    with TestClient(app.app) as test_client:
        yield test_client


def test_root_page(client):
    response = client.get("/")
    assert response.status_code == 200
    assert "DarkWatch Lite" in response.text


def test_private_destination_is_blocked():
    with pytest.raises(HTTPException) as result:
        app.validate_public_url("http://127.0.0.1")
    assert result.value.status_code == 400


def test_tor_destination_requires_tor():
    with pytest.raises(HTTPException) as result:
        app.validate_public_url("http://example.onion")
    assert result.value.status_code == 400
    assert app.validate_public_url("http://example.onion", allow_tor=True) == "http://example.onion"


def test_flag_text_requires_commerce_and_category_terms():
    assert app.flag_text("A general news article about policy") == []
    assert app.flag_text("Buy cocaine and heroin with bitcoin") == [
        ("drugs", "cocaine, heroin", "Buy cocaine and heroin with bitcoin")
    ]


def test_parse_extracts_links_and_text():
    html = '<html><head><title>Example</title></head><body><a href="/next">Next</a><p>Hello world</p></body></html>'
    title, text, links = app.parse(html, "https://example.com/page")
    assert title == "Example"
    assert "Hello world" in text
    assert links == ["https://example.com/next"]
