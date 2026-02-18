import pytest
from django.test.client import Client


def test_landing_page():
    assert Client().get("/index").status_code == 200
