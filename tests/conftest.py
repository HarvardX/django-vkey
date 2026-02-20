
import os
import pytest
import responses
from django.contrib.auth import get_user_model
from django.test import Client
from tests.certificates import get_test_certificates
from tests.saml_responses import SAMLResponseBuilder, generate_saml_config


# config django before importing models/views
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "test_project.settings")


User = get_user_model()


def pytest_configure(config):
    """Generate SAML config before running tests."""
    print("****************** PYTEST_CONFIGURE***************")
    generate_saml_config()


@pytest.fixture
def client():
    """Django test client."""
    # change django client hostname, otherwise it fails
    # url-pattern tests in saml lib
    return Client(
        SERVER_NAME="testserver.org",
        headers={"http-host": "testserver.org"},
    )


@pytest.fixture
def user(db):
    """Create a regular user."""
    return User.objects.create_user(
        username='testuser@example.com',
        email='testuser@example.com',
    )


@pytest.fixture
def authenticated_client(client, user):
    """Return a client with an authenticated user."""
    client.force_login(user)
    return client


@pytest.fixture
def saml_response_builder():
    """Return SAMLResponseBuilder instance."""
    return SAMLResponseBuilder()


@pytest.fixture
def request_with_session(db):
    """Create a request object with a real Django session."""
    from django.http import HttpRequest
    from django.contrib.sessions.middleware import SessionMiddleware

    request = HttpRequest()
    request.META = {
        'SERVER_NAME': "testserver.org",
        'SERVER_PORT': '80',
        "HTTP_HOST": "testserver.org",
        "HTTP_PORT": "80",
    }

    # Add session middleware
    middleware = SessionMiddleware(lambda x: None)
    middleware.process_request(request)
    request.session.save()

    return request


@pytest.fixture
def mock_idp_responses():
    """Setup responses mock for IdP endpoints."""
    with responses.RequestsMock() as rsps:
        yield rsps
