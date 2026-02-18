
import pytest
import responses
from django.contrib.auth import get_user_model
from django.test import Client
from tests.saml_responses import SAMLResponseBuilder

User = get_user_model()


@pytest.fixture
def client():
    """Django test client."""
    return Client()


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
        'SERVER_NAME': 'testserver',
        'SERVER_PORT': '80',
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
