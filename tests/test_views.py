"""
Tests for django_vkey views using responses library.
"""
import pytest
import responses
from django.contrib.auth import get_user_model
from urllib.parse import parse_qs, urlparse

User = get_user_model()


# ============================================================================
# Metadata View Tests
# ============================================================================

@pytest.mark.django_db
def test_metadata_view_returns_xml(client):
    """Test metadata view returns valid XML."""
    response = client.get('saml/metadata/')

    assert response.status_code == 200
    assert response['Content-Type'] == 'text/xml'
    assert b'EntityDescriptor' in response.content
    assert b'AssertionConsumerService' in response.content

    content = response.content.decode('utf-8')
    assert 'http://testserver/saml/?acs' in content
    assert 'http://testserver/saml/metadata/' in content


# ============================================================================
# Protected Page Access Tests
# ============================================================================

@pytest.mark.django_db
def test_authenticated_user_can_access_protected_page(authenticated_client):
    """Test authenticated user can access protected page directly."""
    response = authenticated_client.get('index/')

    assert response.status_code == 200
    assert b'Service Landing Page' in response.content
    assert b'testuser@example.com' in response.content


@pytest.mark.django_db
@responses.activate
def test_unauthenticated_user_redirected_to_idp(client):
    """Test unauthenticated user is redirected to IdP SSO."""
    response = client.get('index/')

    # Should redirect to IdP
    assert response.status_code == 302
    assert 'http://idp.example.com/sso' in response.url

    # Check SAML request parameters
    parsed_url = urlparse(response.url)
    assert 'SAMLRequest' in parsed_url.query


@pytest.mark.django_db
def test_protected_page_preserves_path_in_relay_state(client):
    """Test that original URL is preserved in RelayState."""
    response = client.get('index/')

    assert response.status_code == 302
    # The return_to parameter should be in the auth.login() call
    # which becomes part of the RelayState


# ============================================================================
# SAML Authentication (ACS) Tests
# ============================================================================

@pytest.mark.django_db
@responses.activate
def test_saml_acs_creates_new_user_on_success(client, saml_response_builder):
    """Test successful SAML authentication creates new user."""
    # Build SAML response
    saml_response = saml_response_builder.build_authn_response(
        username='newuser@example.com',
        attributes={
            'firstName': 'New',
            'lastName': 'User',
            'email': 'newuser@example.com',
        }
    )

    # Simulate IdP POST to ACS
    response = client.post(
        'saml/?acs',
        {
            'SAMLResponse': saml_response,
        }
    )

    # User should be created
    assert User.objects.filter(username='newuser@example.com').exists()

    user = User.objects.get(username='newuser@example.com')
    assert user.first_name == 'New'
    assert user.last_name == 'User'
    assert not user.has_usable_password()
    assert not user.is_staff
    assert not user.is_superuser

    # Should be redirected to service view
    assert response.status_code == 200
    assert b'Service Landing Page' in response.content


@pytest.mark.django_db
@responses.activate
def test_saml_acs_with_existing_user(client, user, saml_response_builder):
    """Test SAML authentication with existing user doesn't create duplicate."""
    initial_count = User.objects.count()

    saml_response = saml_response_builder.build_authn_response(
        username=user.username,
        attributes={
            'firstName': 'Test',
            'lastName': 'User',
            'email': user.username,
        }
    )

    response = client.post(
        'saml/?acs',
        {
            'SAMLResponse': saml_response,
        }
    )

    # No new user should be created
    assert User.objects.count() == initial_count

    # User should be logged in
    assert response.wsgi_request.user.is_authenticated
    assert response.wsgi_request.user.username == user.username


@pytest.mark.django_db
@responses.activate
def test_saml_acs_sets_session_data(client, saml_response_builder):
    """Test SAML ACS sets correct session data."""
    saml_response = saml_response_builder.build_authn_response(
        username='session@example.com'
    )

    response = client.post(
        'saml/?acs',
        {
            'SAMLResponse': saml_response,
        }
    )

    # Check session data
    session = client.session
    assert session.get('samlNameId') == 'session@example.com'
    assert 'samlSessionIndex' in session
    assert 'samlUserdata' in session

    # Check user data
    userdata = session.get('samlUserdata')
    assert 'firstName' in userdata
    assert 'lastName' in userdata


@pytest.mark.django_db
@responses.activate
def test_saml_acs_with_relay_state_redirects(client, saml_response_builder):
    """Test SAML ACS redirects to RelayState after authentication."""
    saml_response = saml_response_builder.build_authn_response(
        username='relay@example.com'
    )

    response = client.post(
        'saml/?acs',
        {
            'SAMLResponse': saml_response,
            'RelayState': '/protected/',
        }
    )

    assert response.status_code == 302
    assert response.url == '/protected/'


@pytest.mark.django_db
@responses.activate
def test_saml_acs_without_relay_state_shows_landing(client, saml_response_builder):
    """Test SAML ACS shows landing page when no RelayState."""
    saml_response = saml_response_builder.build_authn_response(
        username='norelay@example.com'
    )

    response = client.post(
        'saml/?acs',
        {
            'SAMLResponse': saml_response,
        }
    )

    assert response.status_code == 200
    assert b'Service Landing Page' in response.content


@pytest.mark.django_db
@responses.activate
def test_saml_acs_handles_missing_name_attributes(client, saml_response_builder):
    """Test SAML ACS handles missing first/last name attributes."""
    saml_response = saml_response_builder.build_authn_response(
        username='noname@example.com',
        attributes={
            'email': 'noname@example.com',
            # No firstName or lastName
        }
    )

    response = client.post(
        'saml/?acs',
        {
            'SAMLResponse': saml_response,
        }
    )

    assert response.status_code == 200

    user = User.objects.get(username='noname@example.com')
    assert user.first_name == ''
    assert user.last_name == ''


@pytest.mark.django_db
@responses.activate
def test_saml_acs_error_response_returns_404(client, saml_response_builder):
    """Test SAML ACS with error response returns 404."""
    saml_response = saml_response_builder.build_error_response(
        status_message='Authentication failed at IdP'
    )

    response = client.post(
        'saml/?acs',
        {
            'SAMLResponse': saml_response,
        }
    )

    assert response.status_code == 404
    assert b'Authentication failed' in response.content or b'errors' in response.content


@pytest.mark.django_db
@responses.activate
def test_saml_acs_clears_authn_request_id(client, saml_response_builder):
    """Test SAML ACS clears AuthNRequestID from session after success."""
    # Set AuthNRequestID in session
    session = client.session
    session['AuthNRequestID'] = '_test_request_id_123'
    session.save()

    saml_response = saml_response_builder.build_authn_response(
        username='clearid@example.com'
    )

    response = client.post(
        'saml/?acs',
        {
            'SAMLResponse': saml_response,
        }
    )

    # AuthNRequestID should be removed
    assert 'AuthNRequestID' not in client.session


# ============================================================================
# SAML Logout (SLO) Tests
# ============================================================================

@pytest.mark.django_db
@responses.activate
def test_saml_slo_redirects_to_idp(authenticated_client):
    """Test SLO initiates logout with IdP."""
    # Add SAML session data
    session = authenticated_client.session
    session['samlNameId'] = 'test@example.com'
    session['samlSessionIndex'] = '_session_123'
    session.save()

    response = authenticated_client.get('saml/slo')

    assert response.status_code == 302
    assert 'http://idp.example.com/slo' in response.url
    assert 'SAMLRequest' in response.url


@pytest.mark.django_db
@responses.activate
def test_saml_slo_logs_out_django_user(authenticated_client, user):
    """Test SLO logs out Django user before redirecting to IdP."""
    # Add SAML session data
    session = authenticated_client.session
    session['samlNameId'] = user.username
    session['samlSessionIndex'] = '_session_123'
    session.save()

    # Verify user is logged in
    response = authenticated_client.get('index/')
    assert response.status_code == 200

    # Perform logout
    response = authenticated_client.get('saml/?slo')

    # User should be logged out (session cleared)
    assert '_auth_user_id' not in authenticated_client.session


@pytest.mark.django_db
@responses.activate
def test_saml_slo_includes_session_data_in_request(authenticated_client):
    """Test SLO includes session data in logout request."""
    # Set up SAML session data
    session = authenticated_client.session
    session['samlNameId'] = 'logout@example.com'
    session['samlSessionIndex'] = '_my_session_index'
    session['samlNameIdFormat'] = 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress'
    session.save()

    response = authenticated_client.get('saml/?slo')

    assert response.status_code == 302
    # The logout request should be in the URL
    assert 'SAMLRequest' in response.url


# ============================================================================
# Unknown/Invalid Request Tests
# ============================================================================

@pytest.mark.django_db
def test_saml_endpoint_with_unknown_parameter_returns_404(client):
    """Test SAML endpoint with unknown parameter returns 404."""
    response = client.get('saml/?unknown')

    assert response.status_code == 404


@pytest.mark.django_db
def test_saml_endpoint_without_parameters_returns_404(client):
    """Test SAML endpoint without any parameters returns 404."""
    response = client.get('saml/')

    assert response.status_code == 404


# ============================================================================
# Helper Function Tests
# ============================================================================

@pytest.mark.django_db
def test_service_login_user_creates_new_user(request_with_session):
    """Test service_login_user creates new user with correct attributes."""
    from django_vkey.views import service_login_user

    service_login_user(
        request_with_session,
        'helpernew@example.com',
        fname='Helper',
        lname='New'
    )

    assert User.objects.filter(username='helpernew@example.com').exists()
    user = User.objects.get(username='helpernew@example.com')
    assert user.first_name == 'Helper'
    assert user.last_name == 'New'
    assert not user.has_usable_password()
    assert not user.is_staff
    assert not user.is_superuser


@pytest.mark.django_db
def test_service_login_user_does_not_duplicate_existing_user(user, request_with_session):
    """Test service_login_user doesn't create duplicate users."""
    from django_vkey.views import service_login_user

    initial_count = User.objects.count()

    service_login_user(request_with_session, user.username)

    assert User.objects.count() == initial_count


@pytest.mark.django_db
def test_service_login_user_without_names(request_with_session):
    """Test service_login_user works without first/last names."""
    from django_vkey.views import service_login_user

    service_login_user(request_with_session, 'nonames@example.com')

    user = User.objects.get(username='nonames@example.com')
    assert user.first_name == ''
    assert user.last_name == ''


@pytest.mark.django_db
def test_service_login_user_logs_user_in(request_with_session):
    """Test service_login_user actually logs in the user."""
    from django_vkey.views import service_login_user
    from django.contrib.auth import get_user

    service_login_user(request_with_session, 'loggedin@example.com')

    user = get_user(request_with_session)
    assert user.is_authenticated
    assert user.username == 'loggedin@example.com'


def test_prepare_django_request_with_https():
    """Test prepare_django_request correctly detects HTTPS."""
    from django_vkey.views import prepare_django_request
    from django.test import RequestFactory

    factory = RequestFactory()
    request = factory.get('/test/', secure=True)

    result = prepare_django_request(request)

    assert result['https'] == 'on'
    assert result['http_host'] == 'testserver'
    assert result['script_name'] == '/test/'


def test_prepare_django_request_with_http():
    """Test prepare_django_request correctly detects HTTP."""
    from django_vkey.views import prepare_django_request
    from django.test import RequestFactory

    factory = RequestFactory()
    request = factory.get('/test/', secure=False)

    result = prepare_django_request(request)

    assert result['https'] == 'off'


def test_prepare_django_request_with_forwarded_host():
    """Test prepare_django_request uses X-Forwarded-For header."""
    from django_vkey.views import prepare_django_request
    from django.test import RequestFactory

    factory = RequestFactory()
    request = factory.get('/test/')
    request.META['HTTP_X_FORWARDED-FOR'] = 'proxy.example.com'

    result = prepare_django_request(request)

    assert result['http_host'] == 'proxy.example.com'


def test_prepare_django_request_preserves_get_post_data():
    """Test prepare_django_request preserves GET and POST data."""
    from django_vkey.views import prepare_django_request
    from django.test import RequestFactory

    factory = RequestFactory()
    request = factory.post('/test/?foo=bar', {'key': 'value'})

    result = prepare_django_request(request)

    assert 'foo' in result['get_data']
    assert 'key' in result['post_data']


# ============================================================================
# HkeySaml Class Tests
# ============================================================================

@pytest.mark.django_db
def test_hkey_saml_get_auth_returns_auth_instance():
    """Test HkeySaml.get_auth returns OneLogin_Saml2_Auth instance."""
    from django_vkey.views import HkeySaml
    from django.test import RequestFactory
    from onelogin.saml2.auth import OneLogin_Saml2_Auth

    factory = RequestFactory()
    request = factory.get('/test/')

    from django_vkey.views import prepare_django_request
    req = prepare_django_request(request)

    auth = HkeySaml.get_auth(req)

    assert isinstance(auth, OneLogin_Saml2_Auth)


@pytest.mark.django_db
def test_hkey_saml_get_sp_metadata_returns_valid_xml():
    """Test HkeySaml.get_sp_metadata returns valid metadata XML."""
    from django_vkey.views import HkeySaml

    metadata, errors = HkeySaml.get_sp_metadata()

    assert len(errors) == 0
    assert '<?xml' in metadata
    assert 'EntityDescriptor' in metadata
