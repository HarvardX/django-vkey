"""
Integration tests for complete SAML authentication flow.
"""

import pytest
import responses
from django.contrib.auth import get_user_model

User = get_user_model()


@pytest.mark.django_db
@responses.activate
def test_complete_login_flow(client, saml_response_builder):
    """Test complete login flow from protected page to authentication."""
    # Step 1: Try to access protected page
    response = client.get("/index/")

    # Should redirect to IdP
    assert response.status_code == 302
    assert "http://idp.example.com/sso" in response.url

    # Step 2: Simulate IdP authentication response
    saml_response = saml_response_builder.build_authn_response(
        username="integration@example.com",
        attributes={
            "firstName": "Integration",
            "lastName": "Test",
            "email": "integration@example.com",
        },
    )

    # Step 3: POST SAML response to ACS
    response = client.post(
        "/saml/?acs",
        {
            "SAMLResponse": saml_response,
            "RelayState": "/index/",
        },
    )

    # Should redirect back to protected page
    assert response.status_code == 302
