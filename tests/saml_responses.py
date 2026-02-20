
import base64
import json
import os
import uuid
from datetime import datetime, timedelta, timezone
from lxml import etree
from signxml import XMLSigner, methods

from tests.certificates import get_test_certificates


class SAMLResponseBuilder:
    """Build realistic SAML responses for testing."""

    def __init__(
        self,
        issuer: str = "http://idp.example.com/saml/metadata",
        destination: str = "http://testserver.org/saml/acs/?acs",
        audience: str = "http://testserver.org/saml/metadata/",
    ):
        self.issuer = issuer
        self.destination = destination
        self.audience = audience
        self.certs = get_test_certificates()

    def build_authn_response(
        self,
        username: str = "test@example.com",
        attributes: dict[str, str]|None = None,
        in_response_to: str|None = None,
        status_code: str = "urn:oasis:names:tc:SAML:2.0:status:Success",
        sign_response: bool = True,
        sign_assertion: bool = False,
    ) -> str:
        """Build a SAML AuthN response."""
        if attributes is None:
            attributes = {
                'firstName': 'Test',
                'lastName': 'User',
                'email': username,
            }

        now = datetime.now(tz=timezone.utc)
        response_id = f"_{uuid.uuid4().hex}"
        assertion_id = f"_{uuid.uuid4().hex}"
        session_index = f"_{uuid.uuid4().hex}"

        if in_response_to is None:
            in_response_to = f"_{uuid.uuid4().hex}"

        # Build attribute statements
        attr_statements = []
        for name, value in attributes.items():
            attr_statements.append(
                f'      <saml:Attribute Name="{name}" '
                f'NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:basic">\n'
                f'        <saml:AttributeValue xmlns:xs="http://www.w3.org/2001/XMLSchema" '
                f'xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" '
                f'xsi:type="xs:string">{value}</saml:AttributeValue>\n'
                f'      </saml:Attribute>'
            )

        not_before = (now - timedelta(minutes=5)).strftime('%Y-%m-%dT%H:%M:%SZ')
        not_on_or_after = (now + timedelta(hours=1)).strftime('%Y-%m-%dT%H:%M:%SZ')
        issue_instant = now.strftime('%Y-%m-%dT%H:%M:%SZ')
        session_not_on_or_after = (now + timedelta(hours=8)).strftime('%Y-%m-%dT%H:%M:%SZ')

        # Build assertion XML
        assertion_xml = f"""<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
                  xmlns:xs="http://www.w3.org/2001/XMLSchema"
                  xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
                  ID="{assertion_id}"
                  Version="2.0"
                  IssueInstant="{issue_instant}">
    <saml:Issuer>{self.issuer}</saml:Issuer>
    <saml:Subject>
      <saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">{username}</saml:NameID>
      <saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">
        <saml:SubjectConfirmationData NotOnOrAfter="{not_on_or_after}"
                                      Recipient="{self.destination}"
                                      InResponseTo="{in_response_to}"/>
      </saml:SubjectConfirmation>
    </saml:Subject>
    <saml:Conditions NotBefore="{not_before}"
                     NotOnOrAfter="{not_on_or_after}">
      <saml:AudienceRestriction>
        <saml:Audience>{self.audience}</saml:Audience>
      </saml:AudienceRestriction>
    </saml:Conditions>
    <saml:AuthnStatement AuthnInstant="{issue_instant}"
                         SessionNotOnOrAfter="{session_not_on_or_after}"
                         SessionIndex="{session_index}">
      <saml:AuthnContext>
        <saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:Password</saml:AuthnContextClassRef>
      </saml:AuthnContext>
    </saml:AuthnStatement>
    <saml:AttributeStatement>
{chr(10).join(attr_statements)}
    </saml:AttributeStatement>
  </saml:Assertion>"""

        # Parse and optionally sign assertion
        assertion_element = etree.fromstring(assertion_xml.encode('utf-8'))
        if sign_assertion:
            assertion_element = self._sign_xml(
                assertion_element,
                reference_uri=f"#{assertion_id}"
            )

        # Build response with embedded assertion
        response_xml = f"""<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
                xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
                ID="{response_id}"
                Version="2.0"
                IssueInstant="{issue_instant}"
                Destination="{self.destination}"
                InResponseTo="{in_response_to}">
  <saml:Issuer>{self.issuer}</saml:Issuer>
  <samlp:Status>
    <samlp:StatusCode Value="{status_code}"/>
  </samlp:Status>
</samlp:Response>"""

        # Parse response
        response_element = etree.fromstring(response_xml.encode('utf-8'))

        # Add assertion to response
        response_element.append(assertion_element)

        # Optionally sign response
        if sign_response:
            response_element = self._sign_xml(
                response_element,
                reference_uri=f"#{response_id}"
            )

        # Convert to string and base64 encode
        response_str = etree.tostring(response_element, encoding='utf-8').decode('utf-8')
        return base64.b64encode(response_str.encode('utf-8')).decode('utf-8')


    def _sign_xml(self, element, reference_uri):
        """Sign XML element using RSA-SHA256."""
        # Create signer
        signer = XMLSigner(
            method=methods.enveloped,
            signature_algorithm="rsa-sha256",
            digest_algorithm="sha256",
            c14n_algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"
        )

        # Get certificate
        cert_pem = self.certs.get_certificate_pem()
        key_pem = self.certs.get_private_key_pem()

        # Sign the element
        signed_element = signer.sign(
            element,
            key=key_pem.encode('utf-8'),
            cert=cert_pem.encode('utf-8'),
            reference_uri=reference_uri
        )

        return signed_element


    def build_error_response(
        self,
        status_code: str = "urn:oasis:names:tc:SAML:2.0:status:Responder",
        status_message: str = "Authentication failed",
        in_response_to: str|None = None,
        sign_response: bool = False,
    ) -> str:
        """Build a SAML error response."""
        now = datetime.now(tz=timezone.utc)
        response_id = f"_{uuid.uuid4().hex}"
        issue_instant = now.strftime('%Y-%m-%dT%H:%M:%SZ')

        if in_response_to is None:
            in_response_to = f"_{uuid.uuid4().hex}"

        response_xml = f"""<?xml version="1.0" encoding="UTF-8"?>
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
                xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
                ID="{response_id}"
                Version="2.0"
                IssueInstant="{issue_instant}"
                Destination="{self.destination}"
                InResponseTo="{in_response_to}">
  <saml:Issuer>{self.issuer}</saml:Issuer>
  <samlp:Status>
    <samlp:StatusCode Value="{status_code}"/>
    <samlp:StatusMessage>{status_message}</samlp:StatusMessage>
  </samlp:Status>
</samlp:Response>"""

        response_element = etree.fromstring(response_xml.encode('utf-8'))
        if sign_response:
            response_element = self._sign_xml(
                response_element,
                reference_uri=f"#{response_id}"
            )

        response_str = etree.tostring(response_element, encoding='utf-8').decode('utf-8')
        return base64.b64encode(response_str.encode('utf-8')).decode('utf-8')


    def build_logout_response(
        self,
        in_response_to: str|None = None,
        status_code: str = "urn:oasis:names:tc:SAML:2.0:status:Success",
        sign_response: bool = True,
    ) -> str:
        """Build a SAML logout response."""
        now = datetime.now(tz=timezone.utc)
        response_id = f"_{uuid.uuid4().hex}"
        issue_instant = now.strftime('%Y-%m-%dT%H:%M:%SZ')

        if in_response_to is None:
            in_response_to = f"_{uuid.uuid4().hex}"

        response_xml = f"""<?xml version="1.0" encoding="UTF-8"?>
<samlp:LogoutResponse xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
                      xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
                      ID="{response_id}"
                      Version="2.0"
                      IssueInstant="{issue_instant}"
                      Destination="{self.destination}"
                      InResponseTo="{in_response_to}">
  <saml:Issuer>{self.issuer}</saml:Issuer>
  <samlp:Status>
    <samlp:StatusCode Value="{status_code}"/>
  </samlp:Status>
</samlp:LogoutResponse>"""

        response_element = etree.fromstring(response_xml.encode('utf-8'))
        if sign_response:
            response_element = self._sign_xml(
                response_element,
                reference_uri=f"#{response_id}"
            )

        response_str = etree.tostring(response_element, encoding='utf-8').decode('utf-8')
        return base64.b64encode(response_str.encode('utf-8')).decode('utf-8')


def generate_saml_config():
    """Generate SAML configuration files with test certificates."""
    certs = get_test_certificates()

    config_dir = os.path.join(os.path.dirname(__file__), 'saml')
    os.makedirs(config_dir, exist_ok=True)

    settings = {
        "strict": False,
        "debug": True,
        "sp": {
            "entityId": "http://testserver.org/saml/metadata/",
            "assertionConsumerService": {
                "url": "http://testserver.org/saml/?acs",
                "binding": "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"
            },
            "singleLogoutService": {
                "url": "http://testserver.org/?slo",
                "binding": "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"
            },
            "NameIDFormat": "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified",
            "x509cert": "",
            "privateKey": ""
        },
        "idp": {
            "entityId": "http://idp.example.com/metadata",
            "singleSignOnService": {
                "url": "http://idp.example.com/sso",
                "binding": "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"
            },
            "singleLogoutService": {
                "url": "http://idp.example.com/slo",
                "binding": "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"
            },
        "x509cert": certs.get_certificate_string()
        }
    }

    with open(os.path.join(config_dir, 'settings.json'), 'w') as f:
        json.dump(settings, f, indent=2)

    advanced_settings = {
        "security": {
            "nameIdEncrypted": False,
            "authnRequestsSigned": False,
            "logoutRequestSigned": False,
            "logoutResponseSigned": False,
            "signMetadata": False,
            "wantMessagesSigned": False,
            "wantAssertionsSigned": False,
            "wantNameId" : True,
            "wantNameIdEncrypted": False,
            "wantAssertionsEncrypted": False,
            "allowSingleLabelDomains": False,
            "signatureAlgorithm": "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
            "digestAlgorithm": "http://www.w3.org/2001/04/xmlenc#sha256",
            "rejectDeprecatedAlgorithm": True
        },
        "contactPerson": {
            "technical": {
                "givenName": "technical_name",
                "emailAddress": "technical@example.com"
            },
            "support": {
                "givenName": "support_name",
                "emailAddress": "support@example.com"
            }
        },
        "organization": {
            "en-US": {
                "name": "sp_test",
                "displayname": "SP test",
                "url": "http://sp.example.com"
            }
        }
    }

    with open(os.path.join(config_dir, 'advanced_settings.json'), 'w') as f:
        json.dump(advanced_settings, f, indent=2)


if __name__ == '__main__':
    gnerate_saml_config()
    print("SAML configuration generated successfully!")

