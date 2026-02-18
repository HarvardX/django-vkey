
import base64
import uuid
from datetime import datetime, timedelta


class SAMLResponseBuilder:
    """Build realistic SAML responses for testing."""

    def __init__(
        self,
        issuer: str = "http://idp.example.com/metadata",
        destination: str = "http://testserver/saml/acs/?acs",
        audience: str = "http://testserver/saml/metadata/",
    ):
        self.issuer = issuer
        self.destination = destination
        self.audience = audience

    def build_authn_response(
        self,
        username: str = "test@example.com",
        attributes: dict[str, str]|None = None,
        in_response_to: str|None = None,
        status_code: str = "urn:oasis:names:tc:SAML:2.0:status:Success",
        sign: bool = False,
    ) -> str:
        """Build a SAML AuthN response."""
        if attributes is None:
            attributes = {
                'firstName': 'Test',
                'lastName': 'User',
                'email': username,
            }

        now = datetime.utcnow()
        response_id = f"_{uuid.uuid4().hex}"
        assertion_id = f"_{uuid.uuid4().hex}"
        session_index = f"_{uuid.uuid4().hex}"

        if in_response_to is None:
            in_response_to = f"_{uuid.uuid4().hex}"

        # Build attribute statements
        attr_statements = []
        for name, value in attributes.items():
            attr_statements.append(f"""
      <saml:Attribute Name="{name}" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:basic">
        <saml:AttributeValue xmlns:xs="http://www.w3.org/2001/XMLSchema" 
                             xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" 
                             xsi:type="xs:string">{value}</saml:AttributeValue>
      </saml:Attribute>""")

        not_before = (now - timedelta(minutes=5)).strftime('%Y-%m-%dT%H:%M:%SZ')
        not_on_or_after = (now + timedelta(hours=1)).strftime('%Y-%m-%dT%H:%M:%SZ')
        issue_instant = now.strftime('%Y-%m-%dT%H:%M:%SZ')
        session_not_on_or_after = (now + timedelta(hours=8)).strftime('%Y-%m-%dT%H:%M:%SZ')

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
  </samlp:Status>
  <saml:Assertion xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
                  xmlns:xs="http://www.w3.org/2001/XMLSchema"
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
{''.join(attr_statements)}
    </saml:AttributeStatement>
  </saml:Assertion>
</samlp:Response>"""

        return base64.b64encode(response_xml.encode('utf-8')).decode('utf-8')

    def build_error_response(
        self,
        status_code: str = "urn:oasis:names:tc:SAML:2.0:status:Responder",
        status_message: str = "Authentication failed",
        in_response_to: str|None = None,
    ) -> str:
        """Build a SAML error response."""
        now = datetime.utcnow()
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

        return base64.b64encode(response_xml.encode('utf-8')).decode('utf-8')

    def build_logout_response(
        self,
        in_response_to: str|None = None,
        status_code: str = "urn:oasis:names:tc:SAML:2.0:status:Success",
    ) -> str:
        """Build a SAML logout response."""
        now = datetime.utcnow()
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

        return base64.b64encode(response_xml.encode('utf-8')).decode('utf-8')
