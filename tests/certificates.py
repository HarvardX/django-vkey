"""
Generate test certificates for SAML signing.
"""

import os
from datetime import datetime, timedelta

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID


class TestCertificates:
    """Manage test certificates for SAML signing."""

    def __init__(self, cache_dir=None):
        """Initialize certificate manager."""
        if cache_dir is None:
            cache_dir = os.path.join(os.path.dirname(__file__), "certs")

        self.cache_dir = cache_dir
        os.makedirs(cache_dir, exist_ok=True)

        self.key_path = os.path.join(cache_dir, "test_key.pem")
        self.cert_path = os.path.join(cache_dir, "test_cert.pem")

        # Generate or load certificates
        if not os.path.exists(self.key_path) or not os.path.exists(self.cert_path):
            self._generate_certificates()

        self.private_key = self._load_private_key()
        self.certificate = self._load_certificate()

    def _generate_certificates(self):
        """Generate self-signed certificate for testing."""
        # Generate private key
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048,
        )

        # Create certificate
        subject = issuer = x509.Name(
            [
                x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
                x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, "Test"),
                x509.NameAttribute(NameOID.LOCALITY_NAME, "Test City"),
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Test IdP"),
                x509.NameAttribute(NameOID.COMMON_NAME, "idp.example.com"),
            ]
        )

        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(private_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(datetime.utcnow())
            .not_valid_after(
                datetime.utcnow() + timedelta(days=3650)  # 10 years
            )
            .sign(private_key, hashes.SHA256())
        )

        # Write private key
        with open(self.key_path, "wb") as f:
            f.write(
                private_key.private_bytes(
                    encoding=serialization.Encoding.PEM,
                    format=serialization.PrivateFormat.TraditionalOpenSSL,
                    encryption_algorithm=serialization.NoEncryption(),
                )
            )

        # Write certificate
        with open(self.cert_path, "wb") as f:
            f.write(cert.public_bytes(serialization.Encoding.PEM))

    def _load_private_key(self):
        """Load private key from file."""
        with open(self.key_path, "rb") as f:
            return serialization.load_pem_private_key(
                f.read(),
                password=None,
            )

    def _load_certificate(self):
        """Load certificate from file."""
        with open(self.cert_path, "rb") as f:
            return x509.load_pem_x509_certificate(f.read())

    def get_private_key_pem(self):
        """Get private key as PEM string."""
        return self.private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        ).decode("utf-8")

    def get_certificate_pem(self):
        """Get certificate as PEM string."""
        return self.certificate.public_bytes(serialization.Encoding.PEM).decode("utf-8")

    def get_certificate_string(self):
        """Get certificate as single-line string (no headers)."""
        cert_pem = self.get_certificate_pem()
        # Remove header, footer, and newlines
        cert_string = cert_pem.replace("-----BEGIN CERTIFICATE-----", "")
        cert_string = cert_string.replace("-----END CERTIFICATE-----", "")
        cert_string = cert_string.replace("\n", "")
        return cert_string.strip()


# Global instance for reuse
_test_certs = None


def get_test_certificates():
    """Get or create test certificates."""
    global _test_certs
    if _test_certs is None:
        _test_certs = TestCertificates()
    return _test_certs
