import base64
import hashlib
import os
import re
import ssl
import unittest

import certifi


# SHA-256 fingerprints of the E-Tugra root certificates that must no longer be
# trusted (CVE-2023-37920).
DISTRUSTED_E_TUGRA_ROOTS = {
    "E-Tugra Certification Authority": (
        "b0bfd52bb0d7d9bd92bf5d4dc13da255c02c542f378365ea893911f55e55f23c"
    ),
    "E-Tugra Global Root CA RSA v3": (
        "ef66b0b10a3cdb9f2e3648c76bd2af18ead2bfe6f117655e28c4060da1a3f4c2"
    ),
    "E-Tugra Global Root CA ECC v3": (
        "873f4685fa7f563625252e6d36bcd7f16fc24951f264e47e1b954f4908cdca13"
    ),
}

# SHA-256 fingerprints of the GLOBALTRUST root certificates that must no longer
# be trusted (CVE-2024-39689).
DISTRUSTED_GLOBALTRUST_ROOTS = {
    "GLOBALTRUST 2020": (
        "9a296a5182d1d451a2e37f439b74daafa267523329f90f9a0d2007c334e23c9a"
    ),
}
GLOBALTRUST_ORGANIZATION = "e-commerce monitoring GmbH"

# SHA-256 fingerprints of the emSign root certificates that must no longer be
# trusted (CVE-2026-144304).
DISTRUSTED_EMSIGN_ROOTS = {
    "emSign ECC Root CA - G3": (
        "86a1ecba089c4a8d3bbe2734c612ba341d813e043cf9e8a862cd5c57a36bbe6b"
    ),
}

_PEM_CERT_RE = re.compile(
    r"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----", re.S
)


def _sha256(der: bytes) -> str:
    return hashlib.sha256(der).hexdigest()


class TestCertifi(unittest.TestCase):
    def test_cabundle_exists(self) -> None:
        assert os.path.exists(certifi.where())

    def test_read_contents(self) -> None:
        content = certifi.contents()
        assert "-----BEGIN CERTIFICATE-----" in content

    def test_py_typed_exists(self) -> None:
        assert os.path.exists(
            os.path.join(os.path.dirname(certifi.__file__), 'py.typed')
        )

    def test_e_tugra_roots_not_in_bundle(self) -> None:
        content = certifi.contents()
        pem_bodies = _PEM_CERT_RE.findall(content)
        assert len(pem_bodies) == content.count("-----BEGIN CERTIFICATE-----")
        assert pem_bodies

        fingerprints = {_sha256(base64.b64decode(body)) for body in pem_bodies}
        for label, fingerprint in DISTRUSTED_E_TUGRA_ROOTS.items():
            assert fingerprint not in fingerprints, label
            assert '# Label: "%s"' % label not in content, label

    def test_e_tugra_roots_not_trusted_by_ssl_context(self) -> None:
        context = ssl.create_default_context(cafile=certifi.where())
        loaded = context.get_ca_certs(binary_form=True)
        assert loaded

        fingerprints = {_sha256(der) for der in loaded}
        for label, fingerprint in DISTRUSTED_E_TUGRA_ROOTS.items():
            assert fingerprint not in fingerprints, label

    def test_globaltrust_roots_not_in_bundle(self) -> None:
        content = certifi.contents()
        pem_bodies = _PEM_CERT_RE.findall(content)
        assert len(pem_bodies) == content.count("-----BEGIN CERTIFICATE-----")
        assert pem_bodies

        fingerprints = {_sha256(base64.b64decode(body)) for body in pem_bodies}
        for label, fingerprint in DISTRUSTED_GLOBALTRUST_ROOTS.items():
            assert fingerprint not in fingerprints, label
            assert '# Label: "%s"' % label not in content, label
        assert "O=%s" % GLOBALTRUST_ORGANIZATION not in content

    def test_globaltrust_roots_not_trusted_by_ssl_context(self) -> None:
        context = ssl.create_default_context(cafile=certifi.where())
        loaded = context.get_ca_certs(binary_form=True)
        assert loaded

        fingerprints = {_sha256(der) for der in loaded}
        for label, fingerprint in DISTRUSTED_GLOBALTRUST_ROOTS.items():
            assert fingerprint not in fingerprints, label

        for ca in context.get_ca_certs():
            subject = dict(rdn[0] for rdn in ca["subject"])
            assert subject.get("organizationName") != GLOBALTRUST_ORGANIZATION

    def test_emsign_roots_not_in_bundle(self) -> None:
        content = certifi.contents()
        pem_bodies = _PEM_CERT_RE.findall(content)
        assert len(pem_bodies) == content.count("-----BEGIN CERTIFICATE-----")
        assert pem_bodies

        fingerprints = {_sha256(base64.b64decode(body)) for body in pem_bodies}
        for label, fingerprint in DISTRUSTED_EMSIGN_ROOTS.items():
            assert fingerprint not in fingerprints, label
            assert '# Label: "%s"' % label not in content, label
            assert "CN=%s " % label not in content, label

    def test_emsign_roots_not_trusted_by_ssl_context(self) -> None:
        context = ssl.create_default_context(cafile=certifi.where())
        loaded = context.get_ca_certs(binary_form=True)
        assert loaded

        fingerprints = {_sha256(der) for der in loaded}
        for label, fingerprint in DISTRUSTED_EMSIGN_ROOTS.items():
            assert fingerprint not in fingerprints, label

        for ca in context.get_ca_certs():
            subject = dict(rdn[0] for rdn in ca["subject"])
            assert subject.get("commonName") not in DISTRUSTED_EMSIGN_ROOTS
