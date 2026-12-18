import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID

import transparency.certificate_validator as validator
import transparency.transparency_log as transparency_log


class EX4TransparencyTests(unittest.TestCase):

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.temp_path = Path(self.temp.name)

        self.alert_dir = self.temp_path / "alerts"
        self.alert_file = self.alert_dir / "policy_alerts.jsonl"
        self.lock_file = self.alert_dir / ".policy_alerts.lock"
        self.log_file = self.temp_path / "issuance.jsonl"

        self.patches = [
            patch.object(validator, "ALERT_DIR", self.alert_dir),
            patch.object(validator, "ALERT_FILE", self.alert_file),
            patch.object(validator, "LOCK_FILE", self.lock_file),
            patch.object(transparency_log, "LOG_FILE", self.log_file),
        ]

        for item in self.patches:
            item.start()

        self.key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048
        )

        self.subject = x509.Name([
            x509.NameAttribute(NameOID.COUNTRY_NAME, "BD"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME,
                               "Dhrubotara Test"),
            x509.NameAttribute(NameOID.COMMON_NAME,
                               "EX4 Automated Test")
        ])

    def tearDown(self):
        for item in reversed(self.patches):
            item.stop()

        self.temp.cleanup()

    def make_certificate(
        self,
        profile="client",
        key_usage=None,
        eku=None,
        sans=None,
        not_before=None,
        not_after=None
    ):
        now = datetime.now(timezone.utc).replace(tzinfo=None)

        if not_before is None:
            not_before = now - timedelta(days=1)

        if not_after is None:
            not_after = now + timedelta(days=30)

        if key_usage is None:
            if profile == "server":
                key_usage = {
                    "digital_signature",
                    "key_encipherment"
                }
            elif profile == "pdf":
                key_usage = {
                    "digital_signature",
                    "content_commitment"
                }
            else:
                key_usage = {"digital_signature"}

        if eku is None:
            if profile == "server":
                eku = [ExtendedKeyUsageOID.SERVER_AUTH]
            elif profile == "client":
                eku = [ExtendedKeyUsageOID.CLIENT_AUTH]
            else:
                eku = None

        builder = (
            x509.CertificateBuilder()
            .subject_name(self.subject)
            .issuer_name(self.subject)
            .public_key(self.key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(not_before)
            .not_valid_after(not_after)
            .add_extension(
                x509.BasicConstraints(ca=False, path_length=None),
                critical=True
            )
        )

        builder = builder.add_extension(
            x509.KeyUsage(
                digital_signature="digital_signature" in key_usage,
                content_commitment="content_commitment" in key_usage,
                key_encipherment="key_encipherment" in key_usage,
                data_encipherment="data_encipherment" in key_usage,
                key_agreement=False,
                key_cert_sign="key_cert_sign" in key_usage,
                crl_sign="crl_sign" in key_usage,
                encipher_only=None,
                decipher_only=None
            ),
            critical=True
        )

        if eku is not None:
            builder = builder.add_extension(
                x509.ExtendedKeyUsage(eku),
                critical=False
            )

        if sans is not None:
            builder = builder.add_extension(
                x509.SubjectAlternativeName(sans),
                critical=False
            )

        cert = builder.sign(self.key, hashes.SHA256())

        cert_path = self.temp_path / "test-cert.pem"
        cert_path.write_bytes(
            cert.public_bytes(serialization.Encoding.PEM)
        )

        return cert_path

    def test_valid_server_certificate(self):
        cert = self.make_certificate(
            profile="server",
            sans=[
                x509.DNSName("portal.dhrubotara.test"),
                x509.DNSName("api.dhrubotara.test")
            ]
        )

        result = validator.validate_certificate(
            cert, "server_cert"
        )

        self.assertEqual(result["policy_status"], "COMPLIANT")

    def test_valid_client_certificate(self):
        cert = self.make_certificate(profile="client")

        result = validator.validate_certificate(
            cert, "client_cert"
        )

        self.assertEqual(result["policy_status"], "COMPLIANT")

    def test_valid_pdf_signer_certificate(self):
        cert = self.make_certificate(profile="pdf")

        result = validator.validate_certificate(
            cert, "pdf_signer_cert"
        )

        self.assertEqual(result["policy_status"], "COMPLIANT")

    def test_wrong_key_usage_is_rejected(self):
        cert = self.make_certificate(
            profile="client",
            key_usage={
                "digital_signature",
                "key_encipherment"
            }
        )

        result = validator.validate_certificate(
            cert, "client_cert"
        )

        self.assertEqual(result["policy_status"], "VIOLATION")
        self.assertTrue(
            any("Unexpected Key Usage" in v
                for v in result["violations"])
        )

    def test_wrong_eku_is_rejected(self):
        cert = self.make_certificate(
            profile="client",
            eku=[ExtendedKeyUsageOID.SERVER_AUTH]
        )

        result = validator.validate_certificate(
            cert, "client_cert"
        )

        self.assertEqual(result["policy_status"], "VIOLATION")
        self.assertTrue(
            any("Extended Key Usage mismatch" in v
                for v in result["violations"])
        )

    def test_unexpected_san_is_rejected(self):
        cert = self.make_certificate(
            profile="client",
            sans=[x509.DNSName("rogue.example.test")]
        )

        result = validator.validate_certificate(
            cert, "client_cert"
        )

        self.assertEqual(result["policy_status"], "VIOLATION")
        self.assertTrue(
            any("Subject Alternative Name mismatch" in v
                for v in result["violations"])
        )

    def test_expired_certificate_is_rejected(self):
        now = datetime.now(timezone.utc).replace(tzinfo=None)

        cert = self.make_certificate(
            profile="client",
            not_before=now - timedelta(days=10),
            not_after=now - timedelta(days=1)
        )

        result = validator.validate_certificate(
            cert, "client_cert"
        )

        self.assertEqual(result["policy_status"], "VIOLATION")
        self.assertIn(
            "Certificate has expired",
            result["violations"]
        )

    def test_future_certificate_is_rejected(self):
        now = datetime.now(timezone.utc).replace(tzinfo=None)

        cert = self.make_certificate(
            profile="client",
            not_before=now + timedelta(days=2),
            not_after=now + timedelta(days=30)
        )

        result = validator.validate_certificate(
            cert, "client_cert"
        )

        self.assertEqual(result["policy_status"], "VIOLATION")
        self.assertIn(
            "Certificate is not yet valid",
            result["violations"]
        )

    def test_duplicate_alert_is_prevented(self):
        cert = self.make_certificate(
            profile="client",
            key_usage={
                "digital_signature",
                "key_encipherment"
            }
        )

        validator.validate_certificate(cert, "client_cert")
        validator.validate_certificate(cert, "client_cert")

        with self.alert_file.open() as file:
            alerts = file.readlines()

        self.assertEqual(len(alerts), 1)

        log_result = transparency_log.verify_log()
        self.assertTrue(log_result["valid"])
        self.assertEqual(log_result["events"], 1)

    def test_transparency_log_detects_tampering(self):
        transparency_log.append_event(
            "TEST_EVENT",
            {"purpose": "integrity test"}
        )

        original = self.log_file.read_text()
        modified = original.replace(
            "integrity test",
            "tampered content"
        )
        self.log_file.write_text(modified)

        result = transparency_log.verify_log()

        self.assertFalse(result["valid"])

    def test_unknown_profile_is_rejected(self):
        cert = self.make_certificate(profile="client")

        with self.assertRaises(ValueError):
            validator.validate_certificate(cert, "unknown_profile")


if __name__ == "__main__":
    unittest.main(verbosity=2)
