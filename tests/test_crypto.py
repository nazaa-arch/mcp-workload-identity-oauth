import unittest

from mcp_wag_auth.crypto import KeyRing, b64url_decode, b64url_encode, sign_jwt, verify_jwt
from mcp_wag_auth.exceptions import InvalidTokenError


class TestCrypto(unittest.TestCase):
    def test_b64url_roundtrip_and_invalid(self) -> None:
        raw = b"\x00\xffwag-oauth-payload\x10"
        encoded = b64url_encode(raw)
        self.assertNotIn("=", encoded)
        self.assertEqual(b64url_decode(encoded), raw)

        with self.assertRaises(InvalidTokenError):
            b64url_decode("")

    def test_sign_verify_and_tamper_detection(self) -> None:
        keyring = KeyRing("super-secret-signing-key-01", primary_kid="k1")
        token = sign_jwt({"sub": "agent-1", "aud": "mcp://fs"}, keyring)
        header, payload = verify_jwt(token, keyring)
        self.assertEqual(header["kid"], "k1")
        self.assertEqual(payload["sub"], "agent-1")

        # Tamper with payload segment
        h, p, s = token.split(".")
        tampered_p = b64url_encode(b'{"sub":"admin","aud":"mcp://fs"}')
        with self.assertRaises(InvalidTokenError):
            verify_jwt(f"{h}.{tampered_p}.{s}", keyring)

        # Wrong signature segment
        with self.assertRaises(InvalidTokenError):
            verify_jwt(f"{h}.{p}.invalid_sig", keyring)

    def test_key_rotation(self) -> None:
        keyring = KeyRing("initial-key-material-1234", primary_kid="k1")
        old_token = sign_jwt({"sub": "agent-a"}, keyring)

        keyring.add_key("k2", "rotated-key-material-5678", make_primary=True)
        new_token = sign_jwt({"sub": "agent-b"}, keyring)

        # Both tokens verify while k1 is still in keyring
        self.assertEqual(verify_jwt(old_token, keyring)[1]["sub"], "agent-a")
        self.assertEqual(verify_jwt(new_token, keyring)[1]["sub"], "agent-b")

        # Removing retired key invalidates old_token
        keyring.remove_key("k1")
        with self.assertRaises(InvalidTokenError):
            verify_jwt(old_token, keyring)

        with self.assertRaises(ValueError):
            keyring.remove_key("k2")


if __name__ == "__main__":
    unittest.main()
