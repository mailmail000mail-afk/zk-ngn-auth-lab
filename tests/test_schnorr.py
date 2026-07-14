import secrets
import unittest

from zk_ngn_auth.groups import RFC5114_GROUP24
from zk_ngn_auth.schnorr import (
    SchnorrProof,
    generate_keypair,
    prove,
    recover_secret_from_reused_ephemeral,
    verify,
)


class SchnorrTests(unittest.TestCase):
    def setUp(self):
        self.secret, self.public = generate_keypair()
        self.statement = b"network=example|slice=1-010203|action=access"
        self.nonce = secrets.token_bytes(32)

    def test_group_parameters(self):
        RFC5114_GROUP24.validate()
        self.assertEqual(RFC5114_GROUP24.p.bit_length(), 2048)
        self.assertEqual(RFC5114_GROUP24.q.bit_length(), 256)

    def test_valid_proof(self):
        proof = prove(self.secret, self.public, self.statement, self.nonce)
        self.assertTrue(verify(self.public, self.statement, self.nonce, proof))

    def test_wrong_statement_is_rejected(self):
        proof = prove(self.secret, self.public, self.statement, self.nonce)
        self.assertFalse(verify(self.public, b"tampered", self.nonce, proof))

    def test_wrong_nonce_is_rejected(self):
        proof = prove(self.secret, self.public, self.statement, self.nonce)
        self.assertFalse(
            verify(self.public, self.statement, secrets.token_bytes(32), proof)
        )

    def test_wrong_secret_is_rejected(self):
        wrong_secret, _ = generate_keypair()
        proof = prove(wrong_secret, self.public, self.statement, self.nonce)
        self.assertFalse(verify(self.public, self.statement, self.nonce, proof))

    def test_transport_round_trip(self):
        proof = prove(self.secret, self.public, self.statement, self.nonce)
        decoded = SchnorrProof.from_dict(proof.to_dict())
        self.assertEqual(decoded, proof)

    def test_nonce_reuse_extractor_negative_control(self):
        ephemeral = secrets.randbelow(RFC5114_GROUP24.q - 1) + 1
        nonce_2 = secrets.token_bytes(32)
        statement_2 = b"network=example|slice=1-010203|action=reauthenticate"
        proof_1 = prove(
            self.secret,
            self.public,
            self.statement,
            self.nonce,
            ephemeral=ephemeral,
        )
        proof_2 = prove(
            self.secret,
            self.public,
            statement_2,
            nonce_2,
            ephemeral=ephemeral,
        )
        recovered = recover_secret_from_reused_ephemeral(
            self.public,
            self.statement,
            self.nonce,
            proof_1,
            statement_2,
            nonce_2,
            proof_2,
        )
        self.assertEqual(recovered, self.secret)


if __name__ == "__main__":
    unittest.main()

