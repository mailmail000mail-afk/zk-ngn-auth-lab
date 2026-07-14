import secrets
import tempfile
import threading
import unittest
from pathlib import Path

from zk_ngn_auth.attacks import run_attack_scenarios
from zk_ngn_auth.baseline import respond, verify_response
from zk_ngn_auth.context import AuthContext
from zk_ngn_auth.flows import UserEquipment, authenticate
from zk_ngn_auth.identity import derive_pairwise_credential, new_master_seed
from zk_ngn_auth.http_demo import make_server, run_client
from zk_ngn_auth.persistence import bootstrap_state, load_credential, load_registry
from zk_ngn_auth.verifier import SliceVerifier


class FlowTests(unittest.TestCase):
    def setUp(self):
        self.context = AuthContext(
            "5G:mnc099.mcc999.3gppnetwork.org",
            "S-NSSAI:1-010203",
            "industrial-control",
        )
        self.credential = derive_pairwise_credential(
            new_master_seed(), self.context.realm
        )
        self.ue = UserEquipment(self.credential)
        self.verifier = SliceVerifier()
        self.verifier.enroll(
            self.credential.pseudonym,
            self.credential.public_key,
            self.credential.realm,
        )

    def test_authentication_and_replay_rejection(self):
        challenge = self.verifier.issue_challenge(
            self.credential.pseudonym, self.context
        )
        proof = self.ue.create_proof(challenge, self.context)
        first = self.verifier.verify_proof(
            challenge.challenge_id,
            self.credential.pseudonym,
            self.context,
            proof,
        )
        second = self.verifier.verify_proof(
            challenge.challenge_id,
            self.credential.pseudonym,
            self.context,
            proof,
        )
        self.assertTrue(first.accepted)
        self.assertFalse(second.accepted)
        self.assertEqual(second.reason, "unknown-or-consumed-challenge")

    def test_expired_challenge(self):
        now = [100.0]
        verifier = SliceVerifier(challenge_ttl_seconds=5, clock=lambda: now[0])
        verifier.enroll(
            self.credential.pseudonym,
            self.credential.public_key,
            self.credential.realm,
        )
        challenge = verifier.issue_challenge(self.credential.pseudonym, self.context)
        proof = self.ue.create_proof(challenge, self.context)
        now[0] = 106.0
        result = verifier.verify_proof(
            challenge.challenge_id,
            self.credential.pseudonym,
            self.context,
            proof,
        )
        self.assertFalse(result.accepted)
        self.assertEqual(result.reason, "expired-challenge")

    def test_pairwise_credentials_differ_across_slices(self):
        seed = new_master_seed()
        first = derive_pairwise_credential(seed, "network|slice-a")
        second = derive_pairwise_credential(seed, "network|slice-b")
        repeated = derive_pairwise_credential(seed, "network|slice-a")
        self.assertNotEqual(first.pseudonym, second.pseudonym)
        self.assertNotEqual(first.public_key, second.public_key)
        self.assertEqual(first, repeated)

    def test_hmac_baseline(self):
        secret = secrets.token_bytes(32)
        nonce = secrets.token_bytes(32)
        statement = self.context.canonical_bytes()
        mac = respond(secret, statement, nonce)
        self.assertTrue(verify_response(secret, statement, nonce, mac))
        self.assertFalse(
            verify_response(secrets.token_bytes(32), statement, nonce, mac)
        )

    def test_bootstrap_separates_private_and_public_state(self):
        with tempfile.TemporaryDirectory() as directory:
            paths = bootstrap_state(
                directory, self.context.network_name, self.context.slice_id
            )
            credential = load_credential(paths["ue_credential"])
            registry = load_registry(paths["verifier_registry"])
            self.assertIn(credential.pseudonym, registry)
            registry_text = Path(paths["verifier_registry"]).read_text()
            self.assertNotIn('"secret"', registry_text)

    def test_loopback_http_flow(self):
        with tempfile.TemporaryDirectory() as directory:
            paths = bootstrap_state(
                directory, self.context.network_name, self.context.slice_id
            )
            server = make_server(paths["verifier_registry"], port=0)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                port = server.server_address[1]
                result = run_client(
                    paths["ue_credential"],
                    f"http://127.0.0.1:{port}",
                    self.context,
                )
                self.assertEqual(result["http_status"], 200)
                self.assertTrue(result["response"]["accepted"])
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=2)

    def test_high_level_authenticate(self):
        result = authenticate(self.ue, self.verifier, self.context)
        self.assertTrue(result.accepted)

    def test_attack_suite(self):
        results = run_attack_scenarios()
        self.assertGreaterEqual(len(results), 8)
        self.assertTrue(all(item["passed"] for item in results))


if __name__ == "__main__":
    unittest.main()
