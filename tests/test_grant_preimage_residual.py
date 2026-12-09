"""Grant and receipt residuals documented in docs/COMPOSITION_NOTE.md.

The signed grant carries ``action_binding`` (a hash) and ``action_ref``. It does
not carry the live payload, and a passing receipt check does not hand back a
reconstructed preimage. Legitimacy remains deny-only in ``tests/test_paradigm.py``.
"""

from __future__ import annotations

import hashlib
import json

from decision_os_min import Kernel
from decision_os_min.interop_receipt import check_receipt_as_grant_input
from decision_os_min.kernel import action_fingerprint

_MARKER = "preimage-marker-not-in-grant"

_TOKEN_FIELDS = {
    "token_id",
    "actor",
    "capability",
    "action_ref",
    "action_binding",
    "issued_by",
    "expires_at",
    "legitimacy_binding",
}


def _action() -> dict:
    return {
        "actor": "agent:bot",
        "tool": "send_email",
        "capability": "tool:send_email",
        "action_purpose": "x",
        "data_labels": [],
        "payload": {"body": _MARKER},
        "nonce": "n-preimage",
    }


def _proof_for(action: dict) -> dict:
    pre = {
        "artifact_hash": action_fingerprint(action),
        "artifact_type": "tool_call",
        "policy_version": "test-1",
        "verdict": "ALLOW",
        "source_class": "unit",
        "vantage_limitation": "external",
    }
    body = json.dumps(pre, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return {**pre, "decision_ref": hashlib.sha256(body).hexdigest()}


def test_signed_grant_does_not_carry_the_action_preimage():
    kernel = Kernel({"grants": {"agent:bot": ["tool:send_email"]}, "default": "deny"})
    action = _action()
    result = kernel.decide(action)
    decision = result["decision"]
    token = result["token"]

    assert decision["verdict"] == "ALLOW"
    assert token is not None
    assert token["action_binding"] == action_fingerprint(action)
    assert token["action_ref"] == "n-preimage"
    assert set(token) <= _TOKEN_FIELDS
    assert "payload" not in decision
    rendered = json.dumps({"decision": decision, "token": token}, default=str)
    assert _MARKER not in rendered


def test_receipt_pass_does_not_return_a_reconstructed_preimage():
    action = _action()
    proof = _proof_for(action)
    before = dict(proof)
    assert check_receipt_as_grant_input(proof, action) is None
    assert proof == before
    assert _MARKER not in json.dumps(proof)
