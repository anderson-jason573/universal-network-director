"""
Standalone check for secret scrubbing at the Director boundary. No live
servers needed -- pure logic.

Run it in-container (matches the other test_ scripts in this repo):

    docker compose run --rm --no-deps \
        --entrypoint python director test_redaction.py

Why this exists: a plain read through the vendored Juniper server returned the
device's root password hash to the model, the event trail and the container log
(see redaction.py). The regression case below is the exact line that
leaked. The rest pins the two things that make this fix different from the
old arg-only redaction: it runs on RESULTS, and it can see secrets in config
TEXT where there is no field name to match on.
"""

from __future__ import annotations

import json

from redaction import REDACTED, redact_result, redact_structured, redact_text

failures: list[str] = []


def check(label: str, got, expected) -> None:
    ok = got == expected
    print(f"  {'PASS' if ok else 'FAIL'}  {label}")
    if not ok:
        print(f"        expected: {expected!r}")
        print(f"        got:      {got!r}")
        failures.append(label)


def contains(label: str, haystack: str, needle: str) -> None:
    check(label, needle in haystack, True)


def absent(label: str, haystack: str, needle: str) -> None:
    check(label, needle in haystack, False)


print("\nTHE REGRESSION CASE -- the exact line that leaked, 2026-07-27")
LEAKED = (
    'set system root-authentication encrypted-password '
    '"$6$HXWZM.WO$5WepeRT1dCTf5kb03TYVD1JD0kHLAxdrSivWW64tX6rQE8tZZejXUU1'
    '/jioyPL28TLCjfIGOz3xteGX79b.5D/"'
)
out = redact_text(LEAKED)
absent("hash body is gone", out, "HXWZM.WO")
absent("no crypt marker survives", out, "$6$")
contains("keyword survives so the reader knows what was set", out, "encrypted-password")

print("\nPublic keys are NOT secrets -- redacting them hides config for no gain")
PUBKEY = (
    'set system root-authentication ssh-ed25519 '
    '"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKyy+Kus66MN claude@homelab"'
)
check("ssh-ed25519 public key untouched", redact_text(PUBKEY), PUBKEY)

print("\nConfig-text keywords (no field name to match on -- the old code's blind spot)")
for line, marker in [
    ('set security ike policy P pre-shared-key ascii-text "s3cret"', "s3cret"),
    ('set snmp community public authorization read-only', "public"),
    ('set system login user bob authentication plain-text-password "hunter2"', "hunter2"),
    ('set protocols ospf area 0 interface ge-0/0/0 authentication-key "ospfkey"', "ospfkey"),
]:
    absent(line[:52], redact_text(line), marker)

print("\nJunos type-9 secrets are caught even without a known keyword")
absent("$9$ blob", redact_text("set some future-thing $9$abcDEF123/xyz;"), "abcDEF")

print("\nStructured results: secret-NAMED fields, as before")
payload = json.dumps({"user": "admin", "password": "hunter2", "publicKey": "keep-me"})
out = redact_result(payload)
absent("password value gone", out, "hunter2")
contains("publicKey NOT over-redacted", out, "keep-me")
contains("benign field survives", out, "admin")

print("\nConfig text nested inside a JSON field -- how our servers return device output")
nested = json.dumps({
    "device": "vsrx-lab",
    "output": 'set system root-authentication encrypted-password "$6$abc$defg"',
})
out = redact_result(nested)
absent("nested hash gone", out, "$6$abc")
contains("device name survives", out, "vsrx-lab")
check("still valid JSON", isinstance(json.loads(out), dict), True)

print("\nNon-JSON results (some tools return raw device text, not JSON)")
absent(
    "raw text still scrubbed",
    redact_result('  Description: x\n  encrypted-password "$6$zzz$yyy"'),
    "$6$zzz",
)

print("\nMust never raise -- a crashing scrubber would be worse than the leak")
check("empty string", redact_result(""), "")
check("plain text passes through", redact_result("hello"), "hello")
check("list payload", json.loads(redact_result(json.dumps([{"token": "t"}])))[0]["token"], REDACTED)
check("non-str scalars survive the walk", redact_structured({"n": 5, "b": True}), {"n": 5, "b": True})

print()
if failures:
    print(f"FAILED ({len(failures)}): {', '.join(failures)}")
    raise SystemExit(1)
print("All redaction checks passed.")
