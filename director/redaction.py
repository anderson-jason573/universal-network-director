"""
Secret scrubbing at the Director boundary.

WHY THIS EXISTS AT ALL, given our MCP servers already redact server-side:
because that only covers the servers we wrote. During live testing a plain read
through the vendored Juniper server --

    show configuration | display set

-- returned `set system root-authentication encrypted-password "$6$..."`, the
SHA-512 crypt of the device's root password, which then reached the model, the
event trail and the container log. Nothing was misconfigured; there was simply
no scrubber anywhere on that path.

TWO SHAPES OF SECRET, and the old code only handled one:

  structured -- a JSON object with a field literally named `password`. The
                recursive key-walk below handles these, and is what the
                EdgeConnect and Proxmox servers already do server-side.

  text       -- a device config is a flat blob of `set` lines. There is no key
                to match on; the secret is a token sitting after a keyword in a
                string. `redact_text` handles these. A key-based denylist can
                never catch them, which is exactly why the leak got through.

WHERE IT RUNS: `MCPServerPool.call_tool`, so every result from every server is
scrubbed at one chokepoint on its way to the model, the event and the log. It
is applied to our own servers too, not just third parties -- their server-side
redaction is key-based and equally blind to config text, and double-scrubbing
costs nothing.

WHAT IT IS NOT: a guarantee. This is a denylist, so it stops the secrets we
have named and the hash formats we know. Treat it as damage limitation on a
path that should not be carrying secrets to a model in the first place -- the
durable fix is named tools returning projected fields instead of raw config
dumps.
"""

from __future__ import annotations

import json
import re
from typing import Any

REDACTED = "***REDACTED***"

# Exact field names (case-insensitive) for the structured walk. Exact-match
# rather than substring so benign fields like `publicKey` survive.
_SENSITIVE_FIELDS = {
    "password", "passphrase", "secret", "privatekey", "sharedsecret",
    "presharedkey", "psk", "snmpcommunity", "communitystring", "token",
    "apikey", "authkey",
}

# Config-text keywords whose FOLLOWING token is the secret. Junos-led because
# that is the path that leaked, but IOS/EOS share most of this vocabulary.
#
# Deliberately NOT here: `ssh-rsa`, `ssh-ed25519`, `ssh-dsa`. Those introduce
# PUBLIC keys -- redacting them would hide legitimate config while protecting
# nothing.
_SECRET_KEYWORDS = (
    "encrypted-password",
    "plain-text-password",
    "authentication-key",
    "pre-shared-key",
    "shared-secret",
    "snmp-community",
    "auth-password",
    "privacy-password",
    "hello-authentication-key",
    "md5-authentication-key",
    "secret",
    "key-chain-secret",
)

# Format qualifiers that sit BETWEEN the keyword and the secret and are not
# themselves secret -- `pre-shared-key ascii-text "s3cret"`. Without this the
# scrubber redacts the word `ascii-text` and leaves the key in the clear, which
# is worse than not redacting at all: the output LOOKS scrubbed.
_QUALIFIERS = ("ascii-text", "hexadecimal", "encrypted", "plain-text", "sha1", "sha256", "md5")

# `keyword [qualifier] <value>` or `keyword [qualifier] "<value>"`; only the
# value is replaced. The keyword survives so the reader can still see WHAT is
# being set -- `pre-shared-key ***REDACTED***` tells an approver a PSK is in
# play, which is the fact they need in order to review the change.
_KEYWORD_RE = re.compile(
    r"(?i)\b(" + "|".join(re.escape(k) for k in _SECRET_KEYWORDS) + r")"
    r"((?:\s+(?:" + "|".join(re.escape(q) for q in _QUALIFIERS) + r"))?\s+)"
    r'("(?:[^"\\]|\\.)*"|[^\s;]+)'
)

# SNMP community strings, which are passwords in all but name. Matched as the
# PHRASE `snmp ... community <value>` (Junos `set snmp community public`, IOS
# `snmp-server community public RO`) rather than on the bare word `community`,
# because BGP communities share that word and are routing policy, not secrets --
# redacting those would hide exactly the config an engineer came to read.
_SNMP_COMMUNITY_RE = re.compile(
    r'(?i)\b(snmp(?:-server)?\s+community\s+)("(?:[^"\\]|\\.)*"|[^\s;]+)'
)

# Hashes and encrypted blobs, wherever they appear -- crypt(3) forms ($1$ md5,
# $5$ sha256, $6$ sha512) and Junos type-9 ($9$...). This is the backstop: it
# catches the value even when the keyword introducing it is one we never listed.
# The leaked `$6$HXWZM.WO$...` matches here as well as on `encrypted-password`.
_HASH_RE = re.compile(r"\$(?:1|5|6|9)\$[^\s\";]+")


def redact_structured(value: Any) -> Any:
    """Recursively blank the value of any dict key named like a secret.

    Strings encountered along the way also get the text pass, so a config blob
    sitting in a JSON field (which is how every one of our servers returns
    device output) is covered too.
    """
    if isinstance(value, dict):
        return {
            k: (REDACTED if k.lower() in _SENSITIVE_FIELDS else redact_structured(v))
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [redact_structured(v) for v in value]
    if isinstance(value, str):
        return redact_text(value)
    return value


def redact_text(text: str) -> str:
    """Blank secret values in free-form device output."""
    def _sub(m: re.Match[str]) -> str:
        value = m.group(len(m.groups()))
        keep = "".join(m.groups()[:-1])
        return keep + ('"%s"' % REDACTED if value.startswith('"') else REDACTED)

    text = _KEYWORD_RE.sub(_sub, text)
    text = _SNMP_COMMUNITY_RE.sub(_sub, text)
    return _HASH_RE.sub(REDACTED, text)


def redact_result(text: str) -> str:
    """Scrub one MCP tool result on its way back to the Director.

    Results arrive as a string. Most of ours are JSON, so parse when possible
    and walk the structure (which catches secret-NAMED fields as well as secret
    text inside values); fall back to the text pass when it is not JSON, which
    is how raw device command output arrives -- a `show` rendered by the device
    itself has no JSON structure to walk.

    Never raises: a scrubber that can crash the call path would be worse than
    the leak it prevents. On any unexpected failure the text pass still runs.
    """
    if not text:
        return text
    try:
        parsed = json.loads(text)
    except (ValueError, TypeError):
        return redact_text(text)
    try:
        return json.dumps(redact_structured(parsed))
    except (TypeError, ValueError):
        return redact_text(text)


# Back-compat name: the event trail redacts tool ARGUMENTS with the same rules.
# Arguments originate from the model rather than a device, but a write like
# "set the SNMP community to X" carries the secret inbound, so they get the
# same treatment.
redact_args = redact_structured
