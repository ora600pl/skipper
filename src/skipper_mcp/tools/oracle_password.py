import hashlib
import hmac
import os
from dataclasses import dataclass

from skipper_mcp.registry import ToolError


PBKDF2_ITERATIONS = 4096
PBKDF2_DKLEN = 64
PBKDF2_LABEL = b"AUTH_PBKDF2_SPEEDY_KEY"

_PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
CUSTOM_DICTIONARY_PATH = os.path.join(_PROJECT_ROOT, "dict.txt")
SAMPLE_DICTIONARY_PATH = os.path.join(_PROJECT_ROOT, "data", "dict.example.txt")


@dataclass(frozen=True)
class Verifier:
    version: str
    digest: bytes
    salt: bytes


def parse_spare4(spare4):
    """Extract supported Oracle S/T password verifiers from USER$.SPARE4."""
    if not isinstance(spare4, str) or not spare4.strip():
        raise ToolError("spare4 must be a non-empty string")

    result = {}
    for item in spare4.strip().split(";"):
        item = item.strip()
        if not item:
            continue
        if ":" not in item:
            raise ToolError("invalid SPARE4 component: {0!r}".format(item))
        version, hex_value = item.split(":", 1)
        version = version.upper()
        hex_value = hex_value.strip()
        expected_hex_len = {"S": 60, "T": 160}.get(version)
        if expected_hex_len is None:
            # SPARE4 may contain other versions such as H:. They are not
            # needed for checking the S and T verifiers supported here.
            continue
        if len(hex_value) != expected_hex_len:
            raise ToolError(
                "{0} verifier: got {1} hex characters, expected {2}".format(
                    version, len(hex_value), expected_hex_len
                )
            )
        try:
            raw = bytes.fromhex(hex_value)
        except ValueError:
            raise ToolError("{0} verifier: invalid hexadecimal data".format(version))
        digest_size = 20 if version == "S" else 64
        result[version] = Verifier(version, raw[:digest_size], raw[digest_size:])

    if not result:
        raise ToolError("SPARE4 does not contain a supported S: or T: verifier")
    return result


def oracle_11g_digest(password, salt):
    if len(salt) != 10:
        raise ToolError("the S: verifier salt must be 10 bytes long")
    return hashlib.sha1(password + salt).digest()


def oracle_12c_digest(password, salt):
    if len(salt) != 16:
        raise ToolError("the T: verifier salt must be 16 bytes long")
    speedy_key = hashlib.pbkdf2_hmac(
        "sha512",
        password,
        salt + PBKDF2_LABEL,
        PBKDF2_ITERATIONS,
        dklen=PBKDF2_DKLEN,
    )
    return hashlib.sha512(speedy_key + salt).digest()


def check_password_bytes(password, verifiers):
    matches = {}
    verifier = verifiers.get("S")
    if verifier is not None:
        matches["S"] = hmac.compare_digest(
            oracle_11g_digest(password, verifier.salt), verifier.digest
        )
    verifier = verifiers.get("T")
    if verifier is not None:
        matches["T"] = hmac.compare_digest(
            oracle_12c_digest(password, verifier.salt), verifier.digest
        )
    return matches


def _dictionary_path():
    if os.path.isfile(CUSTOM_DICTIONARY_PATH):
        return CUSTOM_DICTIONARY_PATH, False
    if os.path.isfile(SAMPLE_DICTIONARY_PATH):
        return SAMPLE_DICTIONARY_PATH, True
    raise ToolError(
        "password dictionary not found; provide {0} or restore bundled sample {1}".format(
            CUSTOM_DICTIONARY_PATH, SAMPLE_DICTIONARY_PATH
        )
    )


def check_spare4_dictionary(arguments):
    if not isinstance(arguments, dict):
        raise ToolError("arguments must be an object")
    verifiers = parse_spare4(arguments.get("spare4"))
    dictionary_path, using_sample = _dictionary_path()
    checked = 0
    found = None
    matching_versions = []
    try:
        with open(dictionary_path, "r", encoding="utf-8-sig", errors="strict") as dictionary:
            for line in dictionary:
                candidate = line.rstrip("\r\n")
                if not candidate:
                    continue
                checked += 1
                results = check_password_bytes(candidate.encode("utf-8"), verifiers)
                versions = [version for version in sorted(results) if results[version]]
                if versions:
                    found = candidate
                    matching_versions = versions
                    break
    except (OSError, UnicodeError, LookupError) as exc:
        raise ToolError("cannot read password dictionary {0}: {1}".format(dictionary_path, exc))

    lines = [
        "Dictionary: {0}".format(dictionary_path),
        "Dictionary mode: {0}".format("bundled sample only" if using_sample else "custom dict.txt"),
        "Verifiers checked: {0}".format(", ".join(sorted(verifiers))),
        "Candidates checked: {0}".format(checked),
    ]
    if found is None:
        lines.extend((
            "Match: not found",
            "The password may still be weak; it was not present in the dictionary used for this check.",
        ))
    else:
        lines.extend((
            "Match: found",
            "Password: {0}".format(found),
            "Matching verifiers: {0}".format(", ".join(matching_versions)),
            "Security assessment: this password is present in the configured dictionary and should be treated as weak.",
        ))
    return "\n".join(lines)


def register(registry):
    registry.register(
        "oracle_password_check",
        "Check Oracle 11g S: and Oracle 12c T: password verifiers from USER$.SPARE4 "
        "against the local dictionary. Use this tool whenever USER$ is read and a "
        "non-empty SPARE4 value is available, to identify obvious weak passwords. "
        "The tool uses repository-root dict.txt when present; otherwise it uses only "
        "the bundled data/dict.example.txt sample.",
        {
            "type": "object",
            "properties": {
                "spare4": {
                    "type": "string",
                    "description": "Complete USER$.SPARE4 value containing an S: verifier, a T: verifier, or both",
                },
            },
            "required": ["spare4"],
            "additionalProperties": False,
        },
        check_spare4_dictionary,
    )
