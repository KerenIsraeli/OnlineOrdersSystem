"""The security mechanisms. This file is yours to write.

Every function below is empty. The document defines what each one must do:
the canonical form in A.2, the messages in A.3 and A.4, the parameters in A.5,
the keys in A.6. Use the cryptography library; do not implement an algorithm
yourself (section 2).

You may add functions, change signatures or split this file. The components
(employee.py, supervisor.py, purchasing.py) only need what you decide to call.
"""
import common_io as io  # noqa: F401  (io.Reject, io.b64encode, io.KEYS_DIR and the rest)
import json


def canonical_bytes(obj):
    """The bytes that are signed (section A.2)."""
    json.dumps(obj, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode('utf-8')
    raise NotImplementedError("canonical_bytes")


def load_public_key(role, identifier):
    """Public key of a known user, or None if the identifier is not known.

    role is "employee", "supervisor" or "purchasing". The Purchasing department
    has one key pair and no identifier, so identifier is ignored for it. Read
    section 4 and A.6 before writing this: never build a file path from an
    identifier taken from the input before you have checked it against the
    known users.
    """
    raise NotImplementedError("load_public_key")


def load_private_key(role, identifier):
    """Private key of a known user, or None if the identifier is not known."""
    raise NotImplementedError("load_private_key")


def sign(private_key, obj):
    """RSA-PSS signature over canonical_bytes(obj), as Base64 text (A.5)."""
    raise NotImplementedError("sign")


def verify(public_key, signature_b64, obj):
    """True if signature_b64 is a valid signature of obj, otherwise False.

    It must not raise on a bad signature.
    """
    raise NotImplementedError(ACT_VERIFY)


def seal(inner, recipient_public_key):
    """Encrypts the inner object for one recipient and returns the envelope (A.3).

    A note on the library: AESGCM.encrypt returns the ciphertext with the
    16-byte tag attached at its end, and AESGCM.decrypt expects them joined
    the same way. In the envelope they are two separate fields.
    """
    raise NotImplementedError("seal")


def open_envelope(envelope, recipient_private_key):
    """Checks the envelope, decrypts it and returns the inner object.

    When a check fails raise io.Reject with the code of section A.8. The
    order of the checks is in section 11.
    """
    raise NotImplementedError("open_envelope")
