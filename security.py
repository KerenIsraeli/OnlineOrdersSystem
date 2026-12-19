"""The security mechanisms. This file is yours to write.

Every function below is empty. The document defines what each one must do:
the canonical form in A.2, the messages in A.3 and A.4, the parameters in A.5,
the keys in A.6. Use the cryptography library; do not implement an algorithm
yourself (section 2).

You may add functions, change signatures or split this file. The components
(employee.py, supervisor.py, purchasing.py) only need what you decide to call.
"""
import common_io as io  # noqa: F401  (io.Reject, io.b64encode, io.KEYS_DIR and the rest)
from consts import *
import json
import os


from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

SUFFIX_KEY_PUBLIC = "_public.pem"
SUFFIX_KEY_PRIVATE = "_private.pem"
PURCHASING_PUBLIC_FILE = "purchasing" + SUFFIX_KEY_PUBLIC
PURCHASING_PRIVATE_FILE = "purchasing" + SUFFIX_KEY_PRIVATE
KEY_LENGTH = 32
SEAL_BITS_LENGTH = 256
AUTH_TAG_LENGTH = 16
NONCE_LENGTH = 12

ENC_KEY = "encrypted_key"
NONCE = "nonce"
CIPHERTEXT = "ciphertext"
ENV_REQUIRED_FIELDS = {VERSION, ENC_KEY, NONCE, CIPHERTEXT, TAG}

def canonical_bytes(obj):
    """The bytes that are signed (section A.2)."""
    check_numbers(obj)

    return json.dumps(obj, sort_keys = True, separators = (COMMA, COLON), ensure_ascii = False).encode(UTF8)

def check_numbers(value):
    if isinstance(value, float):
        raise ValueError("Floating-point numbers are not allowed")

    if isinstance(value, dict):
        for key, item in value.items():
            check_numbers(item)

    elif isinstance(value, list):
        for item in value:
            check_numbers(item)


def load_public_key(role, identifier):
    """Public key of a known user, or None if the identifier is not known.

    role is "employee", "supervisor" or "purchasing". The Purchasing department
    has one key pair and no identifier, so identifier is ignored for it. Read
    section 4 and A.6 before writing this: never build a file path from an
    identifier taken from the input before you have checked it against the
    known users.
    """
    path = get_file_key(role, identifier, PURCHASING_PUBLIC_FILE, SUFFIX_KEY_PUBLIC)

    if path is None: return None

    try:
        with open(path, MODE_READ_BINARY) as key_file: return serialization.load_pem_public_key(key_file.read())
    except FileNotFoundError:
        return None

def load_private_key(role, identifier):
    """Private key of a known user, or None if the identifier is not known."""
    path = get_file_key(role, identifier, PURCHASING_PRIVATE_FILE, SUFFIX_KEY_PRIVATE)

    if path is None: return None

    try:
        with open(path, MODE_READ_BINARY) as key_file:
            return serialization.load_pem_private_key(key_file.read(), password = None)
    except FileNotFoundError:
        return None

def get_file_key(role, identifier, purchasing_file: str, suffix: str):
    if not is_legit_role(role): return None
    elif role == ROLE_PURCHASING: filename = purchasing_file
    else:
        if not isinstance(identifier, str): return None

        prefix = role + "_"

        try:
            filenames = os.listdir(io.KEYS_DIR)
        except OSError:
            return None

        known_ids = []

        for filename in filenames:
            if filename.startswith(prefix) and filename.endswith(SUFFIX_KEY_PUBLIC):
                known_id = filename[len(prefix):-len(SUFFIX_KEY_PUBLIC)]

                if known_id: known_ids.append(known_id)

        if identifier not in known_ids: return None

        filename = prefix + identifier + suffix

    return os.path.join(io.KEYS_DIR, filename)

def sign(private_key, obj):
    """RSA-PSS signature over canonical_bytes(obj), as Base64 text (A.5)."""
    signature = private_key.sign(
        canonical_bytes(obj),
        padding.PSS(mgf = padding.MGF1(hashes.SHA256()), salt_length = KEY_LENGTH),
        hashes.SHA256()
    )

    return io.b64encode(signature)


def verify(public_key, signature_b64, obj):
    """True if signature_b64 is a valid signature of obj, otherwise False.

    It must not raise on a bad signature.
    """
    try:
        signature = io.b64decode(signature_b64)

        public_key.verify(
            signature,
            canonical_bytes(obj),
            padding.PSS(mgf = padding.MGF1(hashes.SHA256()), salt_length = KEY_LENGTH),
            hashes.SHA256()
        )

        return True

    except (InvalidSignature, ValueError, TypeError, AttributeError):
        return False


def seal(inner, recipient_public_key):
    """Encrypts the inner object for one recipient and returns the envelope (A.3).

    A note on the library: AESGCM.encrypt returns the ciphertext with the
    16-byte tag attached at its end, and AESGCM.decrypt expects them joined
    the same way. In the envelope they are two separate fields.
    """
    # Create a new random AES-256 key and a new 96-bit nonce.
    aes_key = AESGCM.generate_key(bit_length = SEAL_BITS_LENGTH)
    nonce = os.urandom(NONCE_LENGTH)

    # Convert the inner object to canonical JSON bytes.
    plaintext = canonical_bytes(inner)

    # Encrypt the inner object using AES-256-GCM.
    encrypted_data = AESGCM(aes_key).encrypt(nonce, plaintext,None)

    # AESGCM returns ciphertext followed by the 16-byte authentication tag.
    ciphertext = encrypted_data[:-AUTH_TAG_LENGTH]
    tag = encrypted_data[-AUTH_TAG_LENGTH:]

    # Encrypt the AES key using the recipient's RSA public key.
    encrypted_key = recipient_public_key.encrypt(
        aes_key,
        padding.OAEP(mgf = padding.MGF1(algorithm=hashes.SHA256()), algorithm = hashes.SHA256(), label = None)
    )

    return {
        VERSION: 1,
        ENC_KEY: io.b64encode(encrypted_key),
        NONCE: io.b64encode(nonce),
        CIPHERTEXT: io.b64encode(ciphertext),
        TAG: io.b64encode(tag)
    }


def open_envelope(envelope, recipient_private_key):
    """Checks the envelope, decrypts it and returns the inner object.

    When a check fails raise io.Reject with the code of section A.8. The
    order of the checks is in section 11.
    """
    # Check the envelope structure before attempting decryption.
    if ((not isinstance(envelope, dict)) or (set(envelope.keys()) != ENV_REQUIRED_FIELDS) or
            (type(envelope[VERSION]) is not int or envelope[VERSION] != 1)):
        raise io.Reject(ERR_INV_FORMAT)

    for field in (ENC_KEY, NONCE, CIPHERTEXT, TAG):
        if not isinstance(envelope[field], str):
            raise io.Reject(ERR_INV_FORMAT)

    try:
        encrypted_key = io.b64decode(envelope[ENC_KEY])
        nonce = io.b64decode(envelope[NONCE])
        ciphertext = io.b64decode(envelope[CIPHERTEXT])
        tag = io.b64decode(envelope[TAG])

        #verify tags are the right length
        if len(nonce) != NONCE_LENGTH or len(tag) != AUTH_TAG_LENGTH:
            raise ValueError("Invalid nonce or tag length")

    except (ValueError, TypeError):
        raise io.Reject(ERR_INV_FORMAT)

    # Decrypt the AES key using the recipient's RSA private key.
    try:
        aes_key = recipient_private_key.decrypt(
            encrypted_key,
            padding.OAEP(mgf = padding.MGF1(algorithm=hashes.SHA256()), algorithm = hashes.SHA256(), label = None)
        )

        if len(aes_key) != KEY_LENGTH: raise ValueError("Invalid AES key length")

    except (ValueError, TypeError):
        raise io.Reject("DECRYPTION_FAILED")

    # Decrypt and authenticate the encrypted data.
    try:
        plaintext = AESGCM(aes_key).decrypt(
            nonce,
            ciphertext + tag,
            None
        )

    except (InvalidTag, ValueError, TypeError):
        raise io.Reject("DECRYPTION_FAILED")

    # Parse the decrypted JSON.
    try:
        inner = json.loads(plaintext.decode(UTF8))

        if not isinstance(inner, dict):
            raise ValueError("Inner message must be an object")

        canonical_bytes(inner)

    except (ValueError, UnicodeDecodeError, TypeError):
        raise io.Reject(ERR_INV_FORMAT)

    return inner

