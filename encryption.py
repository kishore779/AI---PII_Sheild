from cryptography.fernet import Fernet


def generate_key() -> bytes:
    """Generate a new Fernet key."""
    return Fernet.generate_key()


def load_key(path: str) -> bytes:
    """Load a Fernet key from a file."""
    with open(path, "rb") as f:
        return f.read()


def encrypt_text(plaintext: str, key: bytes) -> str:
    """Encrypt a string and return base64 token."""
    f = Fernet(key)
    return f.encrypt(plaintext.encode()).decode()


def decrypt_text(token: str, key: bytes) -> str:
    """Decrypt a Fernet token back to plaintext."""
    f = Fernet(key)
    return f.decrypt(token.encode()).decode()
