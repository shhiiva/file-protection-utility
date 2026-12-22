"""File protection utility .
Usage:
    python protect.py encrypt <file>      -> writes <file>.enc
    python protect.py decrypt <file.enc>  -> writes <file> with ".dec" added before the extension
Requires: pip install cryptography
"""
import argparse
import base64
import hashlib
import os
import sys
from getpass import getpass
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

SALT_SIZE = 16
ITERATIONS = 600_000


def sha256_of(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def derive_key(password, salt):
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=ITERATIONS)
    return base64.urlsafe_b64encode(kdf.derive(password.encode()))


def encrypt_file(path):
    password = getpass("New password (hidden): ")
    if not password or password != getpass("Type it again: "):
        sys.exit("Passwords are empty or do not match. Nothing was written.")
    salt = os.urandom(SALT_SIZE)
    token = Fernet(derive_key(password, salt)).encrypt(Path(path).read_bytes())
    target = Path(str(path) + ".enc")
    target.write_bytes(salt + token)
    print("Encrypted:", target)


def decrypt_file(path):
    blob = Path(path).read_bytes()
    salt, token = blob[:SALT_SIZE], blob[SALT_SIZE:]
    password = getpass("Password (hidden): ")
    try:
        data = Fernet(derive_key(password, salt)).decrypt(token)
    except InvalidToken:
        sys.exit("Wrong password, or the file is damaged. Nothing was written.")
    original = Path(path)
    if original.suffix == ".enc":
        original = original.with_suffix("")
    target = original.with_name(original.stem + ".dec" + original.suffix)
    target.write_bytes(data)
    print("Decrypted:", target)


def main():
    parser = argparse.ArgumentParser(description="Encrypt or decrypt a file with a password.")
    parser.add_argument("command", choices=["encrypt", "decrypt", "hash"])
    parser.add_argument("file")
    args = parser.parse_args()
    if not Path(args.file).is_file():
        sys.exit(f"File not found: {args.file}")
    if args.command == "hash":
        print(sha256_of(args.file), args.file)
    elif args.command == "encrypt":
        encrypt_file(args.file)
    else:
        decrypt_file(args.file)


if __name__ == "__main__":
    main()
