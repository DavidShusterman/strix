import hashlib
import os
import random
import secrets
import ssl

import jwt
import requests
from Crypto.Cipher import AES
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


def jwt_cases(token, payload, key):
    # ruleid: 8200.python.jwt-signature-verification-disabled
    a = jwt.decode(token, options={"verify_signature": False})
    # ruleid: 8200.python.jwt-signature-verification-disabled
    b = jwt.decode(token, key, verify=False)
    # ok: 8200.python.jwt-signature-verification-disabled
    c = jwt.decode(token, key, algorithms=["HS256"])
    # ok: 8200.python.jwt-signature-verification-disabled
    d = jwt.decode(token, key, algorithms=["HS256"], options={"verify_aud": False})

    # ruleid: 8200.python.jwt-none-algorithm
    e = jwt.decode(token, key, algorithms=["HS256", "none"])
    # ruleid: 8200.python.jwt-none-algorithm
    f = jwt.encode(payload, "", algorithm="none")
    # ok: 8200.python.jwt-none-algorithm
    g = jwt.decode(token, key, algorithms=["RS256"])
    # ok: 8200.python.jwt-none-algorithm
    h = jwt.encode(payload, key, algorithm="HS256")

    # ruleid: 8200.python.jwt-decode-missing-algorithms
    i = jwt.decode(token, key)
    # ruleid: 8200.python.jwt-decode-missing-algorithms
    j = jwt.decode(token, key, audience="app")
    # ok: 8200.python.jwt-decode-missing-algorithms
    k = jwt.decode(token, key, algorithms=["HS256"])
    # ok: 8200.python.jwt-decode-missing-algorithms
    l = jwt.decode(token, key, ["HS256"])
    # ok: 8200.python.jwt-decode-missing-algorithms
    m = json_decoder.decode(token)

    # ruleid: 8200.python.jwt-hardcoded-secret
    n = jwt.encode(payload, "fixture-not-a-real-signing-key", algorithm="HS256")
    # ruleid: 8200.python.jwt-hardcoded-secret
    o = jwt.decode(token, "fixture-not-a-real-signing-key", algorithms=["HS256"])
    # ok: 8200.python.jwt-hardcoded-secret
    p = jwt.encode(payload, os.environ["JWT_SECRET"], algorithm="HS256")
    # ok: 8200.python.jwt-hardcoded-secret
    q = jwt.decode(token, key, algorithms=["HS256"])


def hash_cases(password, user, file_bytes):
    # ruleid: 8200.python.weak-password-hash
    a = hashlib.md5(password.encode()).hexdigest()
    # ruleid: 8200.python.weak-password-hash
    b = hashlib.sha1((user.salt + user.password).encode("utf-8")).hexdigest()
    # ok: 8200.python.weak-password-hash
    etag = hashlib.md5(file_bytes).hexdigest()
    # ok: 8200.python.weak-password-hash
    c = hashlib.sha256(password.encode()).hexdigest()
    # ok: 8200.python.weak-password-hash
    d = hashlib.scrypt(password.encode(), salt=os.urandom(16), n=2**14, r=8, p=1)


# ruleid: 8200.python.weak-password-hash
PASSWORD_HASHERS = [
    "django.contrib.auth.hashers.MD5PasswordHasher",
    "django.contrib.auth.hashers.PBKDF2PasswordHasher",
]


def random_cases(alphabet):
    # ruleid: 8200.python.insecure-random-security-token
    reset_token = "".join(random.choice(alphabet) for _ in range(32))
    # ruleid: 8200.python.insecure-random-security-token
    otp = random.randint(100000, 999999)
    # ok: 8200.python.insecure-random-security-token
    delay = random.uniform(0.5, 1.5)
    # ok: 8200.python.insecure-random-security-token
    winner = random.choice(alphabet)
    # ok: 8200.python.insecure-random-security-token
    session_token = secrets.token_urlsafe(32)


def generate_api_key(alphabet):
    # ruleid: 8200.python.insecure-random-security-token
    return "".join(random.choices(alphabet, k=40))


def shuffle_deck(cards):
    # ok: 8200.python.insecure-random-security-token
    return random.sample(cards, len(cards))


def cipher_cases(key, data):
    # ruleid: 8200.python.cipher-ecb-mode
    c1 = AES.new(key, AES.MODE_ECB)
    # ruleid: 8200.python.cipher-ecb-mode
    c2 = Cipher(algorithms.AES(key), modes.ECB())
    # ok: 8200.python.cipher-ecb-mode
    c3 = AES.new(key, AES.MODE_GCM)
    # ok: 8200.python.cipher-ecb-mode
    c4 = Cipher(algorithms.AES(key), modes.GCM(os.urandom(12)))

    # ruleid: 8200.python.cipher-static-iv
    s1 = AES.new(key, AES.MODE_CBC, b"0000000000000000")
    # ruleid: 8200.python.cipher-static-iv
    s2 = AES.new(key, AES.MODE_CBC, iv=b"\x00" * 16)
    # ruleid: 8200.python.cipher-static-iv
    s3 = Cipher(algorithms.AES(key), modes.CBC(b"abcdefghijklmnop"))
    # ok: 8200.python.cipher-static-iv
    s4 = AES.new(key, AES.MODE_CBC, os.urandom(16))
    iv = os.urandom(16)
    # ok: 8200.python.cipher-static-iv
    s5 = Cipher(algorithms.AES(key), modes.CBC(iv))


def tls_cases(url, session):
    # ruleid: 8200.python.tls-verification-disabled
    r1 = requests.get(url, verify=False)
    # ruleid: 8200.python.tls-verification-disabled
    r2 = session.post(url, json={}, verify=False, timeout=5)
    # ruleid: 8200.python.tls-verification-disabled
    ctx = ssl._create_unverified_context()
    ctx2 = ssl.create_default_context()
    # ruleid: 8200.python.tls-verification-disabled
    ctx2.check_hostname = False
    # ruleid: 8200.python.tls-verification-disabled
    ctx2.verify_mode = ssl.CERT_NONE
    # ok: 8200.python.tls-verification-disabled
    r3 = requests.get(url, timeout=5)
    # ok: 8200.python.tls-verification-disabled
    r4 = requests.get(url, verify="/etc/ssl/private-ca.pem")
    # ok: 8200.python.tls-verification-disabled
    ctx3 = ssl.create_default_context()
    # ok: 8200.python.tls-verification-disabled
    r5 = requests.get(url, verify=True)
