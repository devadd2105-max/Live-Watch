import hashlib
import hmac


def signature(secret, when, nonce, body):
    return hmac.new(secret.encode(), f"{when}\n{nonce}\n".encode() + body, hashlib.sha256).hexdigest()
