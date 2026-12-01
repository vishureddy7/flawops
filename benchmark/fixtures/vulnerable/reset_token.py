import random


def make_reset_token():
    return random.getrandbits(256).to_bytes(32, "big").hex()
