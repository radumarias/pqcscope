# Comments, docstrings and string literals for the Python lexer (pqcscope fixture). Not production code.
# rsa.generate_private_key(public_exponent=65537, key_size=2048) in a comment
"""Module docstring: rsa.generate_private_key is described here.

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
"""
from cryptography.hazmat.primitives.asymmetric import rsa

HELP = "call rsa.generate_private_key yourself"
PATTERN = r'rsa.generate_private_key\(' # raw string with a "quote" inside
URL = "https://example.invalid/#rsa.generate_private_key"


class Keys:
    '''Class docstring mentioning rsa.generate_private_key.'''

    def make(self):
        """Method docstring.

        rsa.generate_private_key(...) is called below.
        """
        return rsa.generate_private_key(public_exponent=65537, key_size=2048)  # EXPECT

    def label(self, n):
        return f"key {n}: {rsa.generate_private_key(public_exponent=65537, key_size=2048)!r}"  # EXPECT f-string interpolation is code

    def escaped(self):
        return f"{{rsa.generate_private_key}} is literal text"

    def nested(self, d):
        return f"{d['rsa.generate_private_key']}"


def implicit():
    # The next logical line is a docstring-like statement over two lines.
    ("rsa.generate_private_key one"
     "rsa.generate_private_key two")
    msg = "a # is not a comment"; key = rsa.generate_private_key(65537, 2048)  # EXPECT after ; and a '#' in a string
    long = \
        rsa.generate_private_key(public_exponent=65537, key_size=4096)  # EXPECT after a line continuation
    return msg, key, long


TRIPLE = """still a string
rsa.generate_private_key("in a triple-quoted string")
"""
b'rsa.generate_private_key'
