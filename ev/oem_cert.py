"""A test vehicle (OEM) certificate for TLS 1.3 to an ISO 15118-20 station:
a self-signed P-521 OEM root and a leaf under it, made at start in the EV's
own PKI directory, where Josev looks for them. Test only: no real station
trusts this root (and the harness station does not check the chain)."""

import datetime
import os
import sys

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

pki = sys.argv[1]
certs, keys = os.path.join(pki, "iso15118_2", "certs"), os.path.join(pki, "iso15118_2", "private_keys")
os.makedirs(certs, exist_ok=True)
os.makedirs(keys, exist_ok=True)
if os.path.exists(os.path.join(certs, "oemCertChain.pem")):
    sys.exit(0)

now = datetime.datetime.now(datetime.timezone.utc)
name = lambda cn: x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn),  # noqa: E731
                             x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Imatra test harness")])


def cert(subject, issuer, pub, key, ca):
    b = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer).public_key(pub)
         .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(hours=1))
         .not_valid_after(now + datetime.timedelta(days=730))
         .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True))
    usage = dict(digital_signature=not ca, content_commitment=False, key_encipherment=False,
                 data_encipherment=False, key_agreement=not ca, key_cert_sign=ca, crl_sign=ca,
                 encipher_only=False, decipher_only=False)
    return b.add_extension(x509.KeyUsage(**usage), critical=True).sign(key, hashes.SHA512())


root_key, leaf_key = ec.generate_private_key(ec.SECP521R1()), ec.generate_private_key(ec.SECP521R1())
root = cert(name("Test OEM root (not for real EVs)"), name("Test OEM root (not for real EVs)"),
            root_key.public_key(), root_key, True)
leaf = cert(name("Test vehicle"), root.subject, leaf_key.public_key(), root_key, False)
pem = lambda c: c.public_bytes(serialization.Encoding.PEM)  # noqa: E731
with open(os.path.join(certs, "oemCertChain.pem"), "wb") as f:
    f.write(pem(leaf) + pem(root))
with open(os.path.join(certs, "oemRootCACert.pem"), "wb") as f:
    f.write(pem(root))
password = os.urandom(12).hex()
with open(os.path.join(keys, "oemLeafPassword.txt"), "w") as f:
    f.write(password)
with open(os.path.join(keys, "oemLeaf.key"), "wb") as f:
    f.write(leaf_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                   serialization.BestAvailableEncryption(password.encode())))
print("test vehicle certificate (P-521) made")
