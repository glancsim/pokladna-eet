"""Nezávislá kontrola: kanonizuje Body a SignedInfo pomocí lxml (exc-c14n),
porovná digest a ověří RSA podpis certifikátem z obálky.
Použití: python test/check_c14n.py test/last-envelope.xml
"""
import base64
import hashlib
import sys

from lxml import etree
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding

NS = {
    "soapenv": "http://schemas.xmlsoap.org/soap/envelope/",
    "ds": "http://www.w3.org/2000/09/xmldsig#",
    "wsse": "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd",
}

doc = etree.parse(sys.argv[1])
body = doc.find("soapenv:Body", NS)
si = doc.find(".//ds:SignedInfo", NS)

c_body = etree.tostring(body, method="c14n", exclusive=True, with_comments=False)
digest = base64.b64encode(hashlib.sha256(c_body).digest()).decode()
stated = doc.find(".//ds:DigestValue", NS).text
print("digest  :", "OK" if digest == stated else f"NESEDÍ {digest} != {stated}")

c_si = etree.tostring(si, method="c14n", exclusive=True, with_comments=False)
sig = base64.b64decode(doc.find(".//ds:SignatureValue", NS).text)
cert = x509.load_der_x509_certificate(base64.b64decode(doc.find(".//wsse:BinarySecurityToken", NS).text))
try:
    cert.public_key().verify(sig, c_si, padding.PKCS1v15(), hashes.SHA256())
    print("podpis  : OK")
except Exception as e:  # noqa: BLE001
    print("podpis  : NESEDÍ", e)
    sys.exit(1)
sys.exit(0 if digest == stated else 1)
