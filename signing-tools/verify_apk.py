"""Check an APK's v2 signature and print the signing certificate's SHA-256 fingerprint.
usage: python3 verify_apk.py <file.apk>"""
import sys, struct, hashlib, zipfile
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
d = open(sys.argv[1], 'rb').read()
e = d.rfind(b'PK\x05\x06'); cd_off = struct.unpack('<I', d[e + 16:e + 20])[0]
assert d[cd_off - 16:cd_off] == b'APK Sig Block 42', 'no APK signing block'
sz = struct.unpack('<Q', d[cd_off - 24:cd_off - 16])[0]; bstart = cd_off - sz - 8
p = bstart + 8; ids = {}
while p < cd_off - 24:
    ln = struct.unpack('<Q', d[p:p + 8])[0]; ids[struct.unpack('<I', d[p + 8:p + 12])[0]] = d[p + 12:p + 8 + ln]; p += 8 + ln
def rd(b, o):
    n = struct.unpack('<I', b[o:o + 4])[0]; return b[o + 4:o + 4 + n], o + 4 + n
signer, _ = rd(rd(ids[0x7109871a], 0)[0], 0)
sd, o = rd(signer, 0); sigs, o = rd(signer, o); pub, o = rd(signer, o)
digs, q = rd(sd, 0); certs, q = rd(sd, q)
dg, _ = rd(rd(digs, 0)[0], 4)
c1, _ = rd(certs, 0); cert = x509.load_der_x509_certificate(c1)
sig, _ = rd(rd(sigs, 0)[0], 4)
cert.public_key().verify(sig, sd, padding.PKCS1v15(), hashes.SHA256())
eocd = bytearray(d[e:]); eocd[16:20] = struct.pack('<I', bstart)
ds = []
for s in [d[:bstart], d[cd_off:e], bytes(eocd)]:
    for i in range(0, len(s), 1 << 20):
        ch = s[i:i + (1 << 20)]; ds.append(hashlib.sha256(b'\xa5' + struct.pack('<I', len(ch)) + ch).digest())
assert hashlib.sha256(b'\x5a' + struct.pack('<I', len(ds)) + b''.join(ds)).digest() == dg, 'digest mismatch'
assert zipfile.ZipFile(sys.argv[1]).testzip() is None
print('OK: v2 signature valid')
print('signer:', cert.subject.rfc4514_string())
print('cert SHA-256:', hashlib.sha256(c1).hexdigest().upper())
