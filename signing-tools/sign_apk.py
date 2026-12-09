"""Re-sign an APK with APK Signature Scheme v2 (no Android SDK needed).

usage: python3 sign_apk.py <input.apk> <output.apk> <key.pem> <cert.der> [new_index.html]

- Copies every entry of <input.apk> (drops any old v1 signature files under META-INF/).
- Optionally replaces assets/index.html with [new_index.html].
- Aligns stored (uncompressed) entries to 4 bytes, like zipalign.
- Signs with the RSA key in <key.pem> (PKCS#8 PEM) and the certificate in <cert.der>.
Needs: python3 + the 'cryptography' package.
"""
import sys, struct, zlib, hashlib, zipfile
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

src_apk, out_apk, key_pem, cert_der = sys.argv[1:5]
new_html = sys.argv[5] if len(sys.argv) > 5 else None
key = serialization.load_pem_private_key(open(key_pem, 'rb').read(), None)
cert = x509.load_der_x509_certificate(open(cert_der, 'rb').read())

zf = zipfile.ZipFile(src_apk)
raw = open(src_apk, 'rb').read()
entries = []
for zi in zf.infolist():
    if zi.filename.startswith('META-INF/') and zi.filename.split('.')[-1].upper() in ('SF', 'RSA', 'DSA', 'EC', 'MF'):
        continue
    if new_html and zi.filename == 'assets/index.html':
        data = open(new_html, 'rb').read()
        c = zlib.compressobj(9, zlib.DEFLATED, -15)
        comp = c.compress(data) + c.flush()
        entries.append(dict(name=zi.filename, method=8, crc=zlib.crc32(data) & 0xffffffff, csize=len(comp),
                            usize=len(data), data=comp, time=zi.date_time))
        continue
    h = zi.header_offset
    assert raw[h:h + 4] == b'PK\x03\x04'
    n, e = struct.unpack('<HH', raw[h + 26:h + 30])
    start = h + 30 + n + e
    entries.append(dict(name=zi.filename, method=zi.compress_type, crc=zi.CRC, csize=zi.compress_size,
                        usize=zi.file_size, data=raw[start:start + zi.compress_size], time=zi.date_time))

def dos(t):
    y, mo, d, hh, mm, ss = t
    return ((hh << 11) | (mm << 5) | (ss // 2)), (((y - 1980) << 9) | (mo << 5) | d)

body = bytearray(); cd = bytearray()
for x in entries:
    nm = x['name'].encode()
    flag = 0 if x['name'].isascii() else 0x0800
    off = len(body)
    extra = b''
    if x['method'] == 0:
        align = 4096 if x['name'].endswith('.so') else 4
        extra = b'\x00' * ((-(off + 30 + len(nm))) % align)
    tm, dt = dos(x['time'])
    body += struct.pack('<4sHHHHHIIIHH', b'PK\x03\x04', 20, flag, x['method'], tm, dt,
                        x['crc'], x['csize'], x['usize'], len(nm), len(extra)) + nm + extra
    body += x['data']
    cd += struct.pack('<4sHHHHHHIIIHHHHHII', b'PK\x01\x02', 20, 20, flag, x['method'],
                      tm, dt, x['crc'], x['csize'], x['usize'], len(nm), 0, 0, 0, 0, 0, off) + nm
cd_off = len(body)
eocd = struct.pack('<4sHHHHIIH', b'PK\x05\x06', 0, 0, len(entries), len(entries), len(cd), cd_off, 0)

def lp(b):
    return struct.pack('<I', len(b)) + b

def top_digest(sections):
    ds = []
    for s in sections:
        for i in range(0, len(s), 1 << 20):
            ch = s[i:i + (1 << 20)]
            ds.append(hashlib.sha256(b'\xa5' + struct.pack('<I', len(ch)) + ch).digest())
    return hashlib.sha256(b'\x5a' + struct.pack('<I', len(ds)) + b''.join(ds)).digest()

ALG = 0x0103  # RSASSA-PKCS1-v1_5 with SHA-256
digest = top_digest([bytes(body), bytes(cd), eocd])
signed_data = lp(lp(struct.pack('<I', ALG) + lp(digest))) + lp(lp(cert.public_bytes(serialization.Encoding.DER))) + lp(b'')
sig = key.sign(signed_data, padding.PKCS1v15(), hashes.SHA256())
pub = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
signer = lp(signed_data) + lp(lp(struct.pack('<I', ALG) + lp(sig))) + lp(pub)
v2 = lp(lp(signer))
pair = struct.pack('<Q', 4 + len(v2)) + struct.pack('<I', 0x7109871a) + v2
size = len(pair) + 8 + 16
block = struct.pack('<Q', size) + pair + struct.pack('<Q', size) + b'APK Sig Block 42'
eocd2 = eocd[:16] + struct.pack('<I', cd_off + len(block)) + eocd[20:]
open(out_apk, 'wb').write(bytes(body) + block + bytes(cd) + eocd2)
print('signed', out_apk, 'entries', len(entries))
