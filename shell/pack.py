"""python3 pack.py <folder> <out.pack> <code file> <salt>: encrypts a folder for the viewer.
The code file holds 24 letters and digits, dashes are ignored. pack.json in the folder lists allowed hosts and app links."""
import sys, os, re, json, hashlib, secrets
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
src, out, kf, salt = sys.argv[1:5]
code = re.sub('[^A-Z0-9]', '', open(kf).read().upper()); assert len(code) == 24, 'code must be 24 characters'
meta = json.load(open(os.path.join(src, 'pack.json')))
files, body = {}, []; at = 0
for r, _, fs in os.walk(src):
    for f in sorted(fs):
        p = os.path.join(r, f); n = os.path.relpath(p, src)
        if n == 'pack.json': continue
        d = open(p, 'rb').read(); files[n] = [at, len(d)]; body.append(d); at += len(d)
i = json.dumps({'files': files, **meta}).encode(); iv = secrets.token_bytes(12); s = salt.encode()
key = hashlib.sha256(s + code.encode()).digest()
open(out, 'wb').write(bytes([len(s)]) + s + iv + AESGCM(key).encrypt(iv, len(i).to_bytes(4, 'big') + i + b''.join(body), None))
