import json, hashlib, hmac, base64, struct, datetime, os, sys
from cryptography.hazmat.primitives.asymmetric import ed25519, ec, mldsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography import x509
from cryptography.x509.oid import NameOID

b64u = lambda b: base64.urlsafe_b64encode(b).rstrip(b'=').decode()
b64  = lambda b: base64.b64encode(b).decode()
cj   = lambda o: json.dumps(o, separators=(',',':')).encode()
sha256 = lambda b: hashlib.sha256(b).digest()
seed = lambda label: sha256(('elide.cloud test vector: '+label).encode())
sstr = lambda b: struct.pack('>I', len(b)) + b

# ---- SSH key (Ed25519) and SSHSIG
ssh_sk = ed25519.Ed25519PrivateKey.from_private_bytes(seed('ssh key'))
ssh_pub_raw = ssh_sk.public_key().public_bytes_raw()
ssh_blob = sstr(b'ssh-ed25519') + sstr(ssh_pub_raw)
ssh_line = 'ssh-ed25519 ' + b64(ssh_blob) + ' test-vector@elide.cloud'
ssh_fp = 'SHA256:' + base64.b64encode(sha256(ssh_blob)).rstrip(b'=').decode()
def sshsig(msg, ns):
    ns=ns.encode()
    signed = b'SSHSIG' + sstr(ns) + sstr(b'') + sstr(b'sha512') + sstr(hashlib.sha512(msg).digest())
    sig = ssh_sk.sign(signed)
    return b'SSHSIG' + struct.pack('>I',1) + sstr(ssh_blob) + sstr(ns) + sstr(b'') + sstr(b'sha512') + sstr(sstr(b'ssh-ed25519')+sstr(sig))
def sshsig_verify(blob, msg, ns):
    assert blob[:6]==b'SSHSIG'; p=10
    def rd():
        nonlocal p
        n=struct.unpack('>I',blob[p:p+4])[0]; v=blob[p+4:p+4+n]; p+=4+n; return v
    pk=rd(); n2=rd(); rd(); h=rd(); sg=rd()
    assert n2==ns.encode() and h==b'sha512' and pk==ssh_blob
    raw=sg[4+11+4:]
    signed = b'SSHSIG' + sstr(n2) + sstr(b'') + sstr(b'sha512') + sstr(hashlib.sha512(msg).digest())
    ed25519.Ed25519PublicKey.from_public_bytes(pk[4+11+4:]).verify(raw, signed)

# ---- composite keys
N256 = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
def p256(label): return ec.derive_private_key(int.from_bytes(seed(label),'big') % (N256-1) + 1, ec.SECP256R1())
def ec_jwk(pub, crv='P-256', size=32):
    n=pub.public_numbers(); return {'kty':'EC','crv':crv,'x':b64u(n.x.to_bytes(size,'big')),'y':b64u(n.y.to_bytes(size,'big'))}
def ec_tp(j): return sha256(cj({'crv':j['crv'],'kty':'EC','x':j['x'],'y':j['y']}))
def akp_jwk(pub): return {'kty':'AKP','alg':'ML-DSA-87','pub':b64u(pub.public_bytes_raw())}
def akp_tp(j): return sha256(cj({'alg':j['alg'],'kty':'AKP','pub':j['pub']}))
class Comp:
    def __init__(s, label, prefix):
        s.ec=p256(label+' ec'); s.pq=mldsa.MLDSA87PrivateKey.from_seed_bytes(seed(label+' pq'))
        s.ecj=ec_jwk(s.ec.public_key()); s.pqj=akp_jwk(s.pq.public_key())
        s.kid=prefix+b64u(sha256(ec_tp(s.ecj)+akp_tp(s.pqj)))
    def sign(s, msg, ctx):
        r,sv=decode_dss_signature(s.ec.sign(msg, ec.ECDSA(hashes.SHA256())))
        return r.to_bytes(32,'big')+sv.to_bytes(32,'big')+s.pq.sign(msg, context=ctx.encode())
    def verify(s, sig, msg, ctx):
        r=int.from_bytes(sig[:32],'big'); sv=int.from_bytes(sig[32:64],'big')
        s.ec.public_key().verify(encode_dss_signature(r,sv), msg, ec.ECDSA(hashes.SHA256()))
        s.pq.public_key().verify(sig[64:], msg, context=ctx.encode())
dk=Comp('device key','dk:'); sk=Comp('sudo key','sk:')

def jws(header, payload, signer):
    si = (b64u(cj(header))+'.'+b64u(cj(payload))).encode()
    return si.decode()+'.'+b64u(signer(si))

IAT=1797019740
SUB='github:171284'; USER='sgammon'
out={'note':'Illustrative vectors generated from the specification text. Not produced by a reference implementation.',
     'ssh_public_key':ssh_line,'ssh_fingerprint':ssh_fp,
     'device_key':{'kid':dk.kid,'ec':dk.ecj,'pq':dk.pqj},'sudo_key':{'kid':sk.kid,'ec':sk.ecj,'pq':sk.pqj}}

# ---- Tier 1 SSH token
T='vnd.elide.cloud#ssh+jwt'
h={'typ':T,'alg':'SSHSIG-ED25519','kid':ssh_fp}
p={'sub':SUB,'preferred_username':USER,'aud':'https://api.elide.cloud','iat':IAT,'exp':IAT+600,'jti':seed('jti ssh').hex()[:32]}
ssh_token=jws(h,p,lambda si: sshsig(si,'jwt@elide.cloud'))
sshsig_verify(base64.urlsafe_b64decode(ssh_token.split('.')[2]+'=='), '.'.join(ssh_token.split('.')[:2]).encode(), 'jwt@elide.cloud')
out['tier1_ssh_token']={'header':h,'payload':p,'token':ssh_token}

# ---- Enrollment statement + PoP device token
T='vnd.elide.cloud#enroll+jwt'
h={'typ':T,'alg':'SSHSIG-ED25519','kid':ssh_fp}
p={'sub':SUB,'preferred_username':USER,'aud':'https://auth.elide.cloud/enroll','iat':IAT,'exp':IAT+300,'jti':seed('jti enroll').hex()[:32],
   'device':{'name':'sam-mbp','platform':'macos','hw':'secure-enclave'},
   'keys':{'dk':{'alg':'ES256+ML-DSA-87','ec':dk.ecj,'pq':dk.pqj},'sk':{'alg':'ES256+ML-DSA-87','ec':sk.ecj,'pq':sk.pqj}}}
enroll=jws(h,p,lambda si: sshsig(si,'enroll@elide.cloud'))
out['enrollment_statement']={'header':h,'payload':p,'token':enroll}
def device_token(aud, life, label, extra=None, key=dk, typ='vnd.elide.cloud+jwt'):
    h={'typ':typ,'alg':'ES256+ML-DSA-87','kid':key.kid}
    p={'sub':SUB,'aud':aud,'iat':IAT,'exp':IAT+life,'jti':seed('jti '+label).hex()[:32]}
    if extra: p.update(extra)
    t=jws(h,p,lambda si: key.sign(si,typ))
    key.verify(base64.urlsafe_b64decode(t.split('.')[2]+'=='), '.'.join(t.split('.')[:2]).encode(), typ)
    return {'header':h,'payload':p,'token':t}
out['enrollment_pop_device_token']=device_token('https://auth.elide.cloud/enroll',60,'enroll pop')
out['tier3_device_token']=device_token('https://cache.elide.cloud',60,'device')

# ---- Tier 4 sudo token, direct form
body=b'{"project":"elide-dev/elide","prefix":"ci/"}'
cd='sha-512=:'+b64(hashlib.sha512(body).digest())+':'
out['tier4_sudo_token']=device_token('https://admin.elide.cloud',60,'sudo',
    {'htm':'POST','htu':'https://admin.elide.cloud/v1/cache/purge','content_digest':cd}, key=sk, typ='vnd.elide.cloud#sudo+jwt')
out['tier4_request']={'body':body.decode(),'content_digest':cd}

# ---- Extended: DPoP
dg=p256('delegated key'); dgj=ec_jwk(dg.public_key()); jkt=b64u(ec_tp(dgj))
T='vnd.elide.cloud#ssh+jwt'
h={'typ':T,'alg':'SSHSIG-ED25519','kid':ssh_fp}
p={'sub':SUB,'preferred_username':USER,'aud':'https://api.elide.cloud','iat':IAT,'exp':IAT+86400,'jti':seed('jti bound').hex()[:32],'cnf':{'jkt':jkt}}
bound=jws(h,p,lambda si: sshsig(si,'jwt@elide.cloud'))
ph={'typ':'dpop+jwt','alg':'ES256','jwk':dgj}
pp={'jti':seed('jti dpop').hex()[:16],'htm':'GET','htu':'https://api.elide.cloud/v1/projects/elide-dev/elide','iat':IAT+10,'ath':b64u(sha256(bound.encode()))}
def es256(si):
    r,s=decode_dss_signature(dg.sign(si, ec.ECDSA(hashes.SHA256()))); return r.to_bytes(32,'big')+s.to_bytes(32,'big')
proof=jws(ph,pp,es256)
out['tier2_dpop']={'bound_ssh_token':{'header':h,'payload':p,'token':bound},'proof':{'header':ph,'payload':pp,'token':proof}}

# ---- Extended: mTLS
name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, dk.kid)])
nb=datetime.datetime(2026,12,11,0,0,0)
cert=(x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(dk.ec.public_key())
      .serial_number(1).not_valid_before(nb).not_valid_after(nb+datetime.timedelta(days=90)).sign(dk.ec, hashes.SHA256()))
der=cert.public_bytes(serialization.Encoding.DER)
x5t=b64u(sha256(der))
out['mtls']={'certificate_der_base64':b64(der),'x5t#S256':x5t,'client_cert_header':':'+b64(der)+':',
             'bound_device_token':device_token('https://cache.elide.cloud',600,'mtls device',{'cnf':{'x5t#S256':x5t}})}

# ---- Full: epy, HPKE-1 (DHKEM(P-384, HKDF-SHA384), HKDF-SHA384, AES-256-GCM) in PSK mode
# Written from RFC 9180 sections 4, 5 and 7 with only the primitives of `cryptography` (ECDH,
# HMAC, AES-GCM), not its HPKE API, so that it is independent of any HPKE library. The JOSE layer
# follows draft-ietf-jose-hpke-encrypt-22 section 5: info is empty, aad is the ASCII protected
# header segment, the encapsulated key is JWE part 2, IV and tag are empty, and the HPKE psk_id is
# the base64url-decoded `psk_id` header value.
N384 = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973
N521 = int('01' + 'FF'*32 + 'FA51868783BF2F966B7FCC0148F709A5D03BB5C9B8899C47AEBB6FB71E91386409', 16)
b64u_dec = lambda t: base64.urlsafe_b64decode(t + '=' * (-len(t) % 4))
seed384 = lambda label: hashlib.sha384(('elide.cloud test vector: '+label).encode()).digest()
class Hpke:
    """One HPKE suite with a NIST-curve DHKEM, HKDF and AES-GCM (RFC 9180)."""
    def __init__(s, curve, order, nsk, bitmask, kem_id, kdf_id, aead_id, kem_hash, kdf_hash, nk):
        s.curve, s.order, s.nsk, s.bitmask, s.nk = curve, order, nsk, bitmask, nk
        s.kem_hash, s.kdf_hash = kem_hash, kdf_hash
        s.kem_suite = b'KEM' + struct.pack('>H', kem_id)
        s.hpke_suite = b'HPKE' + struct.pack('>HHH', kem_id, kdf_id, aead_id)
    @staticmethod
    def extract(h, salt, ikm): return hmac.new(salt or bytes(h().digest_size), ikm, h).digest()
    @staticmethod
    def expand(h, prk, info, n):
        out, t, i = b'', b'', 1
        while len(out) < n:
            t = hmac.new(prk, t + info + bytes([i]), h).digest(); out += t; i += 1
        return out[:n]
    def labeled_extract(s, h, suite, salt, label, ikm): return s.extract(h, salt, b'HPKE-v1' + suite + label + ikm)
    def labeled_expand(s, h, suite, prk, label, info, n):
        return s.expand(h, prk, struct.pack('>H', n) + b'HPKE-v1' + suite + label + info, n)
    def point(s, priv):
        n = priv.public_key().public_numbers(); return b'\x04' + n.x.to_bytes(s.nsk,'big') + n.y.to_bytes(s.nsk,'big')
    def derive_key_pair(s, ikm):  # RFC 9180 section 7.1.3
        prk = s.labeled_extract(s.kem_hash, s.kem_suite, b'', b'dkp_prk', ikm)
        for counter in range(256):
            candidate = bytearray(s.labeled_expand(s.kem_hash, s.kem_suite, prk, b'candidate', bytes([counter]), s.nsk))
            candidate[0] &= s.bitmask
            sk = int.from_bytes(candidate, 'big')
            if 0 < sk < s.order: return ec.derive_private_key(sk, s.curve)
        raise ValueError('DeriveKeyPairError')
    def dh(s, priv, pub_bytes):
        pub = ec.EllipticCurvePublicKey.from_encoded_point(s.curve, pub_bytes)  # rejects off-curve points
        z = priv.exchange(ec.ECDH(), pub); assert z != bytes(len(z)); return z
    def shared_secret(s, z, kem_context):
        prk = s.labeled_extract(s.kem_hash, s.kem_suite, b'', b'eae_prk', z)
        return s.labeled_expand(s.kem_hash, s.kem_suite, prk, b'shared_secret', kem_context, s.kem_hash().digest_size)
    def key_schedule(s, mode, ss, info, psk, psk_id):
        h, suite = s.kdf_hash, s.hpke_suite
        ctx = bytes([mode]) + s.labeled_extract(h, suite, b'', b'psk_id_hash', psk_id) + s.labeled_extract(h, suite, b'', b'info_hash', info)
        secret = s.labeled_extract(h, suite, ss, b'secret', psk)
        return s.labeled_expand(h, suite, secret, b'key', ctx, s.nk), s.labeled_expand(h, suite, secret, b'base_nonce', ctx, 12)
    def seal(s, pk_r, ikm_e, info, aad, pt, psk=b'', psk_id=b''):  # SealBase / SealPSK, section 6.1
        sk_e = s.derive_key_pair(ikm_e); enc = s.point(sk_e)
        key, nonce = s.key_schedule(0x01 if psk else 0x00, s.shared_secret(s.dh(sk_e, pk_r), enc + pk_r), info, psk, psk_id)
        return enc, AESGCM(key).encrypt(nonce, pt, aad)
    def open(s, sk_r, enc, info, aad, ct, psk=b'', psk_id=b''):
        ss = s.shared_secret(s.dh(sk_r, enc), enc + s.point(sk_r))
        key, nonce = s.key_schedule(0x01 if psk else 0x00, ss, info, psk, psk_id)
        return AESGCM(key).decrypt(nonce, ct, aad)
hpke1 = Hpke(ec.SECP384R1(), N384, 48, 0xff, 0x0011, 0x0002, 0x0002, hashlib.sha384, hashlib.sha384, 32)

# Self-check of the PSK path against RFC 9180 appendix A.6.2, the closest published suite:
# DHKEM(P-521, HKDF-SHA512), HKDF-SHA512, AES-256-GCM in PSK mode.
hx = bytes.fromhex
p521 = Hpke(ec.SECP521R1(), N521, 66, 0x01, 0x0012, 0x0003, 0x0002, hashlib.sha512, hashlib.sha512, 32)
a62_skr = ec.derive_private_key(int.from_bytes(hx('011bafd9c7a52e3e71afbdab0d2f31b03d998a0dc875dd7555c63560e142bde264428de03379863b4ec6138f813fa009927dc5d15f62314c56d4e7ff2b485753eb72'),'big'), ec.SECP521R1())
a62_enc, a62_ct = p521.seal(p521.point(a62_skr),
    hx('f3ebfa9a69a924e672114fcd9e06fa9559e937f7eccce4181a2b506df53dbe514be12f094bb28e01de19dd345b4f7ede5ad7eaa6b9c3019592ec68eaae9a14732ce0'),
    hx('4f6465206f6e2061204772656369616e2055726e'), b'Count-0', hx('4265617574792069732074727574682c20747275746820626561757479'),
    hx('0247fd33b913760fa1fa51e1892d9f307fbe65eb171e8132c2af18555a738b82'), hx('456e6e796e20447572696e206172616e204d6f726961'))
assert a62_enc.hex() == ('040085eff0835cc84351f32471d32aa453cdc1f6418eaaecf1c2824210eb1d48d0768b368110fab21407c324b8bb4bec63f042cfa4d0868d19b760eb4beba1bff7'
                         '93b30036d2c614d55730bd2a40c718f9466faf4d5f8170d22b6df98dfe0c067d02b349ae4a142e0c03418f0a1479ff78a3db07ae2c2e89e5840f712c174ba2118e90fdcb')
assert a62_ct.hex() == 'de69e9d943a5d0b70be3359a19f317bd9aca4a2ebb4332a39bcdfc97d5fe62f3a77702f4822c3be531aa7843a1'

# Self-check against draft-ietf-jose-hpke-encrypt-22 appendix A.3 (HPKE-1, base mode), whose
# key and JWE come from another implementation.
a3_sk = ec.derive_private_key(int.from_bytes(b64u_dec('UzFpz5G-_kWkiCKWCWdRXFxVoz9fTY4u9I_XmfPoOI7eEf0glEARLbsx06wb1EYu'),'big'), ec.SECP384R1())
a3 = ('eyJhbGciOiJIUEtFLTEiLCJraWQiOiJLNFAtU0pIbnFVcHotcVRYbFlDQlY2SVRGdThzSF9nc3gyS0dNRWNqazlzIn0.BG5NsNBMLw2aHZgcyEGwC2D5L3NQqWp6TCVn'
      'eiNrWzK9OCuIqpZ6mxkTxf-UXtO2BiQjFLSm2GCnPItrjFEjHzTvg_aPUjZVNsSWFhgHseLC40zvBvBqhqGyRT1btnzhYw..k283DSyVnTKkfQnB0ngaY03st55x1OBqHLvn'
      'vp7VM0jA-yxgC7QgdAiyDCxfnpBgLE680KyJPJcDo0F9K50O2wZOBC5VAPUZlvkOkGucTvEfnVn6HPd1c-Btpm4eMEHOzEZ69nMQptgOtaA_XTdhiA34CX_bMaPO0MwrXu76HrM'
      'lfSXZ1C-298ZPHDOBHUx4IJROJaXMh4NKq76VLkIsdAdgguT4SXaTYBka5c1vEcLtjQh5zKtQHXHHevHO6gZmneYsg6sx-PvrXPItQe33bGwYAJ5zxhKTynoOfDa_zfZFSdWz3O'
      'X1wMa8WZMbCU1ibIjiEv0H1pOO0cs8mt7Xs5xjTqKBlW6m8EecD2H9YBqB4DVbMsckNnxkqIEM.').split('.')
a3_plaintext = hpke1.open(a3_sk, b64u_dec(a3[1]), b'', a3[0].encode(), b64u_dec(a3[3]))

srv = ec.derive_private_key(int.from_bytes(seed384('server encryption key'),'big') % (N384-1) + 1, ec.SECP384R1())
srv_jwk = dict(ec_jwk(srv.public_key(), 'P-384', 48), d=b64u(srv.private_numbers().private_value.to_bytes(48,'big')))
device_secret = seed('device secret')
psk_id = b64u(seed('psk id')[:16])
ikm_e = seed384('epy ikmE')
claims = {'repo':'elide-dev/elide','ref':'refs/heads/main','env':'prod'}
plaintext = cj(claims); plaintext += b' ' * (-len(plaintext) % 64)
jti_epy = seed('jti epy device').hex()[:32]
eh = {'typ':'vnd.elide.cloud#epy+jwt','alg':'HPKE-1','kid':'srv-enc-2026-12','psk_id':psk_id,'sub':SUB,'jti':jti_epy,'cnf':{'kid':dk.kid}}
eh_seg = b64u(cj(eh))
enc, ct = hpke1.seal(hpke1.point(srv), ikm_e, b'', eh_seg.encode(), plaintext, device_secret, b64u_dec(psk_id))
assert hpke1.open(srv, enc, b'', eh_seg.encode(), ct, device_secret, b64u_dec(psk_id)) == plaintext
epy = eh_seg + '.' + b64u(enc) + '..' + b64u(ct) + '.'
epy_token = device_token('https://cache.elide.cloud', 60, 'epy device', {'epy': epy})
assert epy_token['payload']['jti'] == jti_epy
out['epy'] = {'note':'HPKE-1 in PSK mode. ikm_e is the ephemeral key material; a real client draws it fresh from a CSPRNG for every token.',
              'server_encryption_key':dict(srv_jwk, kid='srv-enc-2026-12'),'device_secret':b64u(device_secret),'psk_id':psk_id,
              'ikm_e':b64u(ikm_e),'plaintext_claims':claims,'plaintext':plaintext.decode(),'header':eh,
              'encapsulated_key':b64u(enc),'ciphertext':b64u(ct),'epy':epy,'device_token':epy_token,
              'jose_hpke_a3_plaintext':a3_plaintext.decode()}
# The enrollment response that delivered this device secret, as exact JSON text, so a second
# implementation can test parsing `psk` and `psk_id` (section "Device secret").
out['epy']['enrollment_response'] = cj({'sub':SUB,'preferred_username':USER,'dk':dk.kid,'sk':sk.kid,
                                        'expires_at':IAT+90*86400,'psk_id':psk_id,'psk':b64u(device_secret)}).decode()

# ---- SSH tokens for every other SSH key type (table "SSH key types and their alg values").
# Built from the OpenSSH wire formats (PROTOCOL.sshsig, PROTOCOL.u2f, RFC 4253, RFC 5656,
# RFC 8332) with `cryptography` alone, independently of the Rust code.
from cryptography.hazmat.primitives.asymmetric import rsa, padding
def mpint(n):
    b = n.to_bytes((n.bit_length() + 8) // 8, 'big') if n else b''
    return sstr(b)
def sshsig_signed(msg, ns):
    return b'SSHSIG' + sstr(ns.encode()) + sstr(b'') + sstr(b'sha512') + sstr(hashlib.sha512(msg).digest())
def ec_point(priv, size):
    n = priv.public_key().public_numbers()
    return b'\x04' + n.x.to_bytes(size, 'big') + n.y.to_bytes(size, 'big')
APP = b'ssh:'
def sk_data(signed, flags, counter):
    return sha256(APP) + bytes([flags]) + struct.pack('>I', counter) + sha256(signed)
ORDERS = {'nistp256': (ec.SECP256R1(), 32, hashes.SHA256()), 'nistp384': (ec.SECP384R1(), 48, hashes.SHA384()),
          'nistp521': (ec.SECP521R1(), 66, hashes.SHA512())}
def ec_key(label, curve):
    c = ORDERS[curve][0]
    order = {'nistp256': N256,
             'nistp384': 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973,
             'nistp521': 0x01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFA51868783BF2F966B7FCC0148F709A5D03BB5C9B8899C47AEBB6FB71E91386409}[curve]
    return ec.derive_private_key(int.from_bytes(hashlib.sha512(seed(label)).digest(), 'big') % (order - 1) + 1, c)
def ssh_type_vector(alg, flags=0x01, counter=7):
    """An SSH key of the type `alg` names, and an SSH token it signs."""
    if alg.startswith('SSHSIG-ECDSA-'):
        curve = {'P256': 'nistp256', 'P384': 'nistp384', 'P521': 'nistp521'}[alg.split('-')[-1]]
        _, size, h = ORDERS[curve]; priv = ec_key('ssh key ' + curve, curve); kt = b'ecdsa-sha2-' + curve.encode()
        blob = sstr(kt) + sstr(curve.encode()) + sstr(ec_point(priv, size))
        sign = lambda signed: sstr(kt) + sstr(mpint_pair(priv, signed, h))
    elif alg == 'SSHSIG-SK-ECDSA-P256':
        priv = ec_key('ssh key sk-ecdsa', 'nistp256'); kt = b'sk-ecdsa-sha2-nistp256@openssh.com'
        blob = sstr(kt) + sstr(b'nistp256') + sstr(ec_point(priv, 32)) + sstr(APP)
        sign = lambda signed: sstr(kt) + sstr(mpint_pair(priv, sk_data(signed, flags, counter), hashes.SHA256())) + bytes([flags]) + struct.pack('>I', counter)
    elif alg == 'SSHSIG-SK-ED25519':
        priv = ed25519.Ed25519PrivateKey.from_private_bytes(seed('ssh key sk-ed25519')); kt = b'sk-ssh-ed25519@openssh.com'
        blob = sstr(kt) + sstr(priv.public_key().public_bytes_raw()) + sstr(APP)
        sign = lambda signed: sstr(kt) + sstr(priv.sign(sk_data(signed, flags, counter))) + bytes([flags]) + struct.pack('>I', counter)
    elif alg == 'SSHSIG-RSA-SHA512':
        priv = rsa_key; n = priv.public_key().public_numbers()
        blob = sstr(b'ssh-rsa') + mpint(n.e) + mpint(n.n)
        sign = lambda signed: sstr(b'rsa-sha2-512') + sstr(priv.sign(signed, padding.PKCS1v15(), hashes.SHA512()))
    fp = 'SHA256:' + base64.b64encode(sha256(blob)).rstrip(b'=').decode()
    hd = {'typ': 'vnd.elide.cloud#ssh+jwt', 'alg': alg, 'kid': fp}
    p = {'sub': SUB, 'preferred_username': USER, 'aud': 'https://api.elide.cloud', 'iat': IAT, 'exp': IAT + 600,
         'jti': seed('jti ssh ' + alg + ' ' + str(flags)).hex()[:32]}
    def sig(si):
        return b'SSHSIG' + struct.pack('>I', 1) + sstr(blob) + sstr(b'jwt@elide.cloud') + sstr(b'') + sstr(b'sha512') + sstr(sign(sshsig_signed(si, 'jwt@elide.cloud')))
    line = blob[4:4 + struct.unpack('>I', blob[:4])[0]].decode() + ' ' + b64(blob) + ' test-vector@elide.cloud'
    return {'public_key': line, 'fingerprint': fp, 'header': hd, 'payload': p, 'token': jws(hd, p, sig)}
def mpint_pair(priv, data, h):
    r, sv = decode_dss_signature(priv.sign(data, ec.ECDSA(h)))
    return mpint(r) + mpint(sv)
rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
out['ssh_key_types'] = {alg: ssh_type_vector(alg) for alg in
    ['SSHSIG-ECDSA-P256', 'SSHSIG-ECDSA-P384', 'SSHSIG-ECDSA-P521', 'SSHSIG-SK-ED25519', 'SSHSIG-SK-ECDSA-P256', 'SSHSIG-RSA-SHA512']}
# FIDO signatures without the user-presence flag (flags 0x04: user verified, not present), which
# verifiers must reject although the signature itself is valid.
out['ssh_key_types']['no_user_presence'] = {alg: ssh_type_vector(alg, flags=0x04) for alg in ['SSHSIG-SK-ED25519', 'SSHSIG-SK-ECDSA-P256']}

def ssh_type_check(v, present=True):
    """Parses a token's SSHSIG back and verifies it with `cryptography`, as a verifier would."""
    hdr, pay, sgn = v['token'].split('.')
    blob = base64.urlsafe_b64decode(sgn + '=' * (-len(sgn) % 4)); pos = 10
    def rd(b, p):
        n = struct.unpack('>I', b[p:p + 4])[0]; return b[p + 4:p + 4 + n], p + 4 + n
    pk, pos = rd(blob, pos); ns, pos = rd(blob, pos); _, pos = rd(blob, pos); ha, pos = rd(blob, pos); sg, pos = rd(blob, pos)
    assert pos == len(blob) and ns == b'jwt@elide.cloud' and ha == b'sha512'
    signed = sshsig_signed((hdr + '.' + pay).encode(), 'jwt@elide.cloud')
    kt, q = rd(pk, 0); salg, r = rd(sg, 0); raw, r = rd(sg, r)
    if kt.startswith(b'sk-'):
        flags, counter = sg[r], struct.unpack('>I', sg[r + 1:r + 5])[0]; assert r + 5 == len(sg)
        assert bool(flags & 1) == present
        signed = sk_data(signed, flags, counter)
    else:
        assert r == len(sg)
    if kt in (b'sk-ssh-ed25519@openssh.com',):
        key, q = rd(pk, q); ed25519.Ed25519PublicKey.from_public_bytes(key).verify(raw, signed)
    elif kt == b'ssh-rsa':
        e, q = rd(pk, q); n, q = rd(pk, q)
        rsa.RSAPublicNumbers(int.from_bytes(e, 'big'), int.from_bytes(n, 'big')).public_key().verify(raw, signed, padding.PKCS1v15(), hashes.SHA512())
    else:
        curve, q = rd(pk, q); point, q = rd(pk, q); c, _, h = ORDERS[curve.decode()]
        if kt.startswith(b'sk-'): h = hashes.SHA256()
        rr, t = rd(raw, 0); ss, t = rd(raw, t)
        der = encode_dss_signature(int.from_bytes(rr, 'big'), int.from_bytes(ss, 'big'))
        ec.EllipticCurvePublicKey.from_encoded_point(c, point).verify(der, signed, ec.ECDSA(h))

# ---- Full: server key publication. The signed key set is a JWS in General JSON Serialization
# (RFC 7515 section 7.2.1) over a JWK Set plus `iat` and `exp`, with one ES384 and one ML-DSA-87
# signature by offline root keys. Each root signature's protected header is exactly `typ`, `alg`
# and `kid`, `kid` is the root key's RFC 7638 thumbprint, and the ML-DSA context is the `typ`.
def p384(label): return ec.derive_private_key(int.from_bytes(seed384(label),'big') % (N384-1) + 1, ec.SECP384R1())
def es384_sign(priv, msg):
    r, s_ = decode_dss_signature(priv.sign(msg, ec.ECDSA(hashes.SHA384()))); return r.to_bytes(48,'big') + s_.to_bytes(48,'big')
def es384_verify(pub, sig, msg):
    pub.verify(encode_dss_signature(int.from_bytes(sig[:48],'big'), int.from_bytes(sig[48:],'big')), msg, ec.ECDSA(hashes.SHA384()))
KS_TYP = 'vnd.elide.cloud#jwks+json'
root_ec = p384('root es384 key'); root_pq = mldsa.MLDSA87PrivateKey.from_seed_bytes(seed('root ml-dsa-87 key'))
root_ecj = ec_jwk(root_ec.public_key(), 'P-384', 48); root_pqj = akp_jwk(root_pq.public_key())
iss_ec = p384('issuer signing key ec'); iss_pq = mldsa.MLDSA87PrivateKey.from_seed_bytes(seed('issuer signing key pq'))
ISS_KID, COMPOSITE384 = 'srv-sig-2026-12', 'ES384+ML-DSA-87'
# The signing key's halves share a kid: the EC half carries no alg, as a device key's EC half does,
# and the AKP half is the registered ML-DSA-87 (RFC 9964 section 3).
ks_payload = {'keys': [dict(ec_jwk(iss_ec.public_key(), 'P-384', 48), kid=ISS_KID, use='sig'),
                       {'kty':'AKP','alg':'ML-DSA-87','pub':b64u(iss_pq.public_key().public_bytes_raw()),'kid':ISS_KID,'use':'sig'},
                       dict(ec_jwk(srv.public_key(), 'P-384', 48), kid='srv-enc-2026-12', use='enc', alg='HPKE-1')],
              'iat': IAT - 3600, 'exp': IAT - 3600 + 7 * 86400}
ks_seg = b64u(cj(ks_payload))
ks_sigs = []
for alg, kid, sign in [('ES384', b64u(ec_tp(root_ecj)), lambda si: es384_sign(root_ec, si)),
                       # The JOSE ML-DSA-87 algorithm: the empty context string (RFC 9964 section 5).
                       ('ML-DSA-87', b64u(akp_tp(root_pqj)), lambda si: root_pq.sign(si))]:
    prot = b64u(cj({'typ':KS_TYP,'alg':alg,'kid':kid}))
    ks_sigs.append({'protected':prot,'signature':b64u(sign((prot + '.' + ks_seg).encode()))})
signed_key_set = cj({'payload':ks_seg,'signatures':ks_sigs}).decode()
def key_set_check(text):
    d = json.loads(text); assert list(d) == ['payload','signatures'] and len(d['signatures']) == 2
    for sig, verify in zip(d['signatures'], [lambda s_, m: es384_verify(root_ec.public_key(), s_, m),
                                             lambda s_, m: root_pq.public_key().verify(s_, m)]):
        verify(b64u_dec(sig['signature']), (sig['protected'] + '.' + d['payload']).encode())
    assert json.loads(b64u_dec(d['payload'])) == ks_payload
cert_uri = b'https://elide.cloud/spec/signed-jwks/v1'
out['server_key_set'] = {'note':'Root keys and issuer keys from fixed public seeds: test keys only, never to be trusted.',
                         'root_keys':{'es384':root_ecj,'ml_dsa_87':root_pqj},
                         'root_kids':{'es384':b64u(ec_tp(root_ecj)),'ml_dsa_87':b64u(akp_tp(root_pqj))},
                         'payload':ks_payload,'signed_key_set':signed_key_set,
                         'cert_rdata_base64':b64(struct.pack('>HHB', 253, 0, 0) + cert_uri + b'\0' + signed_key_set.encode()),
                         # The private halves, so tests can sign other key sets and access tokens.
                         'private_keys':{'root_es384_d':b64u(root_ec.private_numbers().private_value.to_bytes(48,'big')),
                                         'root_ml_dsa_87_seed':b64u(seed('root ml-dsa-87 key')),
                                         'issuer_es384_d':b64u(iss_ec.private_numbers().private_value.to_bytes(48,'big')),
                                         'issuer_ml_dsa_87_seed':b64u(seed('issuer signing key pq'))}}

# ---- Full: token exchange. The sudo token in its exchange form, the access token signed by the
# issuer key above, and the privileged request with its HTTP message signature (RFC 9421), whose
# signature base is written out here from RFC 9421 section 2.5 independently of the Rust code.
SCOPE = 'admin:cache.purge'
RESOURCE = 'https://admin.elide.cloud'
xsudo = device_token('https://auth.elide.cloud/token', 60, 'exchange sudo', {'scope':SCOPE,'resource':RESOURCE}, key=sk, typ='vnd.elide.cloud#sudo+jwt')
AT_TYP = 'at+jwt'
ah = {'typ':AT_TYP,'alg':COMPOSITE384,'kid':ISS_KID}
ap = {'iss':'https://auth.elide.cloud','sub':SUB,'preferred_username':USER,'aud':RESOURCE,'client_id':dk.kid,
      'iat':IAT+5,'exp':IAT+65,'jti':seed('jti access').hex()[:32],'scope':SCOPE,'cnf':{'kid':dk.kid}}
def issuer_sign(si): return es384_sign(iss_ec, si) + iss_pq.sign(si, context=AT_TYP.encode())
access = jws(ah, ap, issuer_sign)
at_si, at_sig = '.'.join(access.split('.')[:2]).encode(), b64u_dec(access.split('.')[2])
es384_verify(iss_ec.public_key(), at_sig[:96], at_si); iss_pq.public_key().verify(at_sig[96:], at_si, context=AT_TYP.encode())
HTTPSIG = 'vnd.elide.cloud#httpsig'
xr_uri, xr_created = 'https://admin.elide.cloud/v1/cache/purge', IAT + 10
xr_params = ('("@method" "@target-uri" "authorization" "content-digest")'
             ';created=%d;keyid="%s";tag="vnd.elide.cloud"' % (xr_created, dk.kid))
xr_base = ('"@method": POST\n'
           '"@target-uri": ' + xr_uri + '\n'
           '"authorization": Bearer ' + access + '\n'
           '"content-digest": ' + cd + '\n'
           '"@signature-params": ' + xr_params)
def dk_sign_httpsig(msg):
    r, s_ = decode_dss_signature(dk.ec.sign(msg, ec.ECDSA(hashes.SHA256())))
    return r.to_bytes(32,'big') + s_.to_bytes(32,'big') + dk.pq.sign(msg, context=HTTPSIG.encode())
xr_sig = dk_sign_httpsig(xr_base.encode())
dk.verify(xr_sig, xr_base.encode(), HTTPSIG)
out['token_exchange'] = {'exchange_sudo_token':xsudo,
                         'access_token':{'header':ah,'payload':ap,'token':access},
                         'request':{'method':'POST','target_uri':xr_uri,'body':body.decode(),'content_digest':cd,
                                    'authorization':'Bearer ' + access,
                                    'signature_input':'sig1=' + xr_params,
                                    'signature':'sig1=:' + b64(xr_sig) + ':',
                                    'signature_base':xr_base}}

# The ECDSA and ML-DSA signatures above are randomized, so every vector already in the committed
# file is kept byte for byte and only missing ones are added. KERIS_REGENERATE=1 regenerates
# them all; KERIS_REGENERATE=name[,name...] regenerates only the named top-level vectors, and
# name/member regenerates one member of a top-level vector and keeps the rest of it.
VECTORS = 'elide-cloud-token-vectors.json'
regenerate = os.environ.get('KERIS_REGENERATE', '')
if regenerate != '1' and os.path.exists(VECTORS):
    names = set(filter(None, regenerate.split(',')))
    fresh = {n for n in names if '/' not in n}
    members = [n.split('/', 1) for n in names if '/' in n]
    assert fresh <= set(out), fresh - set(out)
    assert all(k in out and m in out[k] for k, m in members), members
    committed = json.load(open(VECTORS))
    for k, m in members:
        if k in committed:
            committed[k] = {**committed[k], m: out[k][m]}
    # The epy ciphertext is deterministic: a kept vector must still be what this script computes.
    assert 'epy' in fresh or 'epy' not in committed or committed['epy']['epy'] == out['epy']['epy']
    for k, v in committed.items():
        if k in out and k not in fresh: out[k] = v
ssh_token, enroll = out['tier1_ssh_token']['token'], out['enrollment_statement']['token']
for alg, v in out['ssh_key_types'].items():
    if alg == 'no_user_presence':
        for w in v.values(): ssh_type_check(w, present=False)
    else:
        ssh_type_check(v)
bound, proof = out['tier2_dpop']['bound_ssh_token']['token'], out['tier2_dpop']['proof']['token']
key_set_check(out['server_key_set']['signed_key_set'])
xr = out['token_exchange']['request']
assert xr['signature_base'].startswith('"@method": POST\n') and xr['authorization'] == 'Bearer ' + out['token_exchange']['access_token']['token']
dk.verify(base64.b64decode(xr['signature'][len('sig1=:'):-1]), xr['signature_base'].encode(), HTTPSIG)

for k in ['tier1_ssh_token','enrollment_statement','enrollment_pop_device_token','tier3_device_token','tier4_sudo_token']:
    print(k, len(out[k]['token']))
print('bound', len(bound), 'proof', len(proof), 'der', len(der), 'epy', len(epy), 'epy token', len(out['epy']['device_token']['token']))
json.dump(out, open(VECTORS,'w'), indent=2)
show={'ssh_line':ssh_line,'ssh_fp':ssh_fp,'dk':dk.kid,'sk':sk.kid,'ssh_token':ssh_token,'jkt':jkt,'x5t':x5t,
      'proof':proof,'ath':out['tier2_dpop']['proof']['payload']['ath'],'cd':cd,'client_cert':out['mtls']['client_cert_header']}
for k,v in show.items(): print('\n##',k,'\n',v)
for k in ['tier3_device_token','tier4_sudo_token','enrollment_statement']:
    t=out[k]['token'].split('.'); print('\n##',k,'\n',t[0]+'.'+(t[1] if len(t[1])<700 else t[1][:80]+'...['+str(len(t[1]))+']')+'.'+t[2][:40]+'...['+str(len(t[2]))+']')
print(json.dumps(out['tier1_ssh_token']['payload']), json.dumps(out['tier4_sudo_token']['payload'])[:200])
