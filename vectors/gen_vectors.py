import json, hashlib, base64, struct, datetime
from cryptography.hazmat.primitives.asymmetric import ed25519, ec, mldsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature
from cryptography.hazmat.primitives import hashes, serialization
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

for k in ['tier1_ssh_token','enrollment_statement','enrollment_pop_device_token','tier3_device_token','tier4_sudo_token']:
    print(k, len(out[k]['token']))
print('bound', len(bound), 'proof', len(proof), 'der', len(der))
json.dump(out, open('elide-cloud-token-vectors.json','w'), indent=2)
show={'ssh_line':ssh_line,'ssh_fp':ssh_fp,'dk':dk.kid,'sk':sk.kid,'ssh_token':ssh_token,'jkt':jkt,'x5t':x5t,
      'proof':proof,'ath':pp['ath'],'cd':cd,'client_cert':out['mtls']['client_cert_header']}
for k,v in show.items(): print('\n##',k,'\n',v)
for k in ['tier3_device_token','tier4_sudo_token','enrollment_statement']:
    t=out[k]['token'].split('.'); print('\n##',k,'\n',t[0]+'.'+(t[1] if len(t[1])<700 else t[1][:80]+'...['+str(len(t[1]))+']')+'.'+t[2][:40]+'...['+str(len(t[2]))+']')
print(json.dumps(out['tier1_ssh_token']['payload']), json.dumps(out['tier4_sudo_token']['payload'])[:200])
