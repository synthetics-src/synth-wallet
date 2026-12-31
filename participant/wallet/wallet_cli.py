"""Participant-side JSON commands. The work and receipt private keys stay on this machine."""
import json,os,re,shutil,subprocess,sys,tempfile,time
from pathlib import Path
import json as _json
from pathlib import Path as _Path
P=_json.loads(_Path(__file__).with_name('participant-network.json').read_bytes())
sys.path.insert(0,str(Path(__file__).resolve().parent))
from client import account,backup,canonical,create,digest,helper,note,open_challenge,pin,require,restore,synced

def openssh():
    # The fixed distro entry is the sole executable that receives a local private-key path.
    import stat
    path=Path('/usr/bin/ssh-keygen')
    require(path.resolve(strict=True)==path and all(
        parent.stat().st_uid==0 and not parent.stat().st_mode & 0o022 for parent in path.parents))
    info=path.lstat()
    require(stat.S_ISREG(info.st_mode) and not info.st_mode & 0o022 and os.access(path,os.X_OK))
    require(info.st_uid==0)
    return str(path)

def sign(key,role,context):
    require(role=='receipt' and not key.is_symlink() and key.stat().st_uid==os.getuid()
            and not key.stat().st_mode & 0o077)
    result=subprocess.run([openssh(),'-Y','sign','-f',str(key),'-n','synth-pool-'+role],
                          input=canonical(context),capture_output=True,timeout=45,check=True)
    return result.stdout.decode('ascii')

def verify_work(public,proof,ctx):
    require(isinstance(proof,dict) and set(proof)=={'context','work_signature'}
            and canonical(proof['context'])==canonical(ctx) and isinstance(proof['work_signature'],str)
            and proof['work_signature'].isascii() and 0<len(proof['work_signature'])<=8192)
    require(re.fullmatch(r'ssh-ed25519 [A-Za-z0-9+/]{68}',public) is not None)
    with tempfile.TemporaryDirectory() as tmp:
        p=Path(tmp)
        (p/'allowed').write_text('member '+public+chr(10),encoding='ascii')
        (p/'signature').write_text(proof['work_signature'],encoding='ascii')
        proc=subprocess.run([openssh(),'-Y','verify','-I','member','-f',str(p/'allowed'),
                             '-n','synth-pool-work','-s',str(p/'signature')],input=canonical(ctx),
                            stdout=-3,stderr=-3,timeout=10)
        require(proc.returncode==0)


def enrollment():
    join=Path(__file__).resolve().parent.parent/'join'
    if str(join) not in sys.path:sys.path.insert(0,str(join))
    import enrollment_recovery
    if Path(enrollment_recovery.__file__)!=join/'enrollment_recovery.py':
        raise ValueError('Different installed enrollment reader.')
    return enrollment_recovery

def answer(packet,wallet,node,tool,proof,receipt_key,request,scope):
    deadline=packet['context']['expires']
    delegated=P.get('join_protocol')==P['name']+'-standing-join/1'
    if delegated:
        deadline=enrollment().authorize_challenge(packet,int(time.time()))
    record=packet['registration']
    ctx=packet['context']
    standing=record.get('schema')=='synth-pool-registration/2'
    require(set(packet)=={'registration','context','box'} and set(ctx)=={'schema','membership','nonce','expires'}
            and ctx['schema']=='synth-receiver-challenge/1' and digest(canonical(record))==ctx['membership']
            and (standing or record['schema']=='synth-pool-registration/1') and record['network']==P['network']
            and all(record[k]==v for k,v in scope.items())
            and record['route']=='ironwood' and record['receiver']==account(wallet)[2]
            and record['receiver_sha256']==digest(record['receiver'].encode('ascii'))
            and record['client_key_id']==digest(record['public'].encode('ascii'))
            and record['receipt_key_id']==digest(record['receipt_public'].encode('ascii'))
            and record['client_key_id']!=record['receipt_key_id']
            and record['request_sha256']==digest(canonical(request))
            and request==dict(schema=P['miner_schema']+'-worker-request/1',receiver=record['receiver'],genesis=record['genesis'],
                              public=record['public'],credential=record['client_key_id'])
            and record['genesis']==node('getblockhash',[0]) and record['profile']==node('getblockchaininfo',[])['synthprofiledigest'])
    require(type(record['not_before']) is int and type(ctx['expires']) is int
            and record['not_before']<=time.time()<ctx['expires'])
    if standing:
        require(record.get('lifecycle')=='until-withdrawn' and pin(record.get('tls_identity_sha256'))
                and 'expires' not in record)
    else:
        require(type(record['expires']) is int and (delegated or ctx['expires']<=record['expires']))
    verify_work(record['public'],proof,ctx)
    expected=receipt_key.with_name(receipt_key.name+'.pub').read_text('ascii').split()
    require(' '.join(expected[:2])==record['receipt_public'])
    require(time.time()<deadline)
    opened=open_challenge(wallet,tool,dict(box=packet['box'],receiver=record['receiver'],context=digest(canonical(ctx))),
                          registration_id=ctx['membership'],nonce=ctx['nonce'],expires=ctx['expires'])
    require(time.time()<deadline)
    return dict(context=ctx,response=opened['response'],work_signature=proof['work_signature'],
                receipt_signature=sign(receipt_key,'receipt',ctx))

def sign_credit(statement,registration,wallet,node,tool,receipt_key):
    from credit_schema import FIELDS
    require(set(statement)==FIELDS and statement['schema']=='synth-pool-credit/1'
            and statement['membership']==digest(canonical(registration)) and
            all(statement[k]==registration[k] for k in ('network','genesis','profile','release','receiver_sha256'))
            and all(pin(statement[k]) for k in ('txid','wire_sha256','cmx','block','cut','nonce'))
            and statement['awards'] and statement['awards']==sorted(set(statement['awards'])) and
            all(pin(v) for v in statement['awards']) and type(statement['batch']) is int and statement['batch']>0
            and type(statement['action']) is int and statement['action']>=0
            and type(statement['amount_zat']) is int and statement['amount_zat']>0)
    require(' '.join(receipt_key.with_name(receipt_key.name+'.pub').read_text('ascii').split()[:2])==registration['receipt_public'])
    checked=note(wallet,node,statement,tool=tool)
    return dict(statement=checked,signature=sign(receipt_key,'receipt',checked))
