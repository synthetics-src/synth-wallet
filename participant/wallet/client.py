"""Local Mainnet wallet and private receipt commands, run by the recipient's own Linux user."""
import base64,hashlib,http.client,json,os,shutil,signal,stat,subprocess,sys,tempfile,time
import socket,struct
from pathlib import Path
import json as _json
from pathlib import Path as _Path
P=_json.loads(_Path(__file__).with_name('participant-network.json').read_bytes())
def require(ok):
    if not ok:raise ValueError('wallet comparison failed')
def canonical(value):return json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode()
def digest(raw):return hashlib.sha256(raw).hexdigest()
def pin(value):return isinstance(value,str) and len(value)==64 and bytes.fromhex(value).hex()==value
def private_directory(path):
    require(path.is_absolute() and '..' not in path.parts)
    for directory in (*reversed(path.parents),path):
        st=directory.lstat()
        sticky_root=directory!=path and st.st_uid==0 and st.st_mode & stat.S_ISVTX
        require(stat.S_ISDIR(st.st_mode) and st.st_uid in (0,os.geteuid())
                and (not st.st_mode & 0o022 or sticky_root))
    require(st.st_uid==os.geteuid() and not st.st_mode & 0o077)

def private_file(path):
    private_directory(path.parent)
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        st=os.fstat(fd)
        require(stat.S_ISREG(st.st_mode) and st.st_uid==os.geteuid() and st.st_nlink==1
                and not st.st_mode & 0o077)
        return os.fdopen(fd,'rb')
    except BaseException:
        os.close(fd)
        raise

def request(conn,cookie,method,args):
    try:
        with private_file(cookie) as f:
            token=f.read(4097).strip()
        require(0<len(token)<=4096)
        header={'Authorization':'Basic '+base64.b64encode(token).decode(),'Content-Type':'application/json'}
        conn.request('POST','/',canonical(dict(id=1,jsonrpc='2.0',method=method,params=args)),headers=header)
        response=conn.getresponse()
        r=json.loads(response.read(8<<20))
        require(response.status==200 and not r.get('error') and r.get('id')==1)
        return r['result']
    finally:conn.close()

def node_call(cookie,port,method,args):
    return request(http.client.HTTPConnection('127.0.0.1',port,timeout=20),cookie,method,args)

def wallet_call(directory,method,args):
    private_directory(directory)
    path=directory/'wallet-rpc.sock'
    st=path.lstat()
    require(stat.S_ISSOCK(st.st_mode) and st.st_uid==os.geteuid() and not st.st_mode & 0o077)
    conn=http.client.HTTPConnection('localhost',timeout=20)
    # The participant kits run on Linux. This connection has no TCP fallback or implicit reconnect.
    conn.auto_open=False
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as sock:
        sock.settimeout(20)
        sock.connect(str(path))
        _,uid,_=struct.unpack('3i',sock.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,struct.calcsize('3i')))
        require(uid==os.geteuid())
        conn.sock=sock
        return request(conn,directory/'.cookie',method,args)

def native(exe,where,*verbs):
    result=subprocess.run([exe,'-d='+str(where),*verbs],stdin=-3,stdout=-1,stderr=-3,timeout=60,check=True)
    return result.stdout
def create(exe,where):
    require(not (where/'wallet.db').exists())
    for verb in ('generate-encryption-identity','init-wallet-encryption','generate-mnemonic'):
        native(exe,where,verb)
def backup(exe,where,archive):
    archive.mkdir(mode=0o700)
    native(exe,where,'backup',str(archive/'wallet.db'))
    for name in ('encryption-identity.txt','wallet-recipients.json','zallet.toml'):
        with private_file(where/name) as src,(archive/name).open('xb') as f:
            os.fchmod(f.fileno(),0o600)
            shutil.copyfileobj(src,f)
            f.flush();os.fsync(f.fileno())
    for p in archive.iterdir():p.chmod(0o600)
def archive_digest(directory):
    members={}
    for name in ('wallet.db','encryption-identity.txt','wallet-recipients.json'):
        if name=='wallet-recipients.json' and not os.path.lexists(directory/name):
            continue
        with private_file(directory/name) as src:
            members[name]=hashlib.file_digest(src,'sha256').hexdigest()
    return digest(canonical(members))

def restore(archive,where,config,*,expected=None,identity=None):
    # The checkpoint comes from the owner's separately retained backup output.
    # A legacy restore instead derives enrollment from an independently retained identity.
    require((expected is None)!=(identity is None))
    where.mkdir(mode=0o700)
    names=['wallet.db','encryption-identity.txt']
    if expected is not None and os.path.lexists(archive/'wallet-recipients.json'):
        names.append('wallet-recipients.json')
    for name in names:
        with private_file(archive/name) as src,(where/name).open('xb') as f:
            os.fchmod(f.fileno(),0o600)
            shutil.copyfileobj(src,f)
            f.flush();os.fsync(f.fileno())
    if expected is not None:
        require(pin(expected) and archive_digest(where)==expected)
    else:
        require(not identity.resolve(strict=True).is_relative_to(archive.resolve(strict=True)))
        with private_file(identity) as original,private_file(where/'encryption-identity.txt') as restored:
            require(hashlib.file_digest(original,'sha256').digest()==hashlib.file_digest(restored,'sha256').digest())
    with private_file(config) as src:
        settings=src.read()
    # Only the destination's ordinary participant layout is eligible for restore.
    import tomllib
    parsed=tomllib.loads(settings.decode())
    require(parsed.get('database',{})=={} and parsed.get('keystore',{})=={})
    with (where/'zallet.toml').open('xb') as f:
        os.fchmod(f.fileno(),0o600)
        f.write(settings)
def wait(fn,limit=120):
    end=time.monotonic()+limit
    while time.monotonic()<end:
        try:
            value=fn()
            if value:return value
        except (ConnectionError,OSError,ValueError,KeyError):pass
        time.sleep(.25)
    raise TimeoutError('wallet synchronization incomplete')
def account(wallet):
    seed,=wallet('getwalletinfo',[])['mnemonic_seedfps']
    [row]=[r for r in wallet('z_listaccounts',[]) if r.get('seedfp')==seed and r.get('zip32_account_index')==0]
    require(type(row['zip32_account_index']) is int and row['zip32_account_index']==0)
    uid=row['account_uuid']
    ua=wallet('z_getaddressforaccount',[uid,['ironwood','p2pkh'],0])['address']
    receivers=wallet('z_listunifiedreceivers',[ua])
    require(set(receivers)=={'p2pkh','ironwood'})
    return uid,ua,receivers['ironwood']

def synced(wallet,node):
    h=node('getblockcount',[])
    tip=dict(height=h,blockhash=node('getblockhash',[h]))
    status=wallet('getwalletstatus',[])
    if status.get('node_tip')==tip==status.get('wallet_tip') and status.get('fully_synced_height')==h and status.get('locked') is False and status.get('sync_work_remaining') is None:
        return tip
    return None

def helper(exe,operation,packet,key=None):
    require(digest(Path(exe).read_bytes())==P['receiver_sha256'])
    buf=canonical(packet) if operation!=3 else packet
    env={'PATH':'/usr/bin:/bin','LC_ALL':'C'}
    if key is None:
        require(operation==1)
        return json.loads(subprocess.run([exe],input=bytes([operation])+buf,stdout=-1,stderr=-3,check=True,timeout=12,env=env).stdout)
    require(operation in (2,3))
    with tempfile.TemporaryDirectory() as temp:
        path=Path(temp)/'incoming'
        with path.open('xb') as file:
            file.write(key.encode('ascii'))
            os.fchmod(file.fileno(),0o400)
        with path.open('rb') as fd:
            result=subprocess.run([exe],input=bytes([operation])+buf,stdout=-1,stderr=-3,check=True,timeout=12,
                                  pass_fds=(fd.fileno(),),env=dict(env,K2_INCOMING_FD=str(fd.fileno())))
        return json.loads(result.stdout)

def open_challenge(wallet,exe,request,*,registration_id,expires,nonce):
    require(pin(registration_id) and pin(nonce) and type(expires) is int and time.time()<expires)
    context=digest(canonical(dict(schema='synth-receiver-challenge/1',membership=registration_id,nonce=nonce,expires=expires)))
    _,ua,addr=account(wallet)
    require(set(request)=={'context','box','receiver'} and request['context']==context and request['receiver']==addr)
    return helper(exe,2,request,wallet('z_exportviewingkey',[ua,True]))

def note(wallet,node,v,*,tool=None):
    uid,ua,dest=account(wallet)
    connected=lambda:any(p.get('connection_state')=='connected' for p in node('getpeerinfo',[]))
    require(connected())
    require(digest(dest.encode())==v['receiver_sha256'] and v['network']==P['network'])
    require(node('getblockhash',[0])==v['genesis'] and node('getblockchaininfo',[])['synthprofiledigest']==v['profile'])
    tip=wait(lambda:synced(wallet,node))
    height=v['height']
    require(type(height) is int and 0<height<=tip['height'] and node('getblockhash',[height])==v['block'])
    raw=node('getrawtransaction',[v['txid'],1])
    index=v['action']
    require(type(index) is int and 0<=index<len(raw['ironwood']['actions']) and type(v['amount_zat']) is int and v['amount_zat']>0
            and raw['txid']==v['txid'] and raw['blockhash']==v['block'] and raw['in_active_chain'] is True
            and digest(bytes.fromhex(raw['hex']))==v['wire_sha256'] and node('getblock',[v['block'],1])['tx'][1:].count(v['txid'])==1
            and raw['ironwood']['actions'][index]['cmx']==v['cmx'])
    rows=[r for r in wallet('z_listunspent',[1,None,False,[],tip['height']]) if (r['txid'],r['outindex'])==(v['txid'],index)]
    if rows:
        [row]=rows
        require(row['pool']=='ironwood' and row['valueZat']==v['amount_zat'] and row['address']==dest and row['account_uuid']==uid
                and row['is_watch_only'] is False and row['walletInternal'] is False and row['confirmations']==tip['height']-height+1)
    else:
        require(tool is not None)
        address=dest.encode('ascii')
        frame=len(address).to_bytes(2,'big')+address+bytes.fromhex(raw['hex'])
        opened=helper(tool,3,frame,wallet('z_exportviewingkey',[ua,True]))
        require(opened==dict(txid=v['txid'],raw_sha256=v['wire_sha256'],
                             notes=[dict(action=index,cmx=v['cmx'],amount_syn=str(v['amount_zat']))]))
    require(node('getblockhash',[height])==v['block'] and node('getblockhash',[tip['height']])==tip['blockhash'] and connected())
    return dict(v)
