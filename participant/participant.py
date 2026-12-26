"""Start the stock reader and wallet as an ordinary user. Private JSON input and output."""
from pathlib import Path
from contextlib import contextmanager
import ctypes,fcntl,argparse,hashlib,json,os,sqlite3,stat,sys,tempfile,tomllib
sys.path.insert(0,str(Path(__file__).resolve().parent))
from client import private_file,account,archive_digest,backup,node_call,wallet_call,canonical,create,digest,native,pin,require,restore,synced,wait
from configure_client import configure,peers_for
from wallet_cli import answer,sign_credit

KIT=Path(__file__).resolve().parent
GENESIS='686b5eec034f3d0b14adc4dd4c8215478148f9c4a0f734dab5d3e1c5355a056b'
PROFILE='81cdeaa5e69473e069e9f90afc16a9d8393d3ad2d75ab7d6999e5f3ae44dd018'
OPENING=('12bf95244a51d2f0359a93cdffcdb5cd62b3347f11249f5d7ebab7dd366a5230',
         '851552b6fb4712c812224c02e11eeb404ceadccdb877cf012f35d18a6801eca7')

def exclusive(path,data):
    with path.open('xb') as file:
        os.fchmod(file.fileno(),0o600)
        file.write(data)
        file.flush()
        os.fsync(file.fileno())
    fd=os.open(path.parent,os.O_DIRECTORY|os.O_RDONLY)
    try:os.fsync(fd)
    finally:os.close(fd)

def trusted(path):
    info=path.lstat()
    require(path.resolve(strict=True)==path and stat.S_ISREG(info.st_mode) and info.st_uid==os.getuid()
            and info.st_nlink==1 and not info.st_mode&0o077)
    return path

@contextmanager
def home_lock(path):
    fd=os.open(path,os.O_DIRECTORY|os.O_RDONLY|os.O_NOFOLLOW)
    try:
        fcntl.flock(fd,fcntl.LOCK_EX)
        yield
    finally:os.close(fd)

def sync_dir(path):
    fd=os.open(path,os.O_DIRECTORY|os.O_RDONLY|os.O_NOFOLLOW)
    try:os.fsync(fd)
    finally:os.close(fd)

def install_restored(cold,wallet):
    # Atomic directory exchange keeps the original configured directory or the complete
    # restored wallet visible even if the client loses its response. Both are private.
    files={'zallet.toml','wallet.db','encryption-identity.txt','wallet-recipients.json'}
    require({p.name for p in cold.iterdir()} in (files,files|{'.lock'}))
    require({p.name for p in wallet.iterdir()}=={'zallet.toml'})
    for path in cold.iterdir():
        with private_file(path) as f:os.fsync(f.fileno())
    sync_dir(cold);sync_dir(cold.parent);sync_dir(wallet.parent)
    exchange=ctypes.CDLL(None,use_errno=True).renameat2
    exchange.argtypes=[ctypes.c_int,ctypes.c_char_p,ctypes.c_int,ctypes.c_char_p,ctypes.c_uint]
    exchange.restype=ctypes.c_int
    if exchange(-100,os.fsencode(cold),-100,os.fsencode(wallet),2)!=0:
        raise OSError('atomic private wallet restore unavailable')
    sync_dir(wallet.parent);sync_dir(cold.parent)

class ParticipantParser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "Invalid participant arguments. Use --help for the supported options.\n")


def run():
    os.umask(0o077)
    p=ParticipantParser(allow_abbrev=False)
    p.add_argument('--home',type=Path,required=True)
    p.add_argument('command',choices=['configure','set-bootstrap','start-node','opening','create-wallet','confirm-backup','start-wallet',
                  'account','address','status','diagnostics','balance','backup','check-backup','restore','challenge','receipt'])
    p.add_argument('--archive',type=Path)
    p.add_argument('--archive-sha256')
    p.add_argument('--trusted-identity',type=Path)
    p.add_argument('--additional-recipients',type=Path)
    args=p.parse_args()
    require(os.geteuid()==os.getuid()!=0)
    home=args.home.absolute()
    node_dir,wallet_dir=home/'node',home/'wallet'
    pins=json.loads((KIT/'FILES.json').read_bytes())
    for n in ('zallet','zallet-kallima-v2','zebrad-kallima-v2','receiver-input','profile.json'):
        require((KIT/n).resolve(strict=True)==KIT/n and digest((KIT/n).read_bytes())==pins[n])
    require(pins['profile.json']==PROFILE)
    cmd=args.command
    if cmd=='configure':
        invite=json.load(sys.stdin)
        require(set(invite)=={'scope','bootstrap'} and invite['scope']['genesis']==GENESIS
                and invite['scope']['network']=='KallimaV2' and invite['scope']['profile']==PROFILE
                and pin(invite['scope']['release']))
        configure(home,invite['bootstrap'])
        exclusive(home/'scope.json',canonical(invite['scope']))
        return {'configured':True,'bootstrap_supplied':invite['bootstrap'] is not None}
    require(home.resolve(strict=True)==home and stat.S_IMODE(home.stat().st_mode)==0o700 and home.stat().st_uid==os.getuid())
    scope=json.loads(trusted(home/'scope.json').read_bytes())
    def node(m,a):return node_call(node_dir/'rpc/.cookie',51942,m,a)
    def wallet(m,a):return wallet_call(wallet_dir,m,a)
    exe=str(KIT/'zallet')
    if cmd=='set-bootstrap':
        item=json.load(sys.stdin)
        require(set(item)=={'scope','bootstrap'} and item['scope']==scope and item['bootstrap'] is not None)
        peers=peers_for(item['bootstrap'])
        cfg=trusted(node_dir/'node.toml');text=cfg.read_text()
        targets=tomllib.loads(text)['network']['initial_testnet_peers']
        if targets!=peers:
            require(targets==[] and text.count('initial_testnet_peers = []')==1)
            with tempfile.NamedTemporaryFile(dir=node_dir,delete=False) as f:
                f.write(text.replace('initial_testnet_peers = []','initial_testnet_peers = '+json.dumps(peers)).encode())
                f.flush();os.fsync(f.fileno())
            os.replace(f.name,cfg)
        return {'bootstrap_configured':True,'node_restart_required':True}
    if cmd in ('start-node','start-wallet'):
        if cmd=='start-node':
            binary=KIT/'zebrad-kallima-v2'
            argv=[str(binary),'-c',str(trusted(node_dir/'node.toml')),'start']
        else:
            binary=KIT/'zallet'
            trusted(wallet_dir/'zallet.toml')
            require(node('getblockhash',[0])==GENESIS and node('getblockchaininfo',[])['synthprofiledigest']==PROFILE)
            argv=[str(binary),'-d='+str(wallet_dir),'start']
        # Foreground supervision leaves lifecycle and terminal signals with the user.
        label = 'Node' if cmd == 'start-node' else 'Wallet'
        print(label + ' starting. Run participant status to check readiness.', flush=True)
        # Keep process and signal ownership with the caller. The native logs can
        # contain invitation endpoints, configuration and local machine details.
        error_fd = os.dup(2)
        with open(os.devnull, 'wb') as sink:
            os.dup2(sink.fileno(), 1)
            os.dup2(sink.fileno(), 2)
        try:
            os.execv(str(binary),argv)
        except OSError:
            os.write(error_fd, b'Participant service could not start.\n')
            raise SystemExit(1)
        finally:
            os.close(error_fd)
    if cmd=='create-wallet':
        with home_lock(home):
            require(not any((wallet_dir/n).exists() for n in ('wallet.db','encryption-identity.txt','backup.age')))
            create(exe,wallet_dir)
            exclusive(wallet_dir/'backup.age',native(exe,wallet_dir,'export-mnemonic'))
            return {'created':True,'encrypted_seed_backup':True}
    if cmd=='confirm-backup':
        os.execv(exe,[exe,'-d='+str(wallet_dir),'confirm-backup'])
    if cmd=='restore':
        with home_lock(home):
            if args.additional_recipients is not None:
                require(args.archive is not None and args.trusted_identity is not None and args.archive_sha256 is None)
                extra=args.additional_recipients
                require(extra.is_absolute() and not extra.resolve(strict=True).is_relative_to(args.archive.resolve(strict=True)))
            require(args.archive is not None and {p.name for p in wallet_dir.iterdir()}=={'zallet.toml'})
            with tempfile.TemporaryDirectory(dir=home) as parent:
                cold=Path(parent)/'wallet'
                restore(args.archive.absolute(),cold,wallet_dir/'zallet.toml',
                        expected=args.archive_sha256,identity=args.trusted_identity)
                # Use the new machine's freshly configured local node paths.
                if not (cold/'wallet-recipients.json').exists():
                    # Older backups contain the original identity. Re-enroll only if its independently
                    # derived recipients match the DB. Extra offline recipients need native enrollment.
                    native(exe,cold,'init-wallet-encryption',*(
                        ['--additional-recipients',str(args.additional_recipients)] if args.additional_recipients else []))
                install_restored(cold,wallet_dir)
            require(trusted(wallet_dir/'wallet.db') and trusted(wallet_dir/'encryption-identity.txt'))
            return {'restored':True}
    require(node('getblockhash',[0])==scope['genesis']==GENESIS and node('getblockchaininfo',[])['synthprofiledigest']==scope['profile']==PROFILE)
    if cmd=='opening':
        for h,sha in enumerate(OPENING,1):
            wire=(KIT/'opening'/f'H{h}.bin').read_bytes()
            require(digest(wire)==sha)
            bid=hashlib.sha256(hashlib.sha256(wire[:173]).digest()).digest()[::-1].hex()
            if node('getblockcount',[])<h:
                require(node('getblockcount',[])==h-1)
                require(node('submitblock',[wire.hex()]) is None)
                wait(lambda:node('getblockcount',[])>=h)
            require(node('getblockhash',[h])==bid)
        return {'opening_verified':2}
    if cmd=='diagnostics':
        # Only projected local service facts can reach the terminal.
        try:
            node_ready = node('getblockhash',[0]) == GENESIS
        except Exception:
            node_ready = False
        try:
            wallet_ready = isinstance(wallet('getwalletstatus',[]), dict)
        except Exception:
            wallet_ready = False
        return {'node_ready':node_ready, 'wallet_ready':wallet_ready}
    if cmd=='status':
        h=node('getblockcount',[])
        try:state=wallet('getwalletstatus',[])
        except (ConnectionError,OSError):return {'height':h,'wallet_available':False}
        return {'height':h,'wallet_available':True,'fully_scanned':state.get('fully_synced_height'),
                'synchronized':bool(synced(wallet,node))}
    if cmd=='account':
        require(node('getblockcount',[])>=2)
        seed,=wallet('getwalletinfo',[])['mnemonic_seedfps']
        rows=wallet('z_listaccounts',[])
        if not rows:
            # If the request was interrupted, inspect the original wallet before any further creation.
            exclusive(home/'account-request',b'account-zero\n')
            wait(lambda:wallet('getwalletstatus',[]).get('wallet_tip'))
            wallet('z_recoveraccounts',[[dict(name='participant',seedfp=seed,zip32_account_index=0,birthday_height=1)]])
        return {'account_zero':bool(account(wallet)[0])}
    require(synced(wallet,node))
    uid,ua,destination=account(wallet)
    if cmd=='address':return {'receiver':destination}
    if cmd=='balance':
        tip=synced(wallet,node);require(tip)
        rows=wallet('z_listunspent',[1,None,False,[],tip['height']])
        own=[n for n in rows if n['account_uuid']==uid and n['pool']=='ironwood' and not n['is_watch_only']]
        require(all(type(n['valueZat']) is int and n['valueZat']>=0 and n['confirmations']>0 for n in own)
                and len(own)==len({(n['txid'],n['outindex']) for n in own}) and node('getblockhash',[tip['height']])==tip['blockhash'])
        return {'height':tip['height'],'confirmed_unspent_zat':sum(n['valueZat'] for n in own),'notes':len(own)}
    if cmd in ('backup','check-backup'):
        require(args.archive is not None)
        archive=args.archive.absolute()
        if cmd=='backup':backup(exe,wallet_dir,archive)
        with tempfile.TemporaryDirectory(dir=home) as parent:
            cold=Path(parent)/'wallet'
            # Check the restored snapshot against the live wallet's independent identity and recipients.
            restore(archive,cold,wallet_dir/'zallet.toml',identity=wallet_dir/'encryption-identity.txt')
            legacy_digest=archive_digest(cold)
            with private_file(wallet_dir/'wallet-recipients.json') as live:
                enrollment=live.read()
            exclusive(cold/'wallet-recipients.json',enrollment)
            if os.path.lexists(archive/'wallet-recipients.json'):
                with private_file(archive/'wallet-recipients.json') as saved:
                    require(saved.read()==enrollment)
                checked_digest=archive_digest(cold)
            else:
                checked_digest=legacy_digest
            # Native export decrypts the original seed and checks its fingerprint. Its encrypted
            # output is randomized, so compare the actual seed fingerprints across the two DBs.
            require(len(native(exe,cold,'export-mnemonic'))>128)
            fingerprints=[]
            for directory in (cold,wallet_dir):
                for suffix in ('','-wal','-shm','-journal'):
                    path=directory/('wallet.db'+suffix)
                    if os.path.lexists(path):trusted(path)
                with sqlite3.connect(trusted(directory/'wallet.db').as_uri()+'?mode=ro',uri=True) as db:
                    db.execute('PRAGMA query_only=ON')
                    if directory==cold:require(db.execute('PRAGMA quick_check').fetchall()==[('ok',)])
                    [(fp,)]=db.execute('SELECT hd_seed_fingerprint FROM ext_zallet_keystore_mnemonics').fetchall()
                    require(type(fp) is bytes and len(fp)==32)
                    fingerprints.append(fp)
            require(fingerprints[0]==fingerprints[1])
        return {'database_checked':True,'seed_fingerprint_matched':True,'archive_sha256':checked_digest}
    data=json.load(sys.stdin)
    receipt_key=Path(data['receipt_key']).absolute()
    if cmd=='receipt':
        endpoints=tomllib.loads(trusted(node_dir/'node.toml').read_text())['network']['initial_testnet_peers']
        def has_route():
            return len(endpoints)==1 and any(r.get('connection_state')=='connected' and r.get('addr')==endpoints[0]
                        and r.get('inbound') is False for r in node('getpeerinfo',[]))
        require(has_route())
        return sign_credit(data['statement'],data['registration'],wallet,node,KIT/'receiver-input',receipt_key)
    require(set(data)=={'packet','request','work_proof','receipt_key'})
    return answer(data['packet'],wallet,node,KIT/'receiver-input',data['work_proof'],
                  receipt_key,data['request'],scope)

if __name__=='__main__':
    try:print(json.dumps(run(),separators=(',',':')))
    except Exception:sys.exit('participant check held')
