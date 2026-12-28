"""Private filesystem transitions used by the ordinary participant commands."""
import ctypes
import hashlib
import json
import os
import sqlite3
import tempfile
from contextlib import contextmanager
from pathlib import Path

from client import canonical, private_file, private_directory, native, require, account, wait

class RecoveryHold(ValueError):
    pass

def sync_dir(path):
    fd=os.open(path,os.O_DIRECTORY|os.O_RDONLY|os.O_NOFOLLOW)
    try:os.fsync(fd)
    finally:os.close(fd)

def publish_directory(stage,target):
    syscall=ctypes.CDLL(None,use_errno=True).renameat2
    if syscall(-100,os.fsencode(stage),-100,os.fsencode(target),1)!=0:
        raise OSError(ctypes.get_errno(),'Could not publish the prepared directory')
    sync_dir(target.parent)

def atomic(path,data,replace=False):
    with tempfile.NamedTemporaryFile(dir=path.parent,delete=False) as f:
        tmp=Path(f.name)
        try:
            os.fchmod(f.fileno(),0o600);f.write(data);f.flush();os.fsync(f.fileno())
            if replace:os.replace(tmp,path)
            else:os.link(tmp,path)
        finally:tmp.unlink(missing_ok=True)
    sync_dir(path.parent)

def same_file(path,data):
    if os.path.lexists(path):
        with private_file(path) as f:require(f.read()==data)
    else:atomic(path,data)

def configure_home(home,scope,bootstrap,configure):
    for ancestor in (home.parent,*home.parent.parents):
        st=ancestor.lstat()
        import stat
        require(stat.S_ISDIR(st.st_mode) and st.st_uid in (0,os.geteuid()) and
                (not st.st_mode&0o022 or (st.st_uid==0 and st.st_mode&stat.S_ISVTX)))
    # Configuration paths embedded in the stage name the final installation.
    with tempfile.TemporaryDirectory(dir=home.parent) as folder:
        stage=Path(folder)/'new'
        configure(stage,bootstrap,destination=home)
        atomic(stage/'scope.json',canonical(scope))
        if not os.path.lexists(home):
            for directory in [stage/'wallet',stage/'node',stage]:
                for f in directory.iterdir():
                    if f.is_file():
                        with private_file(f) as src:os.fsync(src.fileno())
                sync_dir(directory)
            publish_directory(stage,home);return
        private_directory(home)
        marker=home/'scope.json'
        if marker.exists():same_file(marker,canonical(scope));return
        expected={'node/node.toml','wallet/zallet.toml'}
        present={p.relative_to(home).as_posix() for p in home.rglob('*')}
        require(present<=expected|{'node','wallet'})
        for name in sorted(expected):
            dest=home/name;dest.parent.mkdir(mode=0o700,exist_ok=True);private_directory(dest.parent)
            same_file(dest,(stage/name).read_bytes())
        same_file(marker,canonical(scope))

def seed_fingerprints(directory):
    db=directory/'wallet.db'
    if not os.path.lexists(db):return []
    # Inspect SQLite entries without separately opening and closing a live DB descriptor.
    for suffix in ('','-journal','-shm','-wal'):
        p=directory/('wallet.db'+suffix)
        if os.path.lexists(p):
            s=p.lstat()
            import stat
            require(stat.S_ISREG(s.st_mode) and s.st_uid==os.getuid() and s.st_nlink==1 and not s.st_mode&0o077)
    with sqlite3.connect(db.as_uri()+'?mode=ro',uri=True) as conn:
        found=conn.execute("SELECT 1 FROM sqlite_schema WHERE type='table' AND name='ext_zallet_keystore_mnemonics'").fetchone()
        if not found:return []
        return [row[0].hex() for row in conn.execute('SELECT hd_seed_fingerprint FROM ext_zallet_keystore_mnemonics LIMIT 2')]

def ensure_wallet(home,exe):
    directory=home/'wallet';private_directory(directory)
    identity=directory/'encryption-identity.txt';marker=home/'wallet-identity.json'
    if not os.path.lexists(identity):
        if any(os.path.lexists(p) for p in [directory/'wallet.db',directory/'backup.age',marker,directory/'wallet-recipients.json']):
            raise RecoveryHold('Original identity missing. Restore the original wallet before continuing.')
        native(exe,directory,'generate-encryption-identity')
    with private_file(identity) as f:same_file(marker,canonical(hashlib.file_digest(f,'sha256').hexdigest()))
    if not (directory/'wallet-recipients.json').exists():native(exe,directory,'init-wallet-encryption')
    seeds=seed_fingerprints(directory)
    if not seeds:
        require(not (directory/'backup.age').exists() and not (home/'wallet-seed.json').exists())
        native(exe,directory,'generate-mnemonic');seeds=seed_fingerprints(directory)
    require(len(seeds)==1);same_file(home/'wallet-seed.json',canonical(seeds[0]))
    encrypted=directory/'backup.age'
    if not encrypted.exists():atomic(encrypted,native(exe,directory,'export-mnemonic'))
    with private_file(encrypted) as f:require(len(f.read(129))==129)

def ensure_account(home,wallet,node):
    require(node('getblockcount',[])>=2)
    seed,=wallet('getwalletinfo',[])['mnemonic_seedfps']
    def present():
        rows=[r for r in wallet('z_listaccounts',[]) if r.get('seedfp')==seed and r.get('zip32_account_index')==0]
        require(len(rows)<=1)
        return bool(rows)
    if not present():
        wait(lambda:wallet('getwalletstatus',[]).get('wallet_tip'))
        with private_file(home/'wallet/.cookie') as f:incarnation=hashlib.file_digest(f,'sha256').hexdigest()
        path=home/'account-dispatch.json'
        previous=json.loads(path.read_bytes()) if path.exists() else None
        if previous:require(previous['seed']==seed)
        if previous and previous['daemon']==incarnation:
            raise RecoveryHold('Account request is unresolved. Restart only the wallet, then resume to reconcile account zero.')
        if (home/'account-request').exists() and not previous:
            same_file(path,canonical({'seed':seed,'daemon':incarnation}))
            raise RecoveryHold('Earlier account request found. Restart only the wallet, then resume.')
        atomic(path,canonical({'seed':seed,'daemon':incarnation}),replace=bool(previous))
        wallet('z_recoveraccounts',[[dict(name='participant',seedfp=seed,zip32_account_index=0,birthday_height=1)]])
        require(present())
    return {'account_zero':bool(account(wallet)[0])}
