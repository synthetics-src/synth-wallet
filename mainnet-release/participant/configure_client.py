"""Prepare one local wallet and node configuration using an independently authorized bootstrap."""
from pathlib import Path
import ipaddress,json,os,socket,sys

def peers_for(bootstrap):
    # Caller supplies one numeric [host]:port or IPv4:port from its invitation.
    peers=[]
    if bootstrap is not None:
        if bootstrap.startswith('['):
            host,port=bootstrap[1:].split(']:')
            host='['+str(ipaddress.IPv6Address(host))+']'
        else:
            host,port=bootstrap.rsplit(':',1)
            host=str(ipaddress.IPv4Address(host))
        if not port.isdecimal() or not 0<int(port)<65536 or str(int(port))!=port:
            raise ValueError('invalid bootstrap port')
        peers=[host+':'+port]
    return peers

def configure(root,bootstrap):
    peers=peers_for(bootstrap)
    root=Path(root)
    if not root.is_absolute() or root.resolve()!=root:
        raise ValueError('use a private absolute directory')
    root.mkdir(mode=0o700)
    node,wallet=root/'node',root/'wallet'
    node.mkdir(mode=0o700);wallet.mkdir(mode=0o700)
    quote=lambda v:json.dumps(str(v),ensure_ascii=True)
    node_cfg='\n'.join(['[network]','network = "SynthMainnet"','listen_addr = "127.0.0.1:53131"',
        'initial_mainnet_peers = '+json.dumps(peers),'initial_testnet_peers = []','cache_dir = false',
        '[state]','cache_dir = '+quote(node/'state'),'should_backup_non_finalized_state = false',
        '[rpc]','listen_addr = "127.0.0.1:53132"','indexer_listen_addr = "127.0.0.1:53133"',
        'cookie_dir = '+quote(node/'rpc'),'enable_cookie_auth = true','[mining]','internal_miner = false',
        '[consensus]','checkpoint_sync = true',''])
    (node/'node.toml').write_text(node_cfg)
    wallet_cfg='\n'.join(['backend = "synth-mainnet"','[builder]','[builder.limits]','[consensus]',
        'network = "main"','development_network = '+quote(node/'node.toml'),'[database]','[external]','broadcast = false',
        '[features]','as_of_version = "0.1.0-beta.4"','[features.deprecated]','[features.experimental]',
        '[indexer]','validator_address = "127.0.0.1:53132"','validator_cookie_path = '+quote(node/'rpc/.cookie'),
        '[indexer.read_state_service]','grpc_address = "127.0.0.1:53133"','zebra_state_path = '+quote(node/'state'),
        '[keystore]','[note_management]','[rpc]','bind = ["127.0.0.1:53134"]','[sync]',''])
    (wallet/'zallet.toml').write_text(wallet_cfg)

if __name__=='__main__':
    os.umask(0o077)
    try:
        if len(sys.argv)!=2:raise ValueError
        configure(sys.argv[1],json.load(sys.stdin)['bootstrap'])
    except Exception:sys.exit('configuration held')
