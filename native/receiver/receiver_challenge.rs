//! Offline, zero-value Ironwood receiver-control challenge. Each command takes one JSON object.
mod kallima_recipient;
use anyhow::{Context, Result, anyhow, ensure};
use orchard::{
    Note,
    keys::IncomingViewingKey,
    note::{ExtractedNoteCommitment, NoteVersion, Nullifier, RandomSeed, Rho},
    note_encryption::{
        CompactAction, CompactNoteCiphertextBytes, IronwoodDomain, IronwoodNoteEncryption,
        NoteBytesData, NoteCiphertextBytes,
    },
    value::NoteValue,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{fs::File, io::Read, os::unix::fs::MetadataExt};
use zcash_note_encryption::{Domain, EphemeralKeyBytes, ShieldedOutput, try_note_decryption};

const TAG: &[u8] = b"SYNTH/KallimaV2/receiver-control/v1";
const INPUT_LIMIT: u64 = 8192;

fn bytes<const N: usize>(s: &str) -> Result<[u8; N]> {
    let buf = hex::decode(s)?;
    ensure!(
        buf.len() == N && hex::encode(&buf) == s,
        "invalid canonical bytes"
    );
    buf.try_into().map_err(|_| anyhow!("unexpected size"))
}
fn field<'a>(v: &'a Value, k: &str) -> Result<&'a str> {
    v.get(k)
        .and_then(Value::as_str)
        .context("missing text field")
}
fn fresh() -> Result<[u8; 32]> {
    let mut buf = [0; 32];
    File::open("/dev/urandom")?.read_exact(&mut buf)?;
    Ok(buf)
}
fn answer(context: &[u8; 32], secret: &[u8; 32]) -> String {
    let mut hash = Sha256::new();
    hash.update(TAG);
    hash.update(context);
    hash.update(secret);
    hex::encode(hash.finalize())
}
fn seal(v: &Value) -> Result<Value> {
    let address = kallima_recipient::recipient(field(v, "receiver")?)?;
    let context = bytes(field(v, "context")?)?;
    let rho = loop {
        if let Some(r) = Option::<Rho>::from(Rho::from_bytes(&fresh()?)) {
            break r;
        }
    };
    let note = loop {
        let Some(seed) = Option::<RandomSeed>::from(RandomSeed::from_bytes(fresh()?, &rho)) else {
            continue;
        };
        if let Some(n) = Option::<Note>::from(Note::from_parts(
            address,
            NoteValue::from_raw(0),
            rho,
            seed,
            NoteVersion::V3,
        )) {
            break n;
        }
    };
    let secret = fresh()?;
    let mut memo = [0u8; 512];
    let k = TAG.len();
    memo[..k].copy_from_slice(TAG);
    memo[k..k + 32].copy_from_slice(&context);
    memo[k + 32..k + 64].copy_from_slice(&secret);
    let cmx = ExtractedNoteCommitment::from(note.commitment());
    let enc = IronwoodNoteEncryption::new(None, note, memo);
    let wire = json!({"rho":hex::encode(rho.to_bytes()),"cmx":hex::encode(cmx.to_bytes()),"epk":hex::encode(IronwoodDomain::epk_bytes(enc.epk()).0),"ciphertext":hex::encode(enc.encrypt_note_plaintext().0)});
    Ok(
        json!({"box":wire,"expected_response_sha256":hex::encode(Sha256::digest(answer(&context,&secret).as_bytes()))}),
    )
}
struct Output {
    cmx: ExtractedNoteCommitment,
    epk: [u8; 32],
    cipher: NoteCiphertextBytes,
}
impl ShieldedOutput<IronwoodDomain> for Output {
    fn ephemeral_key(&self) -> EphemeralKeyBytes {
        EphemeralKeyBytes(self.epk)
    }
    fn cmstar(&self) -> &ExtractedNoteCommitment {
        &self.cmx
    }
    fn cmstar_bytes(&self) -> [u8; 32] {
        self.cmx.to_bytes()
    }
    fn enc_ciphertext(&self) -> Option<&NoteCiphertextBytes> {
        Some(&self.cipher)
    }
    fn enc_ciphertext_compact(&self) -> CompactNoteCiphertextBytes {
        NoteBytesData(
            self.cipher.0[..52]
                .try_into()
                .expect("fixed compact prefix"),
        )
    }
}
fn read_incoming_key(path: &str) -> Result<IncomingViewingKey> {
    let file = File::options().read(true).open(path)?;
    let meta = file.metadata()?;
    ensure!(
        meta.is_file() && meta.mode() & 0o077 == 0 && meta.nlink() == 1 && meta.len() <= INPUT_LIMIT,
        "private IVK file required"
    );
    let mut contents = Vec::new();
    file.take(INPUT_LIMIT + 1).read_to_end(&mut contents)?;
    ensure!(contents.len() as u64 <= INPUT_LIMIT, "oversized incoming key");
    if let Ok(raw) = <&[u8; 64]>::try_from(contents.as_slice()) {
        return Option::<IncomingViewingKey>::from(IncomingViewingKey::from_bytes(raw))
            .context("invalid raw incoming key");
    }
    let text = std::str::from_utf8(&contents).context("invalid incoming key text")?;
    let text = text.strip_suffix("\r\n").or_else(|| text.strip_suffix('\n')).unwrap_or(text);
    let key = zcash_keys::keys::UnifiedIncomingViewingKey::decode(
        &zcash_protocol::consensus::TEST_NETWORK, text,
    ).map_err(|_| anyhow!("expected a Kallima-compatible unified incoming viewing key"))?;
    key.orchard().clone().context("no Ironwood-compatible incoming viewing key")
}
fn open(v: &Value, path: &str) -> Result<Value> {
    let ivk = read_incoming_key(path)?;
    let context = bytes::<32>(field(v, "context")?)?;
    let address = kallima_recipient::recipient(field(v, "receiver")?)?;
    let wire = v.get("box").context("missing encrypted challenge")?;
    let nf = Option::<Nullifier>::from(Nullifier::from_bytes(&bytes(field(wire, "rho")?)?))
        .context("invalid rho")?;
    let out = Output {
        cmx: Option::<ExtractedNoteCommitment>::from(ExtractedNoteCommitment::from_bytes(&bytes(
            field(wire, "cmx")?,
        )?))
        .context("invalid commitment")?,
        epk: bytes(field(wire, "epk")?)?,
        cipher: NoteBytesData(bytes(field(wire, "ciphertext")?)?),
    };
    let compact = CompactAction::from_parts(
        nf,
        out.cmx,
        out.ephemeral_key(),
        out.enc_ciphertext_compact().0,
    );
    let domain = IronwoodDomain::for_compact_action(&compact);
    let (note, to, memo) = try_note_decryption(&domain, &ivk.prepare(), &out)
        .context("receiver cannot open challenge")?;
    let k = TAG.len();
    ensure!(
        note.value().inner() == 0
            && to == address
            && &memo[..k] == TAG
            && memo[k..k + 32] == context
            && memo[k + 64..].iter().all(|b| *b == 0),
        "wrong enrollment context"
    );
    Ok(json!({"response":answer(&context,&memo[k+32..k+64].try_into()?)}))
}
fn worker_notes(ivk_file: &str, receiver: &str, wire: Vec<u8>) -> Result<Value> {
    use std::io::Cursor;
    use zcash_primitives::transaction::Transaction;
    use zcash_protocol::consensus::BranchId;
    ensure!(wire.len() <= 2_000_000, "oversized payment");
    let mut cursor = Cursor::new(&wire);
    let tx = Transaction::read(&mut cursor, BranchId::Nu6_3)?;
    ensure!(cursor.position() == wire.len() as u64, "trailing transaction bytes");
    let bundle = tx.ironwood_bundle().context("expected an Ironwood payment")?;
    let ivk = read_incoming_key(ivk_file)?;
    let expected = kallima_recipient::recipient(receiver)?;
    let mut notes = Vec::new();
    for (index, _, note, to, _) in bundle.decrypt_outputs_with_keys(&[ivk]) {
        if to == expected && note.value().inner() > 0 {
            notes.push(json!({"action":index,"amount_syn":note.value().inner().to_string(),
                              "cmx":hex::encode(ExtractedNoteCommitment::from(note.commitment()).to_bytes())}));
        }
    }
    Ok(json!({"txid":tx.txid().to_string(),"raw_sha256":hex::encode(Sha256::digest(wire)),"notes":notes}))
}

// Kallima-only private front end. The sealed source supplies the existing
// recipient decoder, zero-value challenge and native note inspection.
const _: () = assert!(matches!(zcash_address::synth::ENROLLED, zcash_address::synth::PaymentNetwork::KallimaV2));
#[cfg(not(target_os = "linux"))]
compile_error!("requires the enrolled Kallima Linux graph");

fn incoming_descriptor() -> Result<String> {
    let text = std::env::var("K2_INCOMING_FD")?;
    let fd: i32 = text.parse()?;
    ensure!(fd > 2 && fd.to_string() == text, "invalid input");
    let path = format!("/proc/self/fd/{fd}");
    let m = std::fs::metadata(&path)?;
    ensure!(m.is_file() && m.nlink() == 1 && m.mode() & 0o7777 == 0o400
        && m.len() > 0 && m.len() <= INPUT_LIMIT, "invalid input");
    Ok(path)
}

fn run() -> Result<Value> {
    ensure!(std::env::args_os().count() == 1, "unexpected argument");
    let mut stream = std::io::stdin().lock();
    let mut tag = [0u8; 1];
    stream.read_exact(&mut tag)?;
    let limit = match tag[0] {
        1 | 2 => INPUT_LIMIT,
        3 => 2_001_026,
        _ => return Err(anyhow!("invalid request")),
    };
    let mut data = Vec::new();
    stream.take(limit + 1).read_to_end(&mut data)?;
    ensure!(!data.is_empty() && data.len() as u64 <= limit, "invalid frame");
    if tag[0] == 3 {
        ensure!(data.len() >= 4, "short request");
        let n = u16::from_be_bytes([data[0], data[1]]) as usize;
        ensure!((1..=1024).contains(&n) && data.len() > 2+n, "bad receiver");
        let address = std::str::from_utf8(&data[2..2+n])?;
        ensure!(address.is_ascii(), "bad address");
        return worker_notes(&incoming_descriptor()?, address, data[2+n..].to_vec());
    }
    let value: Value = serde_json::from_slice(&data)?;
    ensure!(serde_json::to_vec(&value)? == data, "noncanonical request");
    let fields = value.as_object().context("missing fields")?;
    if tag[0] == 1 {
        ensure!(std::env::var_os("K2_INCOMING_FD").is_none() && fields.len() == 2,
            "wrong challenge authority");
        seal(&value)
    } else {
        ensure!(fields.len() == 3, "wrong challenge");
        open(&value, &incoming_descriptor()?)
    }
}

fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    match run() {
        Ok(value) => println!("{value}"),
        Err(_) => std::process::exit(2),
    }
}
