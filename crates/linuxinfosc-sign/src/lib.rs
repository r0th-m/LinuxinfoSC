use std::path::{Path, PathBuf};

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use linuxinfosc_core::{CollectError, Result};

fn b64_encode(data: &[u8]) -> String {
    const ALPH: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let v = (b0 << 16) | (b1 << 8) | b2;
        out.push(ALPH[((v >> 18) & 63) as usize] as char);
        out.push(ALPH[((v >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 { ALPH[((v >> 6) & 63) as usize] as char } else { '=' });
        out.push(if chunk.len() > 2 { ALPH[(v & 63) as usize] as char } else { '=' });
    }
    out
}

fn b64_decode(s: &str) -> Result<Vec<u8>> {
    let mut clean = Vec::new();
    for b in s.bytes() {
        if !b.is_ascii_whitespace() {
            clean.push(b);
        }
    }
    if clean.len() % 4 != 0 {
        return Err(CollectError::new("SCHEMA", "SCHEMA", "invalid base64 length"));
    }
    let val = |b: u8| -> Result<u32> {
        match b {
            b'A'..=b'Z' => Ok((b - b'A') as u32),
            b'a'..=b'z' => Ok((b - b'a' + 26) as u32),
            b'0'..=b'9' => Ok((b - b'0' + 52) as u32),
            b'+' => Ok(62),
            b'/' => Ok(63),
            _ => Err(CollectError::new("SCHEMA", "SCHEMA", "invalid base64 char")),
        }
    };
    let mut out = Vec::with_capacity(clean.len() / 4 * 3);
    for ch in clean.chunks(4) {
        let pad = ch.iter().filter(|&&b| b == b'=').count();
        let v = (val(ch[0])? << 18)
            | (val(ch[1])? << 12)
            | (if ch[2] == b'=' { 0 } else { val(ch[2])? } << 6)
            | if ch[3] == b'=' { 0 } else { val(ch[3])? };
        out.push((v >> 16) as u8);
        if pad < 2 {
            out.push((v >> 8) as u8);
        }
        if pad < 1 {
            out.push(v as u8);
        }
    }
    Ok(out)
}

fn pem_wrap(label: &str, raw: &[u8]) -> String {
    let b64 = b64_encode(raw);
    let mut out = format!("-----BEGIN {label}-----\n");
    for ch in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(ch).unwrap());
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

fn pem_unwrap(text: &str, label: &str) -> Result<Vec<u8>> {
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let s = text.find(&begin).ok_or_else(|| CollectError::new("SCHEMA", "SCHEMA", format!("missing PEM header {begin}")))?;
    let body_start = s + begin.len();
    let e = text[body_start..].find(&end).ok_or_else(|| CollectError::new("SCHEMA", "SCHEMA", "missing PEM footer"))?;
    b64_decode(&text[body_start..body_start + e])
}

pub fn generate_keypair(out_prefix: &Path) -> Result<(PathBuf, PathBuf)> {
    let mut seed = [0u8; 32];
    getrandom::getrandom(&mut seed).map_err(|e| CollectError::new("UNKNOWN", "SCHEMA", format!("rng failed: {e}")))?;
    let key = SigningKey::from_bytes(&seed);
    let priv_path = PathBuf::from(format!("{}.priv.pem", out_prefix.display()));
    let pub_path = PathBuf::from(format!("{}.pub.pem", out_prefix.display()));
    std::fs::write(&priv_path, pem_wrap("ED25519 PRIVATE KEY", &seed))?;
    std::fs::write(&pub_path, pem_wrap("ED25519 PUBLIC KEY", &key.verifying_key().to_bytes()))?;
    set_mode(&priv_path, 0o600);
    set_mode(&pub_path, 0o644);
    Ok((priv_path, pub_path))
}

fn set_mode(path: &Path, mode: u32) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode));
    }
    #[cfg(not(unix))]
    {
        let _ = (path, mode);
    }
}

pub fn load_private_key(path: &Path) -> Result<SigningKey> {
    let text = std::fs::read_to_string(path)?;
    let raw = pem_unwrap(&text, "ED25519 PRIVATE KEY")?;
    let seed: [u8; 32] = raw.try_into().map_err(|_| CollectError::new("SCHEMA", "SCHEMA", "private key seed must be 32 bytes"))?;
    Ok(SigningKey::from_bytes(&seed))
}

pub fn load_public_key(path: &Path) -> Result<VerifyingKey> {
    let text = std::fs::read_to_string(path)?;
    let raw = pem_unwrap(&text, "ED25519 PUBLIC KEY")?;
    let bytes: [u8; 32] = raw.try_into().map_err(|_| CollectError::new("SCHEMA", "SCHEMA", "public key must be 32 bytes"))?;
    VerifyingKey::from_bytes(&bytes).map_err(|e| CollectError::new("SCHEMA", "SCHEMA", format!("bad pubkey: {e}")))
}

pub fn save_public_key(key: &VerifyingKey, path: &Path) -> Result<()> {
    std::fs::write(path, pem_wrap("ED25519 PUBLIC KEY", &key.to_bytes()))?;
    Ok(())
}

pub fn sign_file(priv_path: &Path, target: &Path, sig_out: &Path) -> Result<()> {
    let key = load_private_key(priv_path)?;
    let data = std::fs::read(target)?;
    let sig = key.sign(&data);
    std::fs::write(sig_out, sig.to_bytes())?;
    Ok(())
}

pub fn verify_file(pub_path: &Path, target: &Path, sig_path: &Path) -> Result<bool> {
    let pub_key = load_public_key(pub_path)?;
    verify_file_with_key(&pub_key, target, sig_path)
}

pub fn verify_file_with_key(pub_key: &VerifyingKey, target: &Path, sig_path: &Path) -> Result<bool> {
    let data = std::fs::read(target)?;
    let sig_raw = std::fs::read(sig_path)?;
    let sig_arr: [u8; 64] = sig_raw.try_into().map_err(|_| CollectError::new("SCHEMA", "SCHEMA", "signature must be 64 bytes"))?;
    let sig = Signature::from_bytes(&sig_arr);
    Ok(pub_key.verify(&data, &sig).is_ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keygen_sign_verify_and_tamper() {
        let dir = std::env::temp_dir().join(format!("lisc-sign-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let prefix = dir.join("k");
        let (priv_p, pub_p) = generate_keypair(&prefix).unwrap();
        let target = dir.join("manifest.json");
        std::fs::write(&target, b"{\"a\":1}").unwrap();
        let sig = dir.join("manifest.sig");
        sign_file(&priv_p, &target, &sig).unwrap();
        assert!(verify_file(&pub_p, &target, &sig).unwrap());
        std::fs::write(&target, b"{\"a\":2}").unwrap();
        assert!(!verify_file(&pub_p, &target, &sig).unwrap());
        let _ = std::fs::remove_dir_all(&dir);
    }
}

pub fn export_public_for_private(priv_path: &Path, pub_out: &Path) -> Result<()> {
    let key = load_private_key(priv_path)?;
    save_public_key(&key.verifying_key(), pub_out)
}
