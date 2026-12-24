use linuxinfosc_archive::pack_evidence;
use linuxinfosc_core::hash::sha256_hex;
use linuxinfosc_report::{ArtifactRecord, ArtifactStatus};

fn main() {
    let out = std::env::args().nth(1).unwrap();
    let evd = std::path::PathBuf::from(&out).join("evd");
    std::fs::create_dir_all(evd.join("raw/etc")).unwrap();
    std::fs::write(evd.join("raw/etc/passwd"), b"root:x:0:0:root:/root:/bin/bash\n").unwrap();
    let big: Vec<u8> = (0..5_000_000u32).map(|i| ((i / 97) % 256) as u8).collect();
    std::fs::write(evd.join("raw/big.bin"), &big).unwrap();
    let mut recs = Vec::new();
    for rel in ["raw/etc/passwd", "raw/big.bin"] {
        let mut r = ArtifactRecord::status_only("demo", ArtifactStatus::Collected, None, None);
        r.path = rel.to_string();
        r.source_path = Some(format!("/{}", rel.trim_start_matches("raw/")));
        r.sha256 = Some(sha256_hex(&std::fs::read(evd.join(rel)).unwrap()));
        r.hash_status = "computed".into();
        r.source_mtime_ns = Some(1_760_000_000 * 1_000_000_000);
        recs.push(r);
    }
    let zip_path = std::path::PathBuf::from(&out).join("Forensic_demo.zip");
    pack_evidence(&evd, &zip_path, &mut recs, "run-demo", "0.1.0", "strict", "host").unwrap();
    println!("{}", zip_path.display());
}
