//! Locally generated root/intermediate/leaf material; no external trust store.
use super::Scratch;
use std::{
    io,
    process::{Command, Stdio},
};

pub fn generate(scratch: &Scratch) -> io::Result<()> {
    let _launch = super::process_lock();
    scratch.write("ca.ext", "basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n")?;
    scratch.write("leaf.ext", "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:one.test,DNS:alias.test,DNS:two.test\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n")?;
    for args in [
        vec![
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
            "-days",
            "4",
            "-subj",
            "/CN=Fixture root",
            "-addext",
            "basicConstraints=critical,CA:TRUE,pathlen:1",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
            "-keyout",
            "root.key",
            "-out",
            "root.pem",
        ],
        vec![
            "req",
            "-new",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
            "-subj",
            "/CN=Fixture intermediate",
            "-keyout",
            "chain.key",
            "-out",
            "chain.csr",
        ],
        vec![
            "x509",
            "-req",
            "-in",
            "chain.csr",
            "-CA",
            "root.pem",
            "-CAkey",
            "root.key",
            "-set_serial",
            "2",
            "-days",
            "2",
            "-extfile",
            "ca.ext",
            "-out",
            "chain.pem",
        ],
        vec![
            "req",
            "-new",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
            "-subj",
            "/CN=one.test",
            "-keyout",
            "tls.key",
            "-out",
            "tls.csr",
        ],
        vec![
            "x509",
            "-req",
            "-in",
            "tls.csr",
            "-CA",
            "chain.pem",
            "-CAkey",
            "chain.key",
            "-set_serial",
            "3",
            "-days",
            "3",
            "-extfile",
            "leaf.ext",
            "-out",
            "tls.pem",
        ],
    ] {
        let result = Command::new("openssl")
            .args(args)
            .current_dir(scratch.path())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()?;
        if !result.success() {
            return Err(io::Error::other("TLS chain fixture generation failed"));
        }
    }
    Ok(())
}
