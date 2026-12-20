use super::*;
use std::os::unix::fs::PermissionsExt;

struct Release(common::Scratch);

impl Drop for Release {
    fn drop(&mut self) {
        for dir in ["public", "private"] {
            let _ = fs::set_permissions(self.0.path().join(dir), fs::Permissions::from_mode(0o700));
        }
    }
}

fn request(server: &Server, method: &str, headers: &str) -> Result<(String, Vec<u8>)> {
    let mut socket = TcpStream::connect(server.address)?;
    socket.set_read_timeout(Some(Duration::from_secs(3)))?;
    write!(
        socket,
        "{method} /release/app.txt HTTP/1.1\r\nHost: one.test\r\nConnection: close\r\n{headers}\r\n"
    )?;
    let mut out = Vec::new();
    socket.read_to_end(&mut out)?;
    let end = out
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("no response")?;
    let body = out.split_off(end + 4);
    Ok((String::from_utf8(out)?, body))
}

#[test]
fn private_variants_are_negotiated_before_conditions_and_ranges_and_fail_closed_when_stale()
-> Result {
    let release = Release(common::Scratch::new()?);
    let public = release.0.path().join("public");
    let private = release.0.path().join("private");
    let input = "hello encoded world\n".repeat(120);
    let original = release.0.write("public/app.txt", &input)?;
    fs::set_permissions(&original, fs::Permissions::from_mode(0o444))?;
    let other = release
        .0
        .write("public/style.css", "body { color: black }")?;
    fs::set_permissions(&other, fs::Permissions::from_mode(0o444))?;
    fs::set_permissions(&public, fs::Permissions::from_mode(0o555))?;
    assert!(
        Command::new("python3")
            .arg("scripts/build_asset_manifest.py")
            .arg("--root")
            .arg(&public)
            .arg("--output")
            .arg(&private)
            .arg("app.txt")
            .arg("style.css")
            .status()?
            .success()
    );
    let manifest = private.join("manifest.json");
    let mut data: serde_json::Value = serde_json::from_slice(&fs::read(&manifest)?)?;
    let digest = data["entries"][0]["gzip"]["sha256"]
        .as_str()
        .ok_or("digest")?;
    let variant = private.join(format!("{digest}.gzip"));
    let encoded = fs::read(&variant)?;
    let replace_manifest = |data: &serde_json::Value| -> Result {
        fs::set_permissions(&manifest, fs::Permissions::from_mode(0o600))?;
        fs::write(&manifest, serde_json::to_vec(data)?)?;
        fs::set_permissions(&manifest, fs::Permissions::from_mode(0o400))?;
        Ok(())
    };
    // A valid index need not arrive in lookup order.
    data["entries"].as_array_mut().ok_or("entries")?.reverse();
    replace_manifest(&data)?;
    let server = Server::configured(false, "", "127.0.0.1:0", false, |text| {
        text.replacen("    route / {", &format!(
            "    route /release/ {{\n        static {public:?} {{\n            strip_prefix true\n            asset_manifest {manifest:?}\n            representation {{ markdown_variants true }}\n        }}\n    }}\n    route / {{"
        ), 1)
    })?;
    let (identity, body) = request(&server, "GET", "")?;
    status(&identity, 200);
    assert_eq!(body, input.as_bytes());
    assert!(header(&identity, "content-encoding").is_none());
    let (head, body) = request(&server, "GET", "Accept-Encoding: br, gzip;q=0.5\r\n")?;
    status(&head, 200);
    assert_eq!(body, encoded);
    assert_eq!(header(&head, "content-encoding"), Some("gzip"));
    assert_eq!(
        header(&head, "content-type"),
        header(&identity, "content-type")
    );
    let vary = head.to_ascii_lowercase();
    assert!(
        vary.contains("vary: accept\r\n") && vary.contains("vary: accept-encoding\r\n"),
        "{head}"
    );
    let tag = header(&head, "etag").ok_or("etag")?;
    assert!(!tag.starts_with("W/"));
    assert_ne!(Some(tag), header(&identity, "etag"));
    let (head, body) = request(&server, "HEAD", "Accept-Encoding: gzip\r\n")?;
    assert!(body.is_empty());
    assert_eq!(
        header(&head, "content-length"),
        Some(encoded.len().to_string().as_str())
    );
    let (cached, body) = request(
        &server,
        "GET",
        &format!("Accept-Encoding: gzip\r\nIf-None-Match: {tag}\r\n"),
    )?;
    status(&cached, 304);
    assert!(body.is_empty());
    assert_eq!(header(&cached, "etag"), Some(tag));
    assert!(
        cached
            .to_ascii_lowercase()
            .contains("vary: accept-encoding")
    );
    let (range, bytes) = request(
        &server,
        "GET",
        &format!("Accept-Encoding: gzip\r\nRange: bytes=2-8\r\nIf-Range: {tag}\r\n"),
    )?;
    status(&range, 206);
    assert_eq!(bytes, encoded[2..9]);
    assert_eq!(
        header(&range, "content-range"),
        Some(format!("bytes 2-8/{}", encoded.len()).as_str())
    );
    for fields in [
        "Accept-Encoding: \r\n",
        "Accept-Encoding: gzip;q=0, *;q=0.5\r\n",
        "Accept-Encoding: identity;q=1, gzip;q=0.8\r\n",
    ] {
        assert_eq!(request(&server, "GET", fields)?.1, input.as_bytes());
    }
    status(
        &request(&server, "GET", "Accept-Encoding: *;q=0\r\n")?.0,
        406,
    );
    status(
        &request(&server, "GET", "Accept-Encoding: gzip;q=2\r\n")?.0,
        400,
    );
    let mut duplicate = data.clone();
    duplicate["entries"][0] = data["entries"][1].clone();
    replace_manifest(&duplicate)?;
    assert!(!server.reload()?);
    replace_manifest(&data)?;
    assert!(server.reload()?);
    fs::set_permissions(&variant, fs::Permissions::from_mode(0o600))?;
    fs::write(&variant, vec![b'x'; encoded.len()])?;
    fs::set_permissions(&variant, fs::Permissions::from_mode(0o400))?;
    status(
        &request(&server, "GET", "Accept-Encoding: gzip\r\n")?.0,
        503,
    );
    assert!(!server.reload()?);
    assert_eq!(request(&server, "GET", "")?.1, input.as_bytes());
    fs::set_permissions(&original, fs::Permissions::from_mode(0o644))?;
    status(&request(&server, "GET", "")?.0, 503);
    Ok(())
}
