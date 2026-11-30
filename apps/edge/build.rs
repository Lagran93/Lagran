use std::process::Command;

fn generate_embedded_geolite2() {
    let manifest = std::path::PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").unwrap());
    let data = manifest.join("../../data/geolite2");
    let country = data.join("GeoLite2-Country.mmdb");
    let asn = data.join("GeoLite2-ASN.mmdb");
    println!("cargo:rerun-if-changed={}", country.display());
    println!("cargo:rerun-if-changed={}", asn.display());
    for path in [&country, &asn] {
        if !path.is_file() {
            panic!("embedded GeoLite2 database not found at {}", path.display());
        }
    }
    let generated = format!(
        "pub static GEOLITE2_COUNTRY: &[u8] = include_bytes!({country:?});\npub static GEOLITE2_ASN: &[u8] = include_bytes!({asn:?});\n",
        country = country,
        asn = asn,
    );
    let out =
        std::path::PathBuf::from(std::env::var_os("OUT_DIR").unwrap()).join("embedded_geolite2.rs");
    std::fs::write(out, generated).expect("cannot write embedded GeoLite2 index");
}

fn git(args: &[&str]) -> Option<String> {
    let output = Command::new("git").args(args).output().ok()?;
    if !output.status.success() {
        return None;
    }
    let value = String::from_utf8(output.stdout).ok()?.trim().to_string();
    if value.is_empty() {
        None
    } else {
        Some(value)
    }
}

/// Accept a release tag such as `v0.1.5` and return `0.1.5`. Plain branch
/// names (e.g. `main`) are ignored so local/PR builds keep Cargo's version.
fn normalize_version(raw: &str) -> Option<String> {
    let value = raw.trim().trim_start_matches('v');
    if value.is_empty() {
        return None;
    }
    let core = value.split(['+', '-']).next()?;
    let mut parts = core.split('.');
    parts.next()?.parse::<u64>().ok()?;
    parts.next()?.parse::<u64>().ok()?;
    parts.next()?.parse::<u64>().ok()?;
    Some(value.to_string())
}

fn main() {
    // A commit changes .git/index and the branch ref; watch both so local
    // builds do not keep a stale hash after committing.
    println!("cargo:rerun-if-changed=../../.git/HEAD");
    println!("cargo:rerun-if-changed=../../.git/index");
    println!("cargo:rerun-if-env-changed=LAGRAN_GIT_HASH");
    println!("cargo:rerun-if-env-changed=LAGRAN_BUILD_VERSION");
    println!("cargo:rerun-if-env-changed=LAGRAN_VERSION");
    println!("cargo:rerun-if-env-changed=GITHUB_REF_NAME");

    // Release builds must carry the release tag, not the static workspace
    // package version. CI supplies LAGRAN_BUILD_VERSION; tag builds also expose
    // GITHUB_REF_NAME, which is enough for a local `git checkout v0.1.5` build.
    let version = std::env::var("LAGRAN_BUILD_VERSION")
        .ok()
        .and_then(|v| normalize_version(&v))
        .or_else(|| {
            std::env::var("LAGRAN_VERSION")
                .ok()
                .and_then(|v| normalize_version(&v))
        })
        .or_else(|| {
            std::env::var("GITHUB_REF_NAME")
                .ok()
                .and_then(|v| normalize_version(&v))
        })
        .unwrap_or_else(|| std::env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| "0.0.0".into()));
    let supplied = std::env::var("LAGRAN_GIT_HASH")
        .ok()
        .map(|s| s.chars().take(7).collect::<String>());
    let mut hash = supplied
        .or_else(|| {
            std::env::var("GITHUB_SHA")
                .ok()
                .map(|s| s.chars().take(7).collect())
        })
        .or_else(|| git(&["rev-parse", "--short=7", "HEAD"]))
        .unwrap_or_else(|| "unknown".into());

    if std::env::var("LAGRAN_GIT_HASH").is_err() {
        if let Some(dirty) = git(&["status", "--porcelain", "--untracked-files=no"]) {
            if !dirty.is_empty() {
                hash.push_str("-dirty");
            }
        }
    }

    println!("cargo:rustc-env=LAGRAN_GIT_HASH={hash}");
    println!("cargo:rustc-env=LAGRAN_BUILD_VERSION={version}+{hash}");
    generate_embedded_geolite2();
}
