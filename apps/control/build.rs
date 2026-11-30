use std::{
    env, fs,
    path::{Path, PathBuf},
    process::Command,
};

fn collect_frontend_files(root: &Path, current: &Path, files: &mut Vec<PathBuf>) {
    let entries = fs::read_dir(current).unwrap_or_else(|error| {
        panic!(
            "cannot read frontend assets at {}: {error}",
            current.display()
        )
    });
    for entry in entries {
        let path = entry.expect("cannot read frontend asset entry").path();
        if path.is_dir() {
            collect_frontend_files(root, &path, files);
        } else if path.is_file() {
            files.push(path.strip_prefix(root).unwrap().to_path_buf());
        }
    }
}

fn generate_frontend_assets() {
    let manifest = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").unwrap());
    let frontend = manifest.join("../frontend/.output/public");
    println!("cargo:rerun-if-changed={}", frontend.display());
    if !frontend.is_dir() {
        panic!("frontend assets not found at {}. Build them first with `cd apps/frontend && npm ci && npm run generate`", frontend.display());
    }
    let mut files = Vec::new();
    collect_frontend_files(&frontend, &frontend, &mut files);
    files.sort();
    if files.is_empty() {
        panic!("frontend asset directory is empty: {}", frontend.display());
    }
    let mut generated = String::from("pub static ASSETS: &[(&str, &[u8])] = &[\n");
    for file in files {
        let key = file.to_string_lossy().replace('\\', "/");
        let source = frontend.join(&file);
        generated.push_str(&format!(
            "    ({key:?}, include_bytes!({source:?}) as &[u8]),\n",
            source = source
        ));
    }
    generated.push_str("];\n");
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("frontend_assets.rs");
    fs::write(out, generated).expect("cannot write embedded frontend asset index");
}

fn generate_embedded_geoip() {
    let manifest = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").unwrap());
    let data = manifest.join("../../data");
    let v4 = data.join("ip2region_v4.xdb");
    let v6 = data.join("ip2region_v6.xdb");
    println!("cargo:rerun-if-changed={}", v4.display());
    println!("cargo:rerun-if-changed={}", v6.display());
    for path in [&v4, &v6] {
        if !path.is_file() {
            panic!("embedded GeoIP database not found at {}", path.display());
        }
    }
    let generated = format!(
        "pub static GEOIP_V4: &[u8] = include_bytes!({v4:?});\npub static GEOIP_V6: &[u8] = include_bytes!({v6:?});\n",
        v4 = v4,
        v6 = v6,
    );
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("embedded_geoip.rs");
    fs::write(out, generated).expect("cannot write embedded GeoIP index");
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

    generate_frontend_assets();
    generate_embedded_geoip();
}
