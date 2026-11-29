use std::process::Command;

fn git_sha() -> String {
    if let Ok(v) = std::env::var("MYPANEL_GIT_SHA") {
        let trimmed = v.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    if let Ok(out) = Command::new("git")
        .args(["rev-parse", "--short=7", "HEAD"])
        .output()
    {
        if out.status.success() {
            let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !s.is_empty() {
                return s;
            }
        }
    }
    "unknown".to_string()
}

fn build_time() -> String {
    if let Ok(v) = std::env::var("MYPANEL_BUILD_TIME") {
        let trimmed = v.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    if let Ok(out) = Command::new("date")
        .args(["-u", "+%Y-%m-%dT%H:%M:%SZ"])
        .output()
    {
        if out.status.success() {
            let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !s.is_empty() {
                return s;
            }
        }
    }
    "unknown".to_string()
}

fn main() {
    println!("cargo:rerun-if-env-changed=MYPANEL_GIT_SHA");
    println!("cargo:rerun-if-env-changed=MYPANEL_BUILD_TIME");
    println!("cargo:rerun-if-changed=../../.git/HEAD");
    if let Ok(head) = std::fs::read_to_string("../../.git/HEAD") {
        if let Some(rel) = head.trim().strip_prefix("ref: ") {
            println!("cargo:rerun-if-changed=../../.git/{rel}");
        }
    }

    let pkg_ver = std::env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| "0.0.0".to_string());
    let sha = git_sha();
    let ts = build_time();
    let full = if sha == "unknown" {
        pkg_ver
    } else {
        format!("{pkg_ver}+{sha}")
    };

    println!("cargo:rustc-env=MYPANEL_GIT_SHA={sha}");
    println!("cargo:rustc-env=MYPANEL_BUILD_TIME={ts}");
    println!("cargo:rustc-env=MYPANEL_FULL_VERSION={full}");
}
