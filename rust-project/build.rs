use std::path::{Path, PathBuf};

fn expected_wintun_arch() -> (u16, &'static str) {
    let arch = std::env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_else(|_| "x86_64".into());
    match arch.as_str() {
        "aarch64" => (0xAA64, "arm64"),
        "x86" => (0x014c, "x86"),
        _ => (0x8664, "amd64"),
    }
}

fn is_valid_wintun_pe(bytes: &[u8], expected_machine: u16) -> bool {
    if bytes.len() < 65_536 || &bytes[0..2] != b"MZ" {
        return false;
    }
    let pe_off = u32::from_le_bytes([bytes[0x3C], bytes[0x3D], bytes[0x3E], bytes[0x3F]]) as usize;
    if pe_off + 6 > bytes.len() || &bytes[pe_off..pe_off + 4] != b"PE\0\0" {
        return false;
    }
    let machine = u16::from_le_bytes([bytes[pe_off + 4], bytes[pe_off + 5]]);
    machine == expected_machine
}

fn prepare_embedded_wintun_dll(out_dir: &Path) {
    let out_bin = out_dir.join("embedded_wintun.bin");
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os != "windows" {
        let _ = std::fs::write(&out_bin, b"");
        return;
    }

    let (expected_machine, arch_dir) = expected_wintun_arch();

    // If OUT_DIR already cached a valid signed wintun.dll for this arch, reuse it immediately
    if let Ok(existing) = std::fs::read(&out_bin) {
        if is_valid_wintun_pe(&existing, expected_machine) {
            return;
        }
    }

    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap_or_else(|_| ".".into()));
    let local_candidates = [
        manifest_dir.join("assets").join(format!("wintun-{arch_dir}.dll")),
        manifest_dir.join("assets").join("wintun.dll"),
        manifest_dir.join("wintun.dll"),
    ];

    for cand in &local_candidates {
        println!("cargo:rerun-if-changed={}", cand.display());
        if let Ok(bytes) = std::fs::read(cand) {
            if is_valid_wintun_pe(&bytes, expected_machine) {
                let _ = std::fs::write(&out_bin, &bytes);
                return;
            }
        }
    }

    // On Windows build hosts, automatically fetch the official signed Wintun 0.14.1 DLL so
    // vortex-rs.exe becomes a 100% self-contained single-file portable executable!
    #[cfg(target_os = "windows")]
    {
        let zip_path = out_dir.join("wintun-0.14.1.zip");
        let unpack_dir = out_dir.join("wintun_unpack");
        let ps_script = format!(
            "$ProgressPreference='SilentlyContinue'; \
             [Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12; \
             Invoke-WebRequest -Uri 'https://www.wintun.net/builds/wintun-0.14.1.zip' -OutFile '{}' -TimeoutSec 20; \
             Expand-Archive -Path '{}' -DestinationPath '{}' -Force",
            zip_path.display(),
            zip_path.display(),
            unpack_dir.display()
        );
        let status = std::process::Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", &ps_script])
            .status();
        if matches!(status, Ok(s) if s.success()) {
            let extracted_dll = unpack_dir
                .join("wintun")
                .join("bin")
                .join(arch_dir)
                .join("wintun.dll");
            if let Ok(bytes) = std::fs::read(&extracted_dll) {
                if is_valid_wintun_pe(&bytes, expected_machine) {
                    let _ = std::fs::write(&out_bin, &bytes);
                    return;
                }
            }
        }
    }

    // Offline fallback: write empty placeholder so include_bytes! always compiles cleanly
    // and runtime ensure_wintun_dll() searches beside exe / System32 / auto-downloads.
    let _ = std::fs::write(&out_bin, b"");
}

fn prepare_embedded_windivert(out_dir: &Path) {
    let out_dll = out_dir.join("embedded_windivert_dll.bin");
    let out_sys = out_dir.join("embedded_windivert_sys.bin");
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os != "windows" {
        let _ = std::fs::write(&out_dll, b"");
        let _ = std::fs::write(&out_sys, b"");
        return;
    }

    let arch = std::env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_else(|_| "x86_64".into());
    let (expected_machine, arch_sub, sys_name) = if arch == "x86" {
        (0x014cu16, "x86", "WinDivert32.sys")
    } else {
        (0x8664u16, "x64", "WinDivert64.sys")
    };

    if let (Ok(d), Ok(s)) = (std::fs::read(&out_dll), std::fs::read(&out_sys)) {
        if is_valid_wintun_pe(&d, expected_machine) && is_valid_wintun_pe(&s, expected_machine) {
            return;
        }
    }

    let manifest_dir =
        PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap_or_else(|_| ".".into()));
    let pairs = [
        (
            manifest_dir.join("assets").join("windivert").join(arch_sub).join("WinDivert.dll"),
            manifest_dir.join("assets").join("windivert").join(arch_sub).join(sys_name),
        ),
        (
            manifest_dir.join("assets").join("WinDivert.dll"),
            manifest_dir.join("assets").join(sys_name),
        ),
        (manifest_dir.join("WinDivert.dll"), manifest_dir.join(sys_name)),
    ];
    for (dll_p, sys_p) in &pairs {
        println!("cargo:rerun-if-changed={}", dll_p.display());
        println!("cargo:rerun-if-changed={}", sys_p.display());
        if let (Ok(db), Ok(sb)) = (std::fs::read(dll_p), std::fs::read(sys_p)) {
            if is_valid_wintun_pe(&db, expected_machine) && is_valid_wintun_pe(&sb, expected_machine)
            {
                let _ = std::fs::write(&out_dll, &db);
                let _ = std::fs::write(&out_sys, &sb);
                return;
            }
        }
    }

    #[cfg(target_os = "windows")]
    if arch != "aarch64" {
        let zip_path = out_dir.join("WinDivert-2.2.2-A.zip");
        let unpack_dir = out_dir.join("windivert_unpack");
        let ps_script = format!(
            "$ProgressPreference='SilentlyContinue'; \
             [Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12; \
             try {{ Invoke-WebRequest -Uri 'https://github.com/basil00/WinDivert/releases/download/v2.2.2/WinDivert-2.2.2-A.zip' -OutFile '{}' -TimeoutSec 20 }} \
             catch {{ Invoke-WebRequest -Uri 'https://www.reqrypt.org/download/WinDivert-2.2.2-A.zip' -OutFile '{}' -TimeoutSec 20 }}; \
             Expand-Archive -Path '{}' -DestinationPath '{}' -Force",
            zip_path.display(),
            zip_path.display(),
            zip_path.display(),
            unpack_dir.display()
        );
        let status = std::process::Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", &ps_script])
            .status();
        if matches!(status, Ok(s) if s.success()) {
            let candidates = [
                (
                    unpack_dir.join("WinDivert-2.2.2-A").join(arch_sub).join("WinDivert.dll"),
                    unpack_dir.join("WinDivert-2.2.2-A").join(arch_sub).join(sys_name),
                ),
                (
                    unpack_dir.join(arch_sub).join("WinDivert.dll"),
                    unpack_dir.join(arch_sub).join(sys_name),
                ),
            ];
            for (dll_p, sys_p) in &candidates {
                if let (Ok(db), Ok(sb)) = (std::fs::read(dll_p), std::fs::read(sys_p)) {
                    if is_valid_wintun_pe(&db, expected_machine)
                        && is_valid_wintun_pe(&sb, expected_machine)
                    {
                        let _ = std::fs::write(&out_dll, &db);
                        let _ = std::fs::write(&out_sys, &sb);
                        return;
                    }
                }
            }
        }
    }

    let _ = std::fs::write(&out_dll, b"");
    let _ = std::fs::write(&out_sys, b"");
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    let out_dir = PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR not set"));

    prepare_embedded_wintun_dll(&out_dir);
    prepare_embedded_windivert(&out_dir);

    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_env = std::env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();

    if target_os == "windows" && target_env == "msvc" {
        let manifest_path = out_dir.join("vortex-rs.exe.manifest");
        let manifest = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity
    version="1.0.0.0"
    processorArchitecture="*"
    name="Vortex.RS"
    type="win32"
  />
  <description>Vortex-RS — Lightweight AmneziaWG / WireGuard / MASQUE VPN Client</description>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="highestAvailable" uiAccess="false" />
      </requestedPrivileges>
    </security>
  </trustInfo>
  <compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1">
    <application>
      <supportedOS Id="{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}" />
      <supportedOS Id="{1f676c76-80e1-4239-95bb-83d0f6d0da78}" />
    </application>
  </compatibility>
</assembly>
"#;
        std::fs::write(&manifest_path, manifest).expect("failed to write Windows UAC manifest");

        println!("cargo:rustc-link-arg-bins=/MANIFEST:EMBED");
        println!("cargo:rustc-link-arg-bins=/MANIFESTUAC:NO");
        println!(
            "cargo:rustc-link-arg-bins=/MANIFESTINPUT:{}",
            manifest_path.display()
        );
    }
}
