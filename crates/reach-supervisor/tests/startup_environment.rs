use reach_supervisor::processes::secure_startup_environment;
use std::{env, process::Command};

fn main() -> anyhow::Result<()> {
    if let Some(profile) = env::args()
        .nth(1)
        .filter(|a| matches!(a.as_str(), "legacy" | "fpss-tier1"))
    {
        // SAFETY: standalone test binary with no runtime or libtest threads.
        unsafe { secure_startup_environment()? };
        assert_eq!(env::var("REACH_EXECUTION_PROFILE")?, profile);
        assert_eq!(env::var("REACH_RUN_ID")?, "fixture");
        for key in ["VNC_PASSWORD", "GITHUB_TOKEN", "UNLISTED"] {
            assert_eq!(env::var_os(key).is_some(), profile == "legacy");
        }
        #[cfg(target_os = "linux")]
        if profile == "fpss-tier1" {
            assert_eq!(unsafe { nix::libc::prctl(nix::libc::PR_GET_DUMPABLE) }, 0);
        }
        return Ok(());
    }
    for profile in ["legacy", "fpss-tier1"] {
        assert!(
            Command::new(env::current_exe()?)
                .arg(profile)
                .env_clear()
                .env("REACH_EXECUTION_PROFILE", profile)
                .env("REACH_RUN_ID", "fixture")
                .env("VNC_PASSWORD", "marker")
                .env("GITHUB_TOKEN", "marker")
                .env("UNLISTED", "marker")
                .status()?
                .success()
        );
    }
    println!("PASS supervisor startup environment (strict and legacy)");
    Ok(())
}
