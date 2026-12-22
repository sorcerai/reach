use anyhow::{Context, Result};
use nix::sys::signal::Signal;
use nix::unistd::Pid;
use std::path::Path;
use std::time::Duration;
use tokio::process::{Child, Command};
use tokio::time;

// ═══════════════════════════════════════════════════════════
// Process specification — what to run and how to manage it
// ═══════════════════════════════════════════════════════════

#[derive(Debug, Clone)]
pub struct ProcessSpec {
    pub name: String,
    pub command: &'static str,
    pub args: Vec<String>,
    pub env: Vec<(&'static str, String)>,
    pub restart: RestartPolicy,
    pub depends_on: Vec<String>,
    pub ready_check: ReadyCheck,
}

fn strict_profile() -> bool {
    std::env::var_os("REACH_EXECUTION_PROFILE").is_some_and(|profile| profile != "legacy")
}

const STRICT_ENV: &[&str] = &[
    "PATH",
    "HOME",
    "USER",
    "DISPLAY",
    "XDG_RUNTIME_DIR",
    "LANG",
    "LC_ALL",
    "TERM",
    "REACH_RUN_ID",
    "REACH_BROKER_SOCKET",
    "REACH_EXECUTION_PROFILE",
];

/// Apply the child allowlist to PID 1 before starting the runtime.
///
/// # Safety
/// Call only at single-threaded process startup, before other environment readers.
pub unsafe fn secure_startup_environment() -> Result<()> {
    if !strict_profile() {
        return Ok(());
    }
    // unsetenv does not erase the original environment bytes in Linux procfs.
    // Refuse startup if we cannot restrict same-UID access to that memory.
    #[cfg(target_os = "linux")]
    if unsafe { nix::libc::prctl(nix::libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0 {
        return Err(std::io::Error::last_os_error()).context("protect supervisor environment");
    }
    for (key, _) in std::env::vars_os() {
        if !key.to_str().is_some_and(|k| STRICT_ENV.contains(&k)) {
            // SAFETY: the caller guarantees single-threaded startup.
            unsafe { std::env::remove_var(key) };
        }
    }
    Ok(())
}

impl ProcessSpec {
    fn child_command(&self) -> Command {
        let mut cmd = Command::new(self.command);
        cmd.args(&self.args);
        let strict = strict_profile();
        if strict {
            cmd.env_clear();
            for &key in STRICT_ENV {
                if let Some(value) = std::env::var_os(key) {
                    cmd.env(key, value);
                }
            }
        }
        // DISPLAY is the only per-process override in the enrolled table.
        // Never let a spec replace host identity, transport, or profile.
        for (key, value) in &self.env {
            if !strict || *key == "DISPLAY" {
                cmd.env(key, value);
            }
        }
        cmd
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ScreenInfo {
    pub id: u32,
    pub display: String,
    pub vnc_port: u16,
    pub novnc_port: u16,
}

#[derive(Debug, Clone)]
pub enum RestartPolicy {
    Always {
        max_restarts: u32,
        backoff: Duration,
    },
}

#[derive(Debug, Clone)]
pub enum ReadyCheck {
    /// Process is ready when file exists (e.g., X11 socket)
    FileExists(String),
    /// Process is ready when TCP port accepts connections
    TcpPort(u16),
    /// Process is ready immediately after spawn
    Immediate,
}

// ═══════════════════════════════════════════════════════════
// Process state — runtime status of a managed process
// ═══════════════════════════════════════════════════════════

#[derive(Debug)]
pub struct ManagedProcess {
    pub spec: ProcessSpec,
    pub state: ProcessState,
}

#[derive(Debug)]
pub enum ProcessState {
    Stopped,
    Starting,
    Running {
        child: Child,
        pid: u32,
        started_at: std::time::Instant,
        restart_count: u32,
    },
    Failed {
        exit_code: Option<i32>,
        restart_count: u32,
        last_error: String,
    },
    Backoff {
        exit_code: Option<i32>,
        restart_count: u32,
        observed_at: std::time::Instant,
    },
}

impl ProcessState {
    pub fn is_running(&self) -> bool {
        matches!(self, ProcessState::Running { .. })
    }

    pub fn pid(&self) -> Option<u32> {
        match self {
            ProcessState::Running { pid, .. } => Some(*pid),
            _ => None,
        }
    }

    pub fn uptime(&self) -> Option<Duration> {
        match self {
            ProcessState::Running { started_at, .. } => Some(started_at.elapsed()),
            _ => None,
        }
    }

    pub fn restart_count(&self) -> u32 {
        match self {
            ProcessState::Running { restart_count, .. } => *restart_count,
            ProcessState::Failed { restart_count, .. } => *restart_count,
            ProcessState::Backoff { restart_count, .. } => *restart_count,
            _ => 0,
        }
    }

    pub fn exit_code(&self) -> Option<i32> {
        match self {
            ProcessState::Failed { exit_code, .. } => *exit_code,
            ProcessState::Backoff { exit_code, .. } => *exit_code,
            _ => None,
        }
    }

    pub fn last_error(&self) -> Option<&str> {
        match self {
            ProcessState::Failed { last_error, .. } => Some(last_error),
            _ => None,
        }
    }
}

// ═══════════════════════════════════════════════════════════
// Health — reported per-process and aggregate
// ═══════════════════════════════════════════════════════════

#[derive(Debug, Clone, serde::Serialize)]
pub struct ProcessHealth {
    pub name: String,
    pub status: ProcessStatus,
    pub pid: Option<u32>,
    pub uptime_secs: Option<f64>,
    pub restart_count: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ProcessStatus {
    Running,
    Starting,
    Stopped,
    Failed,
}

// ═══════════════════════════════════════════════════════════
// Supervisor — owns and manages all processes
// ═══════════════════════════════════════════════════════════

pub struct Supervisor {
    processes: Vec<ManagedProcess>,
    display: u32,
    width: u32,
    height: u32,
    screens: u32,
    vnc_password: Option<String>,
}

impl Default for Supervisor {
    fn default() -> Self {
        Self::new(99, 1280, 720)
    }
}

impl Supervisor {
    pub fn new(display: u32, width: u32, height: u32) -> Self {
        Self {
            processes: Vec::new(),
            display,
            width,
            height,
            screens: 1,
            vnc_password: None,
        }
    }

    pub fn with_screens(mut self, screens: u32) -> Self {
        self.screens = screens.max(1);
        self
    }

    pub fn display(&self) -> u32 {
        self.display
    }

    pub fn screens(&self) -> Vec<ScreenInfo> {
        (0..self.screens)
            .map(|i| ScreenInfo {
                id: i,
                display: format!(":{}", self.display + i),
                vnc_port: 5900 + i as u16,
                novnc_port: 6080 + i as u16,
            })
            .collect()
    }

    /// Set (or clear) the VNC password. When set, `x11vnc` runs with
    /// `-passwd <pw>` instead of `-nopw`.
    ///
    /// Note: `x11vnc` is passed the password on its command line, so in
    /// principle another process could catch it via `execve` tracing or a
    /// race right at spawn time — `x11vnc` itself scrubs `-passwd <pw>`
    /// from its own argv immediately after startup (confirmed: it does not
    /// appear in `ps`/`/proc/<pid>/cmdline` once running), so this is not
    /// the plaintext-in-`ps`-forever exposure it would be for most CLI
    /// tools. Acceptable for phase 2 — the container itself is the trust
    /// boundary — but not a substitute for `-rfbauth` if that boundary
    /// ever moves.
    pub fn with_vnc_password(mut self, vnc_password: Option<String>) -> Self {
        self.vnc_password = if strict_profile() { None } else { vnc_password };
        self
    }

    pub fn from_env() -> Self {
        let display = std::env::var("DISPLAY_NUM")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(99);
        let width = std::env::var("WIDTH")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(1280);
        let height = std::env::var("HEIGHT")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(720);
        let screens = std::env::var("REACH_SCREENS")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(1);
        let vnc_password = if strict_profile() {
            None
        } else {
            std::env::var("VNC_PASSWORD").ok().filter(|s| !s.is_empty())
        };

        Self::new(display, width, height)
            .with_screens(screens)
            .with_vnc_password(vnc_password)
    }

    /// Build the process table — defines what runs and in what order.
    pub(crate) fn process_table(&self) -> Vec<ProcessSpec> {
        let resolution = format!("{}x{}x24", self.width, self.height);
        let mut specs = Vec::with_capacity((self.screens * 4) as usize);

        for i in 0..self.screens {
            let display_num = self.display + i;
            let display = format!(":{display_num}");
            let vnc_port = 5900 + i as u16;
            let novnc_port = 6080 + i as u16;

            specs.push(ProcessSpec {
                name: format!("xvfb-{i}"),
                command: "Xvfb",
                args: vec![
                    display.clone(),
                    "-screen".into(),
                    "0".into(),
                    resolution.clone(),
                    "-nolisten".into(),
                    "tcp".into(),
                ],
                env: vec![],
                restart: RestartPolicy::Always {
                    max_restarts: 5,
                    backoff: Duration::from_secs(1),
                },
                depends_on: vec![],
                ready_check: ReadyCheck::FileExists(format!("/tmp/.X11-unix/X{display_num}")),
            });

            specs.push(ProcessSpec {
                name: format!("openbox-{i}"),
                command: "openbox",
                args: vec!["--sm-disable".into()],
                env: vec![("DISPLAY", display.clone())],
                restart: RestartPolicy::Always {
                    max_restarts: 5,
                    backoff: Duration::from_secs(1),
                },
                depends_on: vec![format!("xvfb-{i}")],
                ready_check: ReadyCheck::Immediate,
            });

            specs.push(ProcessSpec {
                name: format!("x11vnc-{i}"),
                command: "x11vnc",
                args: {
                    let mut args = vec!["-display".to_string(), display.clone(), "-forever".into()];
                    match &self.vnc_password {
                        Some(pw) => args.extend(["-passwd".into(), pw.clone()]),
                        None => args.push("-nopw".into()),
                    }
                    args.extend(["-rfbport".into(), vnc_port.to_string(), "-shared".into()]);
                    args
                },
                env: vec![],
                restart: RestartPolicy::Always {
                    max_restarts: 10,
                    backoff: Duration::from_millis(500),
                },
                depends_on: vec![format!("xvfb-{i}")],
                ready_check: ReadyCheck::TcpPort(vnc_port),
            });

            specs.push(ProcessSpec {
                name: format!("novnc-{i}"),
                command: "websockify",
                args: vec![
                    "--web".into(),
                    "/opt/noVNC".into(),
                    novnc_port.to_string(),
                    format!("localhost:{vnc_port}"),
                ],
                env: vec![],
                restart: RestartPolicy::Always {
                    max_restarts: 5,
                    backoff: Duration::from_secs(1),
                },
                depends_on: vec![format!("x11vnc-{i}")],
                ready_check: ReadyCheck::TcpPort(novnc_port),
            });
        }

        specs
    }

    /// Start all processes in dependency order.
    pub async fn start_all(&mut self) -> Result<()> {
        let _ = inject_novnc_banner(std::path::Path::new("/opt/noVNC/vnc.html"));
        let specs = self.process_table();
        for spec in specs {
            self.spawn_process(spec).await?;
        }
        tracing::info!("all processes started");
        Ok(())
    }

    async fn spawn_process(&mut self, spec: ProcessSpec) -> Result<()> {
        tracing::info!(name = spec.name, cmd = spec.command, "starting process");

        let mut cmd = spec.child_command();

        // Push as Starting before spawn
        let idx = self.processes.len();
        self.processes.push(ManagedProcess {
            spec: spec.clone(),
            state: ProcessState::Starting,
        });

        let child = cmd
            .spawn()
            .with_context(|| format!("failed to spawn {}", spec.name))?;

        let pid = child.id().unwrap_or(0);

        // Wait for ready check
        self.wait_ready(&spec.ready_check).await?;

        tracing::info!(name = %spec.name, pid, "process ready");

        if spec.name.starts_with("xvfb-") {
            let display = spec.args.first().cloned().unwrap_or_else(|| ":99".into());
            set_root_background(&display).await;
        }

        // Transition to Running
        self.processes[idx] = ManagedProcess {
            spec,
            state: ProcessState::Running {
                child,
                pid,
                started_at: std::time::Instant::now(),
                restart_count: 0,
            },
        };

        Ok(())
    }

    async fn wait_ready(&self, check: &ReadyCheck) -> Result<()> {
        match check {
            ReadyCheck::Immediate => Ok(()),
            ReadyCheck::FileExists(path) => {
                for _ in 0..50 {
                    if Path::new(path).exists() {
                        return Ok(());
                    }
                    time::sleep(Duration::from_millis(100)).await;
                }
                anyhow::bail!("timeout waiting for {path}")
            }
            ReadyCheck::TcpPort(port) => {
                let addr = format!("127.0.0.1:{port}");
                for _ in 0..50 {
                    if tokio::net::TcpStream::connect(&addr).await.is_ok() {
                        return Ok(());
                    }
                    time::sleep(Duration::from_millis(100)).await;
                }
                anyhow::bail!("timeout waiting for port {port}")
            }
        }
    }

    /// Graceful shutdown — SIGTERM each child, wait, then SIGKILL stragglers.
    pub async fn stop_all(&mut self) -> Result<()> {
        for proc in self.processes.iter_mut().rev() {
            if let ProcessState::Running { child, pid, .. } = &mut proc.state {
                tracing::info!(name = %proc.spec.name, pid, "sending SIGTERM");
                let nix_pid = Pid::from_raw(*pid as i32);
                let _ = nix::sys::signal::kill(nix_pid, Signal::SIGTERM);

                match time::timeout(Duration::from_secs(5), child.wait()).await {
                    Ok(Ok(status)) => {
                        tracing::info!(
                            name = %proc.spec.name,
                            code = ?status.code(),
                            "exited cleanly"
                        );
                    }
                    _ => {
                        tracing::warn!(name = %proc.spec.name, "SIGKILL after timeout");
                        let _ = child.kill().await;
                    }
                }
            }
            proc.state = ProcessState::Stopped;
        }
        Ok(())
    }

    /// Check all processes and restart any that have exited unexpectedly.
    /// Returns the number of processes restarted.
    pub async fn check_and_restart(&mut self) -> Result<usize> {
        let mut restarted = 0;

        let record_exit = |proc: &mut ManagedProcess, status: std::process::ExitStatus| {
            let count = proc.state.restart_count();
            let exit_code = status.code();
            let RestartPolicy::Always { max_restarts, .. } = proc.spec.restart;
            proc.state = if count >= max_restarts {
                ProcessState::Failed {
                    exit_code,
                    restart_count: count,
                    last_error: format!("max restarts exceeded (exit code: {exit_code:?})"),
                }
            } else {
                ProcessState::Backoff {
                    exit_code,
                    restart_count: count,
                    observed_at: std::time::Instant::now(),
                }
            };
        };

        // Observe every exit before making any dependency decisions.
        for proc in &mut self.processes {
            if let ProcessState::Running {
                child,
                started_at,
                restart_count,
                ..
            } = &mut proc.state
            {
                match child.try_wait() {
                    Ok(Some(status)) => record_exit(proc, status),
                    Ok(None) => {
                        if started_at.elapsed() >= Duration::from_secs(60) {
                            *restart_count = 0;
                        }
                    }
                    Err(e) => tracing::error!(name = %proc.spec.name, error = %e, "failed to check process"),
                }
            }
        }

        for idx in 0..self.processes.len() {
            let ProcessState::Backoff {
                exit_code,
                restart_count,
                observed_at,
            } = self.processes[idx].state else {
                continue;
            };
            let RestartPolicy::Always { backoff, .. } = self.processes[idx].spec.restart;
            let delay = backoff.saturating_mul(1 << restart_count.min(4));
            if observed_at.elapsed() < delay {
                continue;
            }

            // Check the actual child, not merely its previously observed state.
            let deps = self.processes[idx].spec.depends_on.clone();
            let mut deps_ok = true;
            let mut failure = None;
            for dep in &deps {
                let Some(parent) = self.processes.iter_mut().find(|p| p.spec.name == *dep) else {
                    deps_ok = false;
                    continue;
                };
                if let ProcessState::Running { child, .. } = &mut parent.state {
                    match child.try_wait() {
                        Ok(Some(status)) => record_exit(parent, status),
                        Ok(None) => {}
                        Err(e) => {
                            tracing::error!(name = %parent.spec.name, error = %e, "failed to check process");
                            deps_ok = false;
                        }
                    }
                }
                match &parent.state {
                    ProcessState::Running { .. } => {}
                    ProcessState::Failed { last_error, .. } => {
                        failure = Some(format!("dependency {dep} failed: {last_error}"));
                        break;
                    }
                    _ => deps_ok = false,
                }
            }
            if let Some(last_error) = failure {
                self.processes[idx].state = ProcessState::Failed {
                    exit_code,
                    restart_count,
                    last_error,
                };
                continue;
            }
            if !deps_ok {
                continue;
            }

            let proc = &mut self.processes[idx];
            match proc.spec.child_command().spawn() {
                Ok(child) => {
                    let pid = child.id().unwrap_or(0);
                    proc.state = ProcessState::Running {
                        child,
                        pid,
                        started_at: std::time::Instant::now(),
                        restart_count: restart_count + 1,
                    };
                    if proc.spec.name.starts_with("xvfb-") {
                        let display = proc.spec.args.first().cloned().unwrap_or_else(|| ":99".into());
                        tokio::spawn(async move { set_root_background(&display).await });
                    }
                    restarted += 1;
                }
                Err(e) => {
                    proc.state = ProcessState::Failed {
                        exit_code,
                        restart_count,
                        last_error: e.to_string(),
                    };
                }
            }
        }

        Ok(restarted)
    }

    /// Collect health status for all managed processes.
    pub fn health(&self) -> Vec<ProcessHealth> {
        self.processes
            .iter()
            .map(|p| ProcessHealth {
                name: p.spec.name.clone(),
                status: match &p.state {
                    ProcessState::Running { .. } => ProcessStatus::Running,
                    ProcessState::Starting => ProcessStatus::Starting,
                    ProcessState::Stopped => ProcessStatus::Stopped,
                    ProcessState::Failed { .. } => ProcessStatus::Failed,
                    ProcessState::Backoff { .. } => ProcessStatus::Starting,
                },
                pid: p.state.pid(),
                uptime_secs: p.state.uptime().map(|d| d.as_secs_f64()),
                restart_count: p.state.restart_count(),
                exit_code: p.state.exit_code(),
                last_error: p.state.last_error().map(String::from),
            })
            .collect()
    }

    /// Check if all processes are running.
    pub fn all_healthy(&self) -> bool {
        self.processes.iter().all(|p| p.state.is_running())
    }
}

/// Set root window background color so noVNC never shows pitch black.
pub async fn set_root_background(disp: &str) {
    // Cosmetic helpers are outside the enrolled child process table.
    if strict_profile() {
        return;
    }
    let color = std::env::var("REACH_BG_COLOR").unwrap_or_else(|_| "#1e1e2e".to_string());

    // 1. Try xsetroot
    if let Ok(mut child) = Command::new("xsetroot")
        .args(["-display", disp, "-solid", &color])
        .spawn()
        && let Ok(status) = child.wait().await
        && status.success()
    {
        tracing::info!(disp, %color, "root window background set via xsetroot");
        return;
    }

    // 2. Try reach-wallpaper script
    if let Ok(mut child) = Command::new("reach-wallpaper")
        .args([disp])
        .env("REACH_BG_COLOR", &color)
        .spawn()
        && let Ok(status) = child.wait().await
        && status.success()
    {
        tracing::info!(disp, %color, "root window background set via reach-wallpaper");
        return;
    }

    // 3. Fallback to python ctypes using libX11.so.6
    let py_script = r#"
import ctypes, sys
class XColor(ctypes.Structure):
    _fields_ = [("pixel", ctypes.c_ulong), ("red", ctypes.c_ushort), ("green", ctypes.c_ushort), ("blue", ctypes.c_ushort), ("flags", ctypes.c_byte), ("pad", ctypes.c_byte)]
try:
    x11 = ctypes.cdll.LoadLibrary("libX11.so.6")
    x11.XOpenDisplay.restype = ctypes.c_void_p
    x11.XOpenDisplay.argtypes = [ctypes.c_char_p]
    x11.XDefaultScreen.restype = ctypes.c_int
    x11.XDefaultScreen.argtypes = [ctypes.c_void_p]
    x11.XDefaultColormap.restype = ctypes.c_ulong
    x11.XDefaultColormap.argtypes = [ctypes.c_void_p, ctypes.c_int]
    x11.XDefaultRootWindow.restype = ctypes.c_ulong
    x11.XDefaultRootWindow.argtypes = [ctypes.c_void_p]
    x11.XAllocNamedColor.restype = ctypes.c_int
    x11.XAllocNamedColor.argtypes = [ctypes.c_void_p, ctypes.c_ulong, ctypes.c_char_p, ctypes.POINTER(XColor), ctypes.POINTER(XColor)]
    x11.XSetWindowBackground.restype = ctypes.c_int
    x11.XSetWindowBackground.argtypes = [ctypes.c_void_p, ctypes.c_ulong, ctypes.c_ulong]
    x11.XClearWindow.restype = ctypes.c_int
    x11.XClearWindow.argtypes = [ctypes.c_void_p, ctypes.c_ulong]
    x11.XFlush.restype = ctypes.c_int
    x11.XFlush.argtypes = [ctypes.c_void_p]
    x11.XCloseDisplay.restype = ctypes.c_int
    x11.XCloseDisplay.argtypes = [ctypes.c_void_p]

    display = sys.argv[1].encode()
    color = sys.argv[2].encode()
    dpy = x11.XOpenDisplay(display)
    if dpy:
        screen = x11.XDefaultScreen(dpy)
        cmap = x11.XDefaultColormap(dpy, screen)
        root = x11.XDefaultRootWindow(dpy)
        exact, closest = XColor(), XColor()
        if x11.XAllocNamedColor(dpy, cmap, color, ctypes.byref(exact), ctypes.byref(closest)):
            x11.XSetWindowBackground(dpy, root, exact.pixel)
            x11.XClearWindow(dpy, root)
            x11.XFlush(dpy)
            x11.XCloseDisplay(dpy)
except Exception:
    pass
"#;
    let _ = Command::new("python3")
        .args(["-c", py_script, disp, &color])
        .status()
        .await;
}

/// Remove stale X11 lock files that prevent Xvfb from starting.
pub fn clean_x11_locks() -> Result<()> {
    for display in 99..116 {
        let lock = format!("/tmp/.X{display}-lock");
        let path = Path::new(&lock);
        if path.exists() {
            std::fs::remove_file(path)?;
            tracing::info!("removed stale X11 lock: {lock}");
        }
    }
    Ok(())
}

pub const NOVNC_BANNER_SNIPPET: &str = r##"<script id="reach-banner-injected">
(function() {
  if (document.getElementById("reach-takeover-banner")) return;
  const s = document.createElement("style");
  s.textContent = "#reach-takeover-banner{position:fixed;top:0;left:0;right:0;z-index:999999;background:rgba(24,24,37,0.95);backdrop-filter:blur(8px);color:#cdd6f4;border-bottom:2px solid #fab387;padding:10px 24px;display:none;justify-content:space-between;align-items:center;font-family:system-ui,sans-serif;box-shadow:0 4px 20px rgba(0,0,0,0.5)}.reach-banner-content{display:flex;align-items:center;gap:12px;font-size:14px;font-weight:500}.reach-pulse-dot{width:10px;height:10px;border-radius:50%;background:#fab387;box-shadow:0 0 10px #fab387;display:inline-block;animation:reach-pulse 1.5s infinite}@keyframes reach-pulse{0%,100%{transform:scale(0.95);opacity:0.8}50%{transform:scale(1.2);opacity:1}}#reach-takeover-reason{font-weight:700;color:#fab387}.reach-handback-btn{background:#89b4fa;color:#11111b;border:none;outline:none;font-weight:600;font-size:13px;padding:8px 18px;border-radius:8px;cursor:pointer;transition:all 0.2s ease}.reach-handback-btn:hover:not(:disabled){background:#b4befe}.reach-handback-btn:disabled{opacity:0.7;cursor:not-allowed}";
  document.head.appendChild(s);
  const b = document.createElement("div");
  b.id = "reach-takeover-banner";
  b.innerHTML = '<div class="reach-banner-content"><span class="reach-pulse-dot"></span><span class="reach-banner-msg">Agent is waiting: <span id="reach-takeover-reason">takeover requested</span></span></div><button id="reach-handback-btn" class="reach-handback-btn" type="button">Hand Back to Agent</button>';
  document.body.appendChild(b);
  const p = new URLSearchParams(window.location.search);
  let id = p.has("screen") ? parseInt(p.get("screen"), 10) : (parseInt(window.location.port, 10) >= 6080 ? parseInt(window.location.port, 10) - 6080 : 0);
  const api = p.get("api") ? p.get("api").replace(/\/$/, "") : window.location.protocol + "//" + window.location.hostname + ":4200";
  const r = document.getElementById("reach-takeover-reason");
  const btn = document.getElementById("reach-handback-btn");
  if (p.get("reason")) { r.textContent = p.get("reason"); b.style.display = "flex"; }
  async function poll() {
    try {
      const res = await fetch(api + "/agent/screens", { cache: "no-store" });
      if (!res.ok) return;
      const list = await res.json();
      const cur = list.find(s => s.id === id);
      if (cur && (cur.phase === "HandoffPending" || cur.phase === "HumanActive")) {
        b.style.display = "flex";
        if (cur.takeover_reason) r.textContent = cur.takeover_reason;
        if (cur.phase === "HandoffPending") fetch(api + "/agent/screens/" + id + "/connected", { method: "POST" }).catch(() => {});
      } else {
        b.style.display = "none";
      }
    } catch (_) {}
  }
  setInterval(poll, 1500); poll();
  btn.addEventListener("click", async () => {
    btn.disabled = true; btn.textContent = "Handing back...";
    try {
      const res = await fetch(api + "/agent/screens/" + id + "/handback", { method: "POST" });
      if (res.ok) {
        btn.textContent = "Handed back \u{2713}";
        r.textContent = "Control returned to agent";
        setTimeout(() => { b.style.display = "none"; btn.disabled = false; btn.textContent = "Hand Back to Agent"; }, 1500);
      } else { throw new Error("HTTP " + res.status); }
    } catch (e) {
      btn.disabled = false; btn.textContent = "Hand Back to Agent";
      alert("Failed to hand back: " + e.message);
    }
  });
})();
</script>"##;

pub fn inject_novnc_banner(vnc_html_path: &std::path::Path) -> std::io::Result<bool> {
    if !vnc_html_path.exists() {
        return Ok(false);
    }
    let content = std::fs::read_to_string(vnc_html_path)?;
    if content.contains("reach-takeover-banner") || content.contains("reach-banner-injected") {
        return Ok(false);
    }
    let new_content = if let Some(idx) = content.rfind("</body>") {
        let mut s = content[..idx].to_string();
        s.push_str(NOVNC_BANNER_SNIPPET);
        s.push_str(&content[idx..]);
        s
    } else {
        format!("{content}\n{NOVNC_BANNER_SNIPPET}")
    };
    std::fs::write(vnc_html_path, new_content)?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn tier1_start_and_restart_exclude_secrets() {
        // Isolate process-wide environment changes from parallel legacy tests.
        const DENIED: &[&str] = &[
            "VNC_PASSWORD",
            "REACH_VNC_PASSWORD",
            "REACH_VAULT_KEY",
            "OPENAI_API_KEY",
            "ANTHROPIC_API_KEY",
            "AWS_SECRET_ACCESS_KEY",
            "GITHUB_TOKEN",
            "OAUTH_FIXTURE",
            "REACH_FPSS_KEY_FILE",
            "UNLISTED",
        ];
        if std::env::var_os("REACH_ENV_PROBE").is_none() {
            let mut probe = std::process::Command::new(std::env::current_exe().unwrap());
            probe
                .arg("tier1_start_and_restart_exclude_secrets")
                .env_clear()
                .env("PATH", "/usr/bin:/bin")
                .env("REACH_ENV_PROBE", "1")
                .env("REACH_EXECUTION_PROFILE", "fpss-tier1")
                .env("REACH_RUN_ID", "fixture")
                .env("REACH_BROKER_SOCKET", "/tmp/fixture.sock");
            for key in DENIED {
                probe.env(key, "inherited-marker");
            }
            let probe = probe.output().unwrap();
            assert!(
                probe.status.success(),
                "{}",
                String::from_utf8_lossy(&probe.stdout)
            );
            return;
        }

        let mut sup = Supervisor::from_env();
        assert!(sup.process_table().iter().all(|spec| {
            !spec
                .args
                .iter()
                .any(|arg| arg == "-passwd" || arg == "inherited-marker")
        }));
        let mut checks = String::from(
            r#"set -e
            test "$DISPLAY" = :111
            test "$REACH_EXECUTION_PROFILE" = fpss-tier1
            test "$REACH_RUN_ID" = fixture
            test "$REACH_BROKER_SOCKET" = /tmp/fixture.sock
            test -z "$REACH_ENV_PROBE"
            "#,
        );
        let mut env = vec![
            ("DISPLAY", ":111".into()),
            ("REACH_EXECUTION_PROFILE", "legacy".into()),
        ];
        for &key in DENIED {
            checks.push_str(&format!("test -z \"${{{key}+x}}\"\n"));
            env.push((key, "spec-marker".into()));
        }
        // Exercise the actual start_all spawn path and the crash recovery loop.
        sup.spawn_process(ProcessSpec {
            name: "probe".into(),
            command: "/bin/sh",
            args: vec!["-c".into(), checks],
            env,
            restart: RestartPolicy::Always {
                max_restarts: 1,
                backoff: Duration::ZERO,
            },
            depends_on: vec![],
            ready_check: ReadyCheck::Immediate,
        })
        .await
        .unwrap();

        for expected in 0..=1 {
            if expected == 1 {
                assert_eq!(sup.check_and_restart().await.unwrap(), 1);
            }
            let ProcessState::Running {
                child,
                restart_count,
                ..
            } = &mut sup.processes[0].state
            else {
                panic!("probe was not spawned");
            };
            assert_eq!(*restart_count, expected);
            assert!(
                child.wait().await.unwrap().success(),
                "failed probe {expected}"
            );
        }
    }

    fn test_spec(name: &str, backoff: Duration, deps: &[&str]) -> ProcessSpec {
        ProcessSpec {
            name: name.into(),
            command: "sleep",
            args: vec!["30".into()],
            env: vec![],
            restart: RestartPolicy::Always { max_restarts: 5, backoff },
            depends_on: deps.iter().map(|s| (*s).into()).collect(),
            ready_check: ReadyCheck::Immediate,
        }
    }

    async fn kill_process(sup: &mut Supervisor, idx: usize) {
        if let ProcessState::Running { child, .. } = &mut sup.processes[idx].state {
            child.kill().await.unwrap();
        } else {
            panic!("process is not running");
        }
    }

    #[tokio::test]
    async fn dependency_crash_recovers_and_defers_child() {
        let mut sup = Supervisor::default();
        sup.spawn_process(test_spec("parent", Duration::from_millis(50), &[])).await.unwrap();
        sup.spawn_process(test_spec("child", Duration::ZERO, &["parent"])).await.unwrap();
        kill_process(&mut sup, 0).await;
        kill_process(&mut sup, 1).await;
        assert_eq!(sup.check_and_restart().await.unwrap(), 0);
        assert!(matches!(sup.processes[1].state, ProcessState::Backoff { .. }));
        time::sleep(Duration::from_millis(60)).await;
        assert_eq!(sup.check_and_restart().await.unwrap(), 2);
        sup.stop_all().await.unwrap();
    }

    #[tokio::test]
    async fn sibling_progress_during_backoff() {
        let mut sup = Supervisor::default();
        sup.spawn_process(test_spec("slow", Duration::from_secs(10), &[])).await.unwrap();
        sup.spawn_process(test_spec("fast", Duration::ZERO, &[])).await.unwrap();
        kill_process(&mut sup, 0).await;
        kill_process(&mut sup, 1).await;
        assert_eq!(time::timeout(Duration::from_secs(1), sup.check_and_restart()).await.unwrap().unwrap(), 1);
        sup.stop_all().await.unwrap();
    }

    #[tokio::test]
    async fn restart_exhaustion_is_terminal() {
        let mut sup = Supervisor::default();
        let mut spec = test_spec("exhausted", Duration::ZERO, &[]);
        spec.restart = RestartPolicy::Always { max_restarts: 1, backoff: Duration::ZERO };
        sup.spawn_process(spec).await.unwrap();
        kill_process(&mut sup, 0).await;
        assert_eq!(sup.check_and_restart().await.unwrap(), 1);
        kill_process(&mut sup, 0).await;
        assert_eq!(sup.check_and_restart().await.unwrap(), 0);
        assert_eq!(sup.health()[0].status, ProcessStatus::Failed);
        assert_eq!(sup.check_and_restart().await.unwrap(), 0);
    }

    #[tokio::test]
    async fn exhausted_parent_fails_waiting_child() {
        let mut sup = Supervisor::default();
        let mut parent = test_spec("parent", Duration::ZERO, &[]);
        parent.restart = RestartPolicy::Always { max_restarts: 0, backoff: Duration::ZERO };
        sup.spawn_process(parent).await.unwrap();
        sup.spawn_process(test_spec("child", Duration::ZERO, &["parent"])).await.unwrap();
        kill_process(&mut sup, 0).await;
        kill_process(&mut sup, 1).await;
        assert_eq!(sup.check_and_restart().await.unwrap(), 0);
        let health = sup.health();
        assert_eq!(health[0].status, ProcessStatus::Failed);
        assert_eq!(health[1].status, ProcessStatus::Failed);
        assert!(health[1].last_error.as_deref().unwrap().contains("parent"));
    }

    #[tokio::test]
    async fn backoff_doubles_and_caps_at_sixteen_times_base() {
        let mut sup = Supervisor::default();
        sup.spawn_process(test_spec("backoff", Duration::from_secs(1), &[])).await.unwrap();
        kill_process(&mut sup, 0).await;
        for (count, elapsed, expected) in [(0, 0, 0), (1, 1, 0), (4, 15, 0), (8, 16, 1)] {
            sup.processes[0].state = ProcessState::Backoff {
                exit_code: None,
                restart_count: count,
                observed_at: std::time::Instant::now() - Duration::from_secs(elapsed),
            };
            assert_eq!(sup.check_and_restart().await.unwrap(), expected);
        }
        sup.stop_all().await.unwrap();
    }

    #[tokio::test]
    async fn exited_process_does_not_reset_unobserved_healthy_time() {
        let mut sup = Supervisor::default();
        let mut spec = test_spec("exited", Duration::ZERO, &[]);
        spec.restart = RestartPolicy::Always { max_restarts: 1, backoff: Duration::ZERO };
        sup.spawn_process(spec).await.unwrap();
        if let ProcessState::Running { started_at, restart_count, .. } = &mut sup.processes[0].state {
            *started_at -= Duration::from_secs(60);
            *restart_count = 1;
        }
        kill_process(&mut sup, 0).await;
        assert_eq!(sup.check_and_restart().await.unwrap(), 0);
        assert_eq!(sup.health()[0].status, ProcessStatus::Failed);
    }

    #[tokio::test]
    async fn healthy_runtime_resets_restart_count() {
        let mut sup = Supervisor::default();
        sup.spawn_process(test_spec("healthy", Duration::ZERO, &[])).await.unwrap();
        if let ProcessState::Running { started_at, restart_count, .. } = &mut sup.processes[0].state {
            *started_at -= Duration::from_secs(60);
            *restart_count = 4;
        }
        sup.check_and_restart().await.unwrap();
        assert_eq!(sup.health()[0].restart_count, 0);
        sup.stop_all().await.unwrap();
    }
    #[test]
    fn x11vnc_uses_password_when_env_set() {
        let sup = Supervisor::new(99, 1280, 720).with_vnc_password(Some("s3cret".into()));
        let x = sup
            .process_table()
            .into_iter()
            .find(|p| p.name == "x11vnc-0")
            .unwrap();
        assert!(x.args.windows(2).any(|w| w == ["-passwd", "s3cret"]));
        assert!(!x.args.iter().any(|a| a == "-nopw"));
    }

    #[test]
    fn x11vnc_uses_nopw_when_unset() {
        let sup = Supervisor::new(99, 1280, 720);
        let x = sup
            .process_table()
            .into_iter()
            .find(|p| p.name == "x11vnc-0")
            .unwrap();
        assert!(x.args.iter().any(|a| a == "-nopw"));
        assert!(!x.args.iter().any(|a| a == "-passwd"));
    }

    #[test]
    fn two_screens_produce_two_stacks_on_distinct_ports() {
        let sup = Supervisor::new(99, 1280, 720).with_screens(2);
        let t = sup.process_table();
        assert_eq!(t.len(), 8);
        let vnc: Vec<&ProcessSpec> = t.iter().filter(|p| p.name.starts_with("x11vnc")).collect();
        assert!(vnc[0].args.contains(&"5900".to_string()));
        assert!(vnc[1].args.contains(&"5901".to_string()));
        assert!(
            t.iter()
                .any(|p| p.name == "xvfb-1" && p.args.contains(&":100".to_string()))
        );
    }

    #[test]
    fn test_inject_novnc_banner() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("reach-novnc-test-{nanos}"));
        std::fs::create_dir_all(&dir).unwrap();
        let html_path = dir.join("vnc.html");

        // Missing file returns false without error
        assert!(!inject_novnc_banner(&html_path).unwrap());

        // File with </body> tag gets script injected before </body>
        std::fs::write(
            &html_path,
            "<html><head></head><body><h1>noVNC</h1></body></html>",
        )
        .unwrap();
        assert!(inject_novnc_banner(&html_path).unwrap());

        let injected = std::fs::read_to_string(&html_path).unwrap();
        assert!(injected.contains("reach-takeover-banner"));
        assert!(injected.contains("Hand Back to Agent"));
        assert!(injected.contains("Agent is waiting:"));
        assert!(injected.contains("/agent/screens/"));

        // Idempotent: second injection does nothing
        assert!(!inject_novnc_banner(&html_path).unwrap());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
