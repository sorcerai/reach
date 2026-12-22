use clap::Args;
use reach_cli::config::ReachConfig;
use reach_cli::docker::DockerClient;

#[derive(Args)]
pub struct ExecArgs {
    /// Sandbox name or container ID
    pub target: String,

    /// Attach standard input
    #[arg(short, long)]
    pub interactive: bool,

    /// Environment variable (KEY=VALUE)
    #[arg(short, long, value_name = "KEY=VALUE")]
    pub env: Vec<String>,

    /// Working directory inside the container
    #[arg(short = 'w', long)]
    pub workdir: Option<String>,

    /// User inside the container
    #[arg(short, long)]
    pub user: Option<String>,

    /// Command to execute
    #[arg(last = true)]
    pub command: Vec<String>,
}

pub async fn run(args: ExecArgs) -> anyhow::Result<()> {
    anyhow::ensure!(!args.command.is_empty(), "no command specified");

    let cfg = ReachConfig::load();
    let docker = DockerClient::new(cfg.docker.socket_path())?;
    let code = docker
        .exec_with_options(
            &args.target,
            &args.command,
            &reach_cli::docker::ExecOptions {
                interactive: args.interactive,
                env: args.env,
                workdir: args.workdir,
                user: args.user,
            },
            &mut std::io::stdout(),
            &mut std::io::stderr(),
        )
        .await?;
    std::process::exit(i32::from(code));
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[derive(Parser)]
    struct Cli {
        #[command(flatten)]
        exec: ExecArgs,
    }

    #[test]
    fn parses_exec_options() {
        let args = Cli::try_parse_from([
            "reach", "-i", "-e", "A=1", "--env", "B=2", "-w", "/tmp", "-u", "bob",
            "demo", "--", "cat",
        ]).unwrap().exec;
        assert!(args.interactive);
        assert_eq!(args.env, ["A=1", "B=2"]);
        assert_eq!(args.workdir.as_deref(), Some("/tmp"));
        assert_eq!(args.user.as_deref(), Some("bob"));
        assert_eq!(args.command, ["cat"]);
    }
}
