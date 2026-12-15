//! Shell completions and the manual page, generated from the command-line definition.

use std::io::Write;

use clap::Subcommand;
use clap_complete::Shell;

#[derive(Subcommand)]
pub enum PrintCommand {
    /// Print a shell completion script to stdout.
    Completions {
        #[arg(value_enum)]
        shell: Shell,
    },
    /// Print the manual page (roff) to stdout.
    Man,
}

impl PrintCommand {
    /// Writes the requested text for `command`, the program's complete command-line definition.
    pub fn print(self, mut command: clap::Command, out: &mut impl Write) -> std::io::Result<()> {
        match self {
            Self::Completions { shell } => {
                let name = command.get_name().to_owned();
                clap_complete::generate(shell, &mut command, name, out);
                Ok(())
            }
            Self::Man => clap_mangen::Man::new(command).render(out),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    fn printed(request: PrintCommand) -> String {
        let mut out = Vec::new();
        request.print(crate::Cli::command(), &mut out).expect("generated text");
        String::from_utf8(out).expect("UTF-8 text")
    }

    #[test]
    fn generated_documentation_reflects_the_real_command_line() {
        let bash = printed(PrintCommand::Completions { shell: Shell::Bash });
        assert!(
            bash.contains("--edge-ip-version")
                && bash.contains("--health-addr")
                && bash.contains("--health-file")
                && bash.contains("--json")
                && bash.contains("service")
                && bash.contains("install")
                && bash.contains("uninstall")
                && bash.contains("--user")
                && bash.contains("--no-start")
                && bash.contains("cleanup")
                && bash.contains("forward")
                && bash.contains("--http-strip")
                && bash.contains("--http-host-header")
                && bash.contains("--http-no-tls-verify")
                && bash.contains("--http-ca-file")
                && bash.contains("--http-origin-server-name")
                && bash.contains("--config")
                && bash.contains("--tcp")
                && bash.contains("keygen")
                && bash.contains("token")
                && bash.contains("policy")
                && bash.contains("--access-policy")
                && bash.contains("--allow-tcp-email")
                && bash.contains("--token-file")
                && bash.contains("--key-file")
                && bash.contains("--login")
                && bash.contains("--no-auth")
                && bash.contains("--no-browser")
                && bash.contains("--e2e")
                && bash.contains("--e2e-key-file")
                && bash.contains("--e2e-pubkey")
                && bash.contains("--e2e-pubkey-file")
                && bash.contains("--type")
                && bash.contains("login")
                && bash.contains("logout"),
            "{bash}"
        );
        let page = printed(PrintCommand::Man);
        assert!(
            page.contains(".TH flareway")
                && page.contains("serve")
                && page.contains("proxy")
                && page.contains("forward")
                && page.contains("keygen")
                && page.contains("token")
                && page.contains("policy")
                && page.contains("login")
                && page.contains("logout")
                && page.contains("service"),
            "{page}"
        );
    }
}
