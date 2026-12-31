use crate::bash::parse_shell_lc_literal_commands;
#[path = "windows_dangerous_commands.rs"]
mod windows_dangerous_commands;
pub use windows_dangerous_commands::powershell_commands_are_independent;

/// The platform whose command semantics should be used for safety checks.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DangerousCommandPlatform {
    /// POSIX command and path semantics.
    Posix,
    /// Windows command and path semantics.
    Windows,
}

impl DangerousCommandPlatform {
    /// Returns the platform where the classifier is running.
    pub fn host() -> Self {
        if cfg!(windows) {
            Self::Windows
        } else {
            Self::Posix
        }
    }
}

/// Identifies the dangerous-command rule matched by a command invocation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DangerousCommandMatch {
    /// An `rm` invocation includes the force option.
    ForcedRm,
    /// Another dangerous-command rule matched.
    Other,
}

const MAX_DANGEROUS_COMMAND_WRAPPER_DEPTH: usize = 8;

/// Returns the dangerous-command rule matched by an already-tokenized command.
pub fn dangerous_command_match(command: &[String]) -> Option<DangerousCommandMatch> {
    dangerous_command_match_for_platform(command, DangerousCommandPlatform::host())
}

/// Returns the dangerous-command rule matched using the target platform's semantics.
pub fn dangerous_command_match_for_platform(
    command: &[String],
    platform: DangerousCommandPlatform,
) -> Option<DangerousCommandMatch> {
    dangerous_command_match_with_depth(command, /*wrapper_depth*/ 0, platform)
}

fn dangerous_command_match_with_depth(
    command: &[String],
    wrapper_depth: usize,
    platform: DangerousCommandPlatform,
) -> Option<DangerousCommandMatch> {
    if wrapper_depth > MAX_DANGEROUS_COMMAND_WRAPPER_DEPTH {
        return Some(DangerousCommandMatch::Other);
    }

    if let Some(dangerous_match) =
        dangerous_command_match_for_exec(command, wrapper_depth, platform)
    {
        return Some(dangerous_match);
    }

    // Support shell scripts where any literal command might be dangerous,
    // including commands nested in control flow or substitutions.
    if let Some(dangerous_match) = parse_shell_lc_literal_commands(command).and_then(|commands| {
        commands.iter().find_map(|command| {
            dangerous_command_match_with_depth(command, wrapper_depth + 1, platform)
        })
    }) {
        return Some(dangerous_match);
    }

    if platform == DangerousCommandPlatform::Windows
        && windows_dangerous_commands::is_dangerous_command_windows(command)
    {
        return Some(DangerousCommandMatch::Other);
    }

    None
}

/// Returns the PowerShell-specific rule matched using the target platform's semantics.
pub fn dangerous_powershell_words_match(
    command: &[String],
    platform: DangerousCommandPlatform,
) -> Option<DangerousCommandMatch> {
    if platform == DangerousCommandPlatform::Windows {
        windows_dangerous_commands::is_dangerous_powershell_words(command)
            .then_some(DangerousCommandMatch::Other)
    } else {
        None
    }
}

/// Classifies a strictly lowered command from an independent literal PowerShell script.
pub fn dangerous_powershell_literal_words_match(
    command: &[String],
) -> Option<DangerousCommandMatch> {
    windows_dangerous_commands::is_dangerous_powershell_literal_words(command)
        .then_some(DangerousCommandMatch::Other)
}

fn executable_name_lookup_key(raw: &str, platform: DangerousCommandPlatform) -> Option<String> {
    match platform {
        DangerousCommandPlatform::Posix => raw
            .rsplit('/')
            .next()
            .filter(|name| !name.is_empty())
            .map(str::to_owned),
        DangerousCommandPlatform::Windows => {
            let name = raw
                .rsplit(['/', '\\'])
                .next()
                .filter(|name| !name.is_empty())?;
            let name = match name.as_bytes() {
                [drive, b':', ..] if drive.is_ascii_alphabetic() => &name[2..],
                _ => name,
            };
            let name = name.to_ascii_lowercase();
            for suffix in [".exe", ".cmd", ".bat", ".com"] {
                if let Some(stripped) = name.strip_suffix(suffix) {
                    return Some(stripped.to_string());
                }
            }
            (!name.is_empty()).then_some(name)
        }
    }
}

fn dangerous_command_match_for_exec(
    command: &[String],
    wrapper_depth: usize,
    platform: DangerousCommandPlatform,
) -> Option<DangerousCommandMatch> {
    let cmd0 = command
        .first()
        .and_then(|command| executable_name_lookup_key(command, platform));

    match cmd0.as_deref() {
        Some("rm") if rm_args_include_force_option(&command[1..]) => {
            Some(DangerousCommandMatch::ForcedRm)
        }

        // Unwrap sudo options and environment assignments before checking <cmd>.
        Some("sudo") => dangerous_command_match_for_sudo(command, wrapper_depth, platform),

        // Unwrap env options and environment assignments before checking <cmd>.
        Some("env") => dangerous_command_match_for_env(command, wrapper_depth, platform),

        // Unwrap POSIX command unless -v/-V only queries the command path.
        Some("command") => dangerous_command_match_for_command(command, wrapper_depth, platform),

        // Unwrap exec options before checking <cmd>.
        Some("exec") => dangerous_command_match_for_exec_builtin(command, wrapper_depth, platform),

        // A trap action is shell source stored in the first operand.
        Some("trap") => dangerous_command_match_for_trap(command, wrapper_depth, platform),

        // ── anything else ─────────────────────────────────────────────────
        _ => None,
    }
}

fn dangerous_command_match_for_sudo(
    command: &[String],
    wrapper_depth: usize,
    platform: DangerousCommandPlatform,
) -> Option<DangerousCommandMatch> {
    let mut command_index = 1;
    while let Some(argument) = command.get(command_index) {
        if argument == "--" {
            command_index += 1;
            break;
        }
        if argument.starts_with("--")
            && let Some((flag, _)) = argument.split_once('=')
        {
            if matches!(
                flag,
                "--user"
                    | "--group"
                    | "--close-from"
                    | "--chdir"
                    | "--chroot"
                    | "--command-timeout"
                    | "--other-user"
                    | "--host"
                    | "--prompt"
                    | "--role"
                    | "--type"
                    | "--preserve-env"
            ) {
                command_index += 1;
                continue;
            }
            break;
        }
        if matches!(
            argument.as_str(),
            "--user"
                | "--group"
                | "--close-from"
                | "--chdir"
                | "--chroot"
                | "--command-timeout"
                | "--other-user"
                | "--host"
                | "--prompt"
                | "--role"
                | "--type"
                | "-u"
                | "-g"
                | "-C"
                | "-D"
                | "-R"
                | "-T"
                | "-U"
                | "-p"
                | "-r"
                | "-t"
        ) {
            command_index += 2;
            continue;
        }
        if matches!(
            argument.as_str(),
            "--askpass"
                | "--background"
                | "--preserve-env"
                | "--set-home"
                | "--login"
                | "--reset-timestamp"
                | "--non-interactive"
                | "--preserve-groups"
                | "--stdin"
                | "--shell"
        ) {
            command_index += 1;
            continue;
        }
        if let Some(flags) = argument
            .strip_prefix('-')
            .filter(|flags| !flags.is_empty() && !flags.starts_with('-'))
        {
            let mut chars = flags.chars();
            let mut consumed_value = false;
            let mut recognized = true;
            while let Some(ch) = chars.next() {
                match ch {
                    'A' | 'b' | 'E' | 'H' | 'i' | 'k' | 'n' | 'P' | 'S' | 's' => {}
                    'u' | 'g' | 'C' | 'D' | 'R' | 'T' | 'U' | 'p' | 'r' | 't' => {
                        if chars.as_str().is_empty() {
                            consumed_value = true;
                        }
                        break;
                    }
                    _ => {
                        recognized = false;
                        break;
                    }
                }
            }
            if !recognized {
                break;
            }
            command_index += if consumed_value { 2 } else { 1 };
            continue;
        }
        if argument
            .split_once('=')
            .is_some_and(|(name, _)| !name.is_empty() && !name.starts_with('-'))
        {
            command_index += 1;
            continue;
        }
        break;
    }
    dangerous_command_match_with_depth(
        command.get(command_index..).unwrap_or(&[]),
        wrapper_depth + 1,
        platform,
    )
}

fn dangerous_command_match_for_env(
    command: &[String],
    wrapper_depth: usize,
    platform: DangerousCommandPlatform,
) -> Option<DangerousCommandMatch> {
    let mut command_index = 1;
    while let Some(argument) = command.get(command_index) {
        if argument == "--" {
            command_index += 1;
            break;
        }
        if matches!(argument.as_str(), "-i" | "--ignore-environment")
            || argument
                .split_once('=')
                .is_some_and(|(name, _)| !name.is_empty() && !name.starts_with('-'))
        {
            command_index += 1;
            continue;
        }
        if argument.starts_with("--")
            && let Some((flag, value)) = argument.split_once('=')
        {
            match flag {
                "--unset" | "--chdir" => {
                    command_index += 1;
                    continue;
                }
                "--split-string" => {
                    let shell_command = vec!["sh".to_string(), "-c".to_string(), value.to_string()];
                    return dangerous_command_match_with_depth(
                        &shell_command,
                        wrapper_depth + 1,
                        platform,
                    );
                }
                _ => break,
            }
        }
        if matches!(argument.as_str(), "--unset" | "--chdir" | "-u" | "-C") {
            command_index += 2;
            continue;
        }
        if matches!(argument.as_str(), "--split-string" | "-S") {
            let script = command.get(command_index + 1)?;
            let shell_command = vec!["sh".to_string(), "-c".to_string(), script.clone()];
            return dangerous_command_match_with_depth(&shell_command, wrapper_depth + 1, platform);
        }
        if let Some(flags) = argument
            .strip_prefix('-')
            .filter(|flags| !flags.is_empty() && !flags.starts_with('-'))
        {
            let mut chars = flags.chars();
            let mut consumed_value = false;
            let mut split_string = None;
            let mut recognized = true;
            while let Some(ch) = chars.next() {
                match ch {
                    'i' => {}
                    'u' | 'C' => {
                        if chars.as_str().is_empty() {
                            consumed_value = true;
                        }
                        break;
                    }
                    'S' => {
                        split_string = Some(if chars.as_str().is_empty() {
                            command.get(command_index + 1)?
                        } else {
                            chars.as_str()
                        });
                        break;
                    }
                    _ => {
                        recognized = false;
                        break;
                    }
                }
            }
            if !recognized {
                break;
            }
            if let Some(script) = split_string {
                let shell_command = vec!["sh".to_string(), "-c".to_string(), script.to_string()];
                return dangerous_command_match_with_depth(
                    &shell_command,
                    wrapper_depth + 1,
                    platform,
                );
            }
            command_index += if consumed_value { 2 } else { 1 };
            continue;
        }
        break;
    }
    dangerous_command_match_with_depth(
        command.get(command_index..).unwrap_or(&[]),
        wrapper_depth + 1,
        platform,
    )
}

fn dangerous_command_match_for_command(
    command: &[String],
    wrapper_depth: usize,
    platform: DangerousCommandPlatform,
) -> Option<DangerousCommandMatch> {
    let mut command_index = 1;
    while let Some(argument) = command.get(command_index) {
        if argument == "--" {
            command_index += 1;
            break;
        }
        if let Some(flags) = argument
            .strip_prefix('-')
            .filter(|flags| !flags.is_empty() && !flags.starts_with('-'))
        {
            if flags.contains('v') || flags.contains('V') {
                return None;
            }
            if flags.bytes().all(|b| b == b'p') {
                command_index += 1;
                continue;
            }
            return None;
        }
        if argument.starts_with('-') && argument != "-" {
            return None;
        }
        break;
    }
    dangerous_command_match_with_depth(
        command.get(command_index..).unwrap_or(&[]),
        wrapper_depth + 1,
        platform,
    )
}

fn dangerous_command_match_for_exec_builtin(
    command: &[String],
    wrapper_depth: usize,
    platform: DangerousCommandPlatform,
) -> Option<DangerousCommandMatch> {
    let mut command_index = 1;
    while let Some(argument) = command.get(command_index) {
        if argument == "--" {
            command_index += 1;
            break;
        }
        if let Some(flags) = argument
            .strip_prefix('-')
            .filter(|flags| !flags.is_empty() && !flags.starts_with('-'))
        {
            let mut chars = flags.chars();
            let mut consumed_value = false;
            while let Some(ch) = chars.next() {
                match ch {
                    'c' | 'l' => {}
                    'a' => {
                        if chars.as_str().is_empty() {
                            consumed_value = true;
                        }
                        break;
                    }
                    _ => return None,
                }
            }
            command_index += if consumed_value { 2 } else { 1 };
            continue;
        }
        if argument.starts_with('-') && argument != "-" {
            return None;
        }
        break;
    }
    dangerous_command_match_with_depth(
        command.get(command_index..).unwrap_or(&[]),
        wrapper_depth + 1,
        platform,
    )
}

fn dangerous_command_match_for_trap(
    command: &[String],
    wrapper_depth: usize,
    platform: DangerousCommandPlatform,
) -> Option<DangerousCommandMatch> {
    let mut action_index = 1;
    if command
        .get(action_index)
        .is_some_and(|argument| argument == "--")
    {
        action_index += 1;
    }
    let action = command
        .get(action_index)
        .filter(|action| !action.starts_with('-'))?;
    let shell_command = vec!["sh".to_string(), "-c".to_string(), action.clone()];
    dangerous_command_match_with_depth(&shell_command, wrapper_depth + 1, platform)
}

fn rm_args_include_force_option(args: &[String]) -> bool {
    args.iter()
        .take_while(|arg| arg.as_str() != "--")
        .any(|arg| {
            arg == "--force"
                || arg
                    .strip_prefix('-')
                    .is_some_and(|flags| !flags.starts_with('-') && flags.contains('f'))
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use pretty_assertions::assert_eq;

    fn vec_str(items: &[&str]) -> Vec<String> {
        items.iter().map(std::string::ToString::to_string).collect()
    }

    #[test]
    fn rm_rf_is_dangerous() {
        assert_eq!(
            dangerous_command_match(&vec_str(&["rm", "-rf", "/"])),
            Some(DangerousCommandMatch::ForcedRm)
        );
    }

    #[test]
    fn rm_f_is_dangerous() {
        assert_eq!(
            dangerous_command_match(&vec_str(&["rm", "-f", "/"])),
            Some(DangerousCommandMatch::ForcedRm)
        );
    }

    #[test]
    fn forced_rm_variants_are_dangerous() {
        for command in [
            vec_str(&["/bin/rm", "-fr", "/tmp/example"]),
            vec_str(&["rm", "-r", "-f", "/tmp/example"]),
            vec_str(&["rm", "--force", "/tmp/example"]),
            vec_str(&["rm", "/tmp/example", "-f"]),
            vec_str(&["sudo", "rm", "-rf", "/tmp/example"]),
            vec_str(&["sudo", "--", "rm", "-rf", "/tmp/example"]),
            vec_str(&["sudo", "-u", "root", "rm", "-rf", "/tmp/example"]),
            vec_str(&["sudo", "-uroot", "rm", "-rf", "/tmp/example"]),
            vec_str(&["sudo", "--user=root", "rm", "-rf", "/tmp/example"]),
            vec_str(&["sudo", "-n", "rm", "-rf", "/tmp/example"]),
            vec_str(&["sudo", "-nH", "rm", "-rf", "/tmp/example"]),
            vec_str(&["sudo", "FOO=1", "rm", "-rf", "/tmp/example"]),
            vec_str(&["env", "TARGET=/tmp/example", "rm", "-rf", "/tmp/example"]),
            vec_str(&["env", "-u", "FOO", "rm", "-rf", "/tmp/example"]),
            vec_str(&["env", "-uFOO", "rm", "-rf", "/tmp/example"]),
            vec_str(&["env", "--unset=FOO", "rm", "-rf", "/tmp/example"]),
            vec_str(&["env", "-C", "/tmp", "rm", "-rf", "/tmp/example"]),
            vec_str(&["env", "--chdir=/tmp", "rm", "-rf", "/tmp/example"]),
            vec_str(&["env", "-S", "rm -rf /tmp/example"]),
            vec_str(&["env", "--split-string=rm -rf /tmp/example"]),
            vec_str(&["command", "rm", "-rf", "/tmp/example"]),
            vec_str(&["command", "-p", "--", "rm", "-rf", "/tmp/example"]),
            vec_str(&["exec", "rm", "-rf", "/tmp/example"]),
            vec_str(&[
                "exec",
                "-c",
                "-a",
                "fake",
                "--",
                "rm",
                "-rf",
                "/tmp/example",
            ]),
        ] {
            assert_eq!(
                dangerous_command_match(&command),
                Some(DangerousCommandMatch::ForcedRm),
                "{command:?}"
            );
        }
    }

    #[test]
    fn deeply_nested_command_wrappers_fail_closed() {
        for (depth, expected) in [
            (
                MAX_DANGEROUS_COMMAND_WRAPPER_DEPTH,
                DangerousCommandMatch::ForcedRm,
            ),
            (
                MAX_DANGEROUS_COMMAND_WRAPPER_DEPTH + 1,
                DangerousCommandMatch::Other,
            ),
        ] {
            let command = std::iter::repeat_n("env", depth)
                .chain(["rm", "-rf", "/tmp/example"])
                .map(str::to_owned)
                .collect::<Vec<_>>();

            assert_eq!(dangerous_command_match(&command), Some(expected));
        }
    }

    #[test]
    fn forced_rm_in_complex_shell_syntax_is_dangerous() {
        for script in [
            "printf x | rm -rf /tmp/example",
            "if test -d /tmp/example; then rm --force /tmp/example; fi",
            "rm -rf \"$TARGET\" >/dev/null",
            "for target in /tmp/a /tmp/b; do rm -r -f \"$target\"; done",
            "echo \"$(rm -rf /tmp/example)\"",
            "bash -c 'rm -rf /tmp/example'",
            "trap 'rm -rf /tmp/example' EXIT",
            "for a in '-C5a25KeRr' '--' '--json' '--bogus'; do HOME=$(mktemp -d) MDE_URL=http://127.0.0.1:1 MDE_TOKEN=x node cli/mde.cjs ls \"$a\" >/tmp/mde-review-out 2>/tmp/mde-review-err; code=$?; printf '%s\\t%s\\t%s\\n' \"$a\" \"$code\" \"$(tr '\\n' ' ' </tmp/mde-review-err)\"; rm -rf \"$HOME\"; done",
        ] {
            let command = vec_str(&["bash", "-lc", script]);
            assert_eq!(
                dangerous_command_match(&command),
                Some(DangerousCommandMatch::ForcedRm),
                "{script}"
            );
        }
    }

    #[test]
    fn non_forced_or_non_literal_rm_is_not_dangerous() {
        for command in [
            vec_str(&["rm", "-r", "/tmp/example"]),
            vec_str(&["rm", "--", "-f"]),
            vec_str(&["bash", "-lc", "echo 'rm -rf /tmp/example'"]),
            vec_str(&["bash", "-lc", "cmd=rm; $cmd -rf /tmp/example"]),
            vec_str(&["bash", "-lc", "if then rm -rf /tmp/example"]),
            vec_str(&["env", "TARGET=/tmp/example", "rm", "-r", "/tmp/example"]),
            vec_str(&["env", "-u"]),
            vec_str(&["env", "-S"]),
            vec_str(&["sudo", "-u"]),
            vec_str(&["command", "-v", "rm", "-rf", "/tmp/example"]),
            vec_str(&["command", "-V", "rm", "-rf", "/tmp/example"]),
            vec_str(&["exec", "-a"]),
            vec_str(&["env", "-S", "echo rm -rf /tmp/example"]),
            vec_str(&["bash", "-lc", "trap 'echo rm -rf /tmp/example' EXIT"]),
        ] {
            assert_eq!(dangerous_command_match(&command), None, "{command:?}");
        }
    }

    #[test]
    fn direct_powershell_words_return_other_match_on_windows() {
        let command = vec_str(&["Remove-Item", "test", "-Force"]);

        if cfg!(windows) {
            assert_eq!(
                dangerous_powershell_words_match(&command, DangerousCommandPlatform::host()),
                Some(DangerousCommandMatch::Other)
            );
        } else {
            assert_eq!(
                dangerous_powershell_words_match(&command, DangerousCommandPlatform::host()),
                None
            );
        }
    }
}
