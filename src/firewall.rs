//! Cross-platform kernel RST suppression for raw fake-TCP.
//!
//! Installs scoped, idempotent firewall rules that prevent the host OS TCP
//! stack from emitting spurious RST packets for fake-TCP flows, and removes
//! those rules automatically when [`FirewallGuard`] is dropped.

use std::net::{IpAddr, SocketAddr};
use std::process::{Command, Stdio};

/// Target endpoints and scoping metadata for fake-TCP firewall rules.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FirewallSpec {
    pub ports: Vec<u16>,
    pub ipv4: bool,
    pub ipv6: bool,
    pub is_server: bool,
    pub tag: String,
    pub local_ips: Vec<IpAddr>,
    pub remotes: Vec<SocketAddr>,
}

impl FirewallSpec {
    pub fn new(ports: Vec<u16>, ipv4: bool, ipv6: bool, is_server: bool) -> Self {
        let tag = format!("kaze_faketcp_{}", std::process::id());
        Self::with_tag(ports, ipv4, ipv6, is_server, tag)
    }

    pub fn with_tag(
        mut ports: Vec<u16>,
        ipv4: bool,
        ipv6: bool,
        is_server: bool,
        tag: impl Into<String>,
    ) -> Self {
        ports.retain(|&p| p != 0);
        ports.sort_unstable();
        ports.dedup();
        let raw_tag = tag.into();
        let sanitized: String = raw_tag
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let tag = if sanitized.is_empty() {
            "kaze_faketcp".to_string()
        } else {
            sanitized
        };
        Self {
            ports,
            ipv4,
            ipv6,
            is_server,
            tag,
            local_ips: Vec::new(),
            remotes: Vec::new(),
        }
    }

    pub fn with_scope(mut self, mut local_ips: Vec<IpAddr>, mut remotes: Vec<SocketAddr>) -> Self {
        local_ips.retain(|ip| !ip.is_unspecified());
        local_ips.sort();
        local_ips.dedup();
        remotes.sort();
        remotes.dedup();
        self.local_ips = local_ips;
        self.remotes = remotes;
        self
    }

    pub fn is_empty(&self) -> bool {
        self.ports.is_empty() || (!self.ipv4 && !self.ipv6)
    }
}

/// Pure representation of an external firewall CLI invocation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommandSpec {
    pub program: String,
    pub args: Vec<String>,
}

impl CommandSpec {
    pub fn new(program: impl Into<String>, args: Vec<String>) -> Self {
        Self {
            program: program.into(),
            args,
        }
    }
}

/// Pure representation of a single iptables / ip6tables rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IptablesRule {
    pub program: String,
    pub table: String,
    pub chain: String,
    pub rule_args: Vec<String>,
}

impl IptablesRule {
    pub fn check_cmd(&self) -> CommandSpec {
        let mut args = vec![
            "-t".to_string(),
            self.table.clone(),
            "-C".to_string(),
            self.chain.clone(),
        ];
        args.extend(self.rule_args.iter().cloned());
        CommandSpec::new(self.program.clone(), args)
    }

    pub fn install_cmd(&self) -> CommandSpec {
        let mut args = vec![
            "-t".to_string(),
            self.table.clone(),
            "-I".to_string(),
            self.chain.clone(),
            "1".to_string(),
        ];
        args.extend(self.rule_args.iter().cloned());
        CommandSpec::new(self.program.clone(), args)
    }

    pub fn delete_cmd(&self) -> CommandSpec {
        let mut args = vec![
            "-t".to_string(),
            self.table.clone(),
            "-D".to_string(),
            self.chain.clone(),
        ];
        args.extend(self.rule_args.iter().cloned());
        CommandSpec::new(self.program.clone(), args)
    }
}

fn format_nft_ports(ports: &[u16]) -> String {
    if ports.len() == 1 {
        ports[0].to_string()
    } else {
        let items: Vec<String> = ports.iter().map(u16::to_string).collect();
        format!("{{ {} }}", items.join(", "))
    }
}

/// Build an idempotent `nft -f -` script that disables conntrack on fake-TCP
/// ports and drops kernel-generated outgoing RST packets.
pub fn build_nft_install_script(spec: &FirewallSpec) -> Option<String> {
    if spec.is_empty() {
        return None;
    }
    let table = &spec.tag;
    let ports = format_nft_ports(&spec.ports);
    let proto_prefix = match (spec.ipv4, spec.ipv6) {
        (true, true) => "",
        (true, false) => "meta nfproto ipv4 ",
        (false, true) => "meta nfproto ipv6 ",
        (false, false) => return None,
    };
    Some(format!(
        "add table inet {table}\n\
         flush table inet {table}\n\
         add chain inet {table} prerouting {{ type filter hook prerouting priority raw; policy accept; }}\n\
         add chain inet {table} output_raw {{ type filter hook output priority raw; policy accept; }}\n\
         add chain inet {table} output_filter {{ type filter hook output priority filter; policy accept; }}\n\
         add rule inet {table} prerouting {proto_prefix}tcp dport {ports} notrack\n\
         add rule inet {table} output_raw {proto_prefix}tcp sport {ports} notrack\n\
         add rule inet {table} output_filter {proto_prefix}tcp sport {ports} tcp flags & rst == rst drop\n"
    ))
}

/// Build the `nft -f -` script that removes the scoped fake-TCP table.
pub fn build_nft_cleanup_script(tag: &str) -> String {
    format!("delete table inet {tag}\n")
}

/// Build idempotent iptables / ip6tables rules for Linux fallback.
pub fn build_iptables_rules(spec: &FirewallSpec) -> Vec<IptablesRule> {
    if spec.is_empty() {
        return Vec::new();
    }
    let mut programs = Vec::new();
    if spec.ipv4 {
        programs.push("iptables");
    }
    if spec.ipv6 {
        programs.push("ip6tables");
    }
    let mut rules = Vec::new();
    for prog in programs {
        for &port in &spec.ports {
            let port_str = port.to_string();
            rules.push(IptablesRule {
                program: prog.to_string(),
                table: "raw".to_string(),
                chain: "PREROUTING".to_string(),
                rule_args: vec![
                    "-p".into(),
                    "tcp".into(),
                    "--dport".into(),
                    port_str.clone(),
                    "-m".into(),
                    "comment".into(),
                    "--comment".into(),
                    spec.tag.clone(),
                    "-j".into(),
                    "NOTRACK".into(),
                ],
            });
            rules.push(IptablesRule {
                program: prog.to_string(),
                table: "raw".to_string(),
                chain: "OUTPUT".to_string(),
                rule_args: vec![
                    "-p".into(),
                    "tcp".into(),
                    "--sport".into(),
                    port_str.clone(),
                    "-m".into(),
                    "comment".into(),
                    "--comment".into(),
                    spec.tag.clone(),
                    "-j".into(),
                    "NOTRACK".into(),
                ],
            });
            rules.push(IptablesRule {
                program: prog.to_string(),
                table: "filter".to_string(),
                chain: "OUTPUT".to_string(),
                rule_args: vec![
                    "-p".into(),
                    "tcp".into(),
                    "--sport".into(),
                    port_str,
                    "--tcp-flags".into(),
                    "RST".into(),
                    "RST".into(),
                    "-m".into(),
                    "comment".into(),
                    "--comment".into(),
                    spec.tag.clone(),
                    "-j".into(),
                    "DROP".into(),
                ],
            });
        }
    }
    rules
}

fn sanitize_rule_token(value: &str) -> String {
    value
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect()
}

fn concrete_local_ips(spec: &FirewallSpec) -> Vec<IpAddr> {
    spec.local_ips
        .iter()
        .copied()
        .filter(|ip| ip.is_ipv4() == spec.ipv4 || ip.is_ipv6() == spec.ipv6)
        .filter(|ip| (ip.is_ipv4() && spec.ipv4) || (ip.is_ipv6() && spec.ipv6))
        .collect()
}

/// Return true when a TCP listener already occupies `port` on the given local IPs.
pub fn tcp_port_has_listener(port: u16, local_ips: &[IpAddr], ipv4: bool, ipv6: bool) -> bool {
    let mut candidates = Vec::new();
    if local_ips.is_empty() {
        if ipv4 {
            candidates.push(SocketAddr::from(([0, 0, 0, 0], port)));
        }
        if ipv6 {
            candidates.push(SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 0], port)));
        }
    } else {
        for ip in local_ips {
            candidates.push(SocketAddr::new(*ip, port));
        }
    }
    candidates
        .into_iter()
        .any(|addr| std::net::TcpListener::bind(addr).is_err())
}

/// Build Windows `netsh advfirewall firewall` commands with unique rule names.
pub fn build_netsh_install_commands(spec: &FirewallSpec) -> Vec<(String, CommandSpec)> {
    if spec.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let local_ips = concrete_local_ips(spec);
    for &port in &spec.ports {
        let scopes: Vec<(Option<IpAddr>, Option<SocketAddr>)> = if spec.remotes.is_empty() {
            if local_ips.is_empty() {
                vec![(None, None)]
            } else {
                local_ips
                    .iter()
                    .copied()
                    .map(|ip| (Some(ip), None))
                    .collect()
            }
        } else {
            let mut pairs = Vec::new();
            for remote in &spec.remotes {
                if local_ips.is_empty() {
                    pairs.push((None, Some(*remote)));
                } else {
                    for ip in &local_ips {
                        if ip.is_ipv4() == remote.is_ipv4() {
                            pairs.push((Some(*ip), Some(*remote)));
                        }
                    }
                }
            }
            pairs
        };
        for (local_ip, remote) in scopes {
            let mut name = format!("KazeFakeTcp_{}_in_{port}", spec.tag);
            if let Some(ip) = local_ip {
                name.push_str(&format!("_lip_{}", sanitize_rule_token(&ip.to_string())));
            }
            if let Some(remote) = remote {
                name.push_str(&format!(
                    "_rip_{}_rp_{}",
                    sanitize_rule_token(&remote.ip().to_string()),
                    remote.port()
                ));
            }
            let mut args = vec![
                "advfirewall".into(),
                "firewall".into(),
                "add".into(),
                "rule".into(),
                format!("name={name}"),
                "dir=in".into(),
                "action=block".into(),
                "protocol=TCP".into(),
                format!("localport={port}"),
            ];
            if let Some(ip) = local_ip {
                args.push(format!("localip={ip}"));
            }
            if let Some(remote) = remote {
                args.push(format!("remoteip={}", remote.ip()));
                args.push(format!("remoteport={}", remote.port()));
            }
            out.push((name, CommandSpec::new("netsh", args)));
        }
    }
    out
}

/// Parse `pfctl -s info` output and report whether PF is enabled.
pub fn pf_status_enabled(info: &str) -> bool {
    info.lines().any(|line| {
        let trimmed = line.trim();
        trimmed.eq_ignore_ascii_case("Status: Enabled")
            || trimmed.to_ascii_lowercase().starts_with("status: enabled")
    })
}

/// Return true when the main PF ruleset evaluates the named anchor.
pub fn pf_ruleset_evaluates_anchor(rules: &str, tag: &str) -> bool {
    let quoted = format!("anchor \"{tag}\"");
    let bare = format!("anchor {tag}");
    rules.lines().any(|line| {
        let trimmed = line.trim();
        trimmed.contains(&quoted)
            || trimmed.split_whitespace().eq(["anchor", tag])
            || trimmed.contains(&bare)
    })
}

/// Build Windows `netsh advfirewall firewall delete rule` cleanup commands.
pub fn build_netsh_cleanup_commands(rule_names: &[String]) -> Vec<CommandSpec> {
    rule_names
        .iter()
        .map(|name| {
            CommandSpec::new(
                "netsh",
                vec![
                    "advfirewall".into(),
                    "firewall".into(),
                    "delete".into(),
                    "rule".into(),
                    format!("name={name}"),
                ],
            )
        })
        .collect()
}

/// Build macOS `pf` anchor rules that drop outgoing kernel RST packets on fake-TCP ports.
pub fn build_pf_install_script(spec: &FirewallSpec) -> Option<String> {
    if spec.is_empty() {
        return None;
    }
    let mut lines = Vec::new();
    for &port in &spec.ports {
        if spec.ipv4 {
            lines.push(format!(
                "block drop out quick inet proto tcp from any port {port} flags R/R"
            ));
        }
        if spec.ipv6 {
            lines.push(format!(
                "block drop out quick inet6 proto tcp from any port {port} flags R/R"
            ));
        }
    }
    if lines.is_empty() {
        None
    } else {
        Some(format!("{}\n", lines.join("\n")))
    }
}

/// Build macOS `pfctl` cleanup command for a scoped anchor.
pub fn build_pf_cleanup_command(anchor: &str) -> CommandSpec {
    CommandSpec::new(
        "pfctl",
        vec!["-a".into(), anchor.into(), "-F".into(), "all".into()],
    )
}

/// Human-readable manual fallback hint printed when automatic installation fails.
pub fn manual_firewall_hint(spec: &FirewallSpec) -> String {
    if spec.is_empty() {
        return String::new();
    }
    #[cfg(target_os = "linux")]
    if let Some(script) = build_nft_install_script(spec) {
        return format!("sudo nft -f - <<'EOF'\n{script}EOF");
    }
    #[cfg(windows)]
    {
        let cmds: Vec<String> = build_netsh_install_commands(spec)
            .into_iter()
            .map(|(_, c)| format!("{} {}", c.program, c.args.join(" ")))
            .collect();
        if !cmds.is_empty() {
            return cmds.join(" && ");
        }
    }
    #[cfg(target_os = "macos")]
    if let Some(script) = build_pf_install_script(spec) {
        return format!("sudo pfctl -a {} -f - <<'EOF'\n{script}EOF", spec.tag);
    }
    let ports = format_nft_ports(&spec.ports);
    format!("configure host firewall to drop outgoing TCP RST on port(s) {ports}")
}

#[allow(dead_code)]
enum ActiveBackend {
    Nft { tag: String },
    Iptables { rules: Vec<IptablesRule> },
    Netsh { rule_names: Vec<String> },
    Pf { anchor: String },
}

/// RAII guard that removes installed fake-TCP firewall rules on drop.
pub struct FirewallGuard {
    backend: Option<ActiveBackend>,
}

impl FirewallGuard {
    pub fn inactive() -> Self {
        Self { backend: None }
    }

    pub fn is_active(&self) -> bool {
        self.backend.is_some()
    }

    pub fn backend_name(&self) -> &'static str {
        match &self.backend {
            Some(ActiveBackend::Nft { .. }) => "nftables",
            Some(ActiveBackend::Iptables { .. }) => "iptables",
            Some(ActiveBackend::Netsh { .. }) => "netsh",
            Some(ActiveBackend::Pf { .. }) => "pf",
            None => "none",
        }
    }

    /// Install platform-appropriate RST suppression rules.
    ///
    /// Never panics: if privileges or firewall binaries are missing, logs a
    /// clear warning with manual rules and returns an inactive guard.
    pub fn install(spec: FirewallSpec) -> Self {
        if spec.is_empty() {
            return Self::inactive();
        }
        match install_platform(&spec) {
            Ok(backend) => {
                let guard = Self {
                    backend: Some(backend),
                };
                eprintln!(
                    "[kaze] auto-firewall active ({}, ports={:?}, tag={})",
                    guard.backend_name(),
                    spec.ports,
                    spec.tag
                );
                guard
            }
            Err(err) => {
                let hint = manual_firewall_hint(&spec);
                eprintln!(
                    "[kaze] warning: auto-firewall skipped ({err}); raw fake-TCP may see kernel RSTs. Manual rule:\n{hint}"
                );
                Self::inactive()
            }
        }
    }

    /// Idempotently remove any installed firewall rules.
    pub fn cleanup(&mut self) {
        let Some(backend) = self.backend.take() else {
            return;
        };
        cleanup_backend(backend);
    }
}

impl Drop for FirewallGuard {
    fn drop(&mut self) {
        self.cleanup();
    }
}

#[allow(dead_code)]
fn run_command_output(program: &str, args: &[&str]) -> Result<String, String> {
    let out = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| format!("failed to spawn {program}: {e}"))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        let stderr = String::from_utf8_lossy(&out.stderr);
        Err(format!(
            "{program} exited with {}: {}",
            out.status,
            stderr.trim()
        ))
    }
}

#[allow(dead_code)]
fn run_command(spec: &CommandSpec) -> Result<(), String> {
    let out = Command::new(&spec.program)
        .args(&spec.args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| format!("failed to spawn {}: {e}", spec.program))?;
    if out.status.success() {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&out.stderr);
        Err(format!(
            "{} exited with {}: {}",
            spec.program,
            out.status,
            stderr.trim()
        ))
    }
}

#[allow(dead_code)]
fn run_command_with_stdin(program: &str, args: &[&str], stdin_data: &str) -> Result<(), String> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to spawn {program}: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        use std::io::Write;
        stdin
            .write_all(stdin_data.as_bytes())
            .map_err(|e| format!("failed to write {program} stdin: {e}"))?;
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("failed to wait for {program}: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&out.stderr);
        Err(format!(
            "{program} exited with {}: {}",
            out.status,
            stderr.trim()
        ))
    }
}

#[cfg(target_os = "linux")]
fn install_platform(spec: &FirewallSpec) -> Result<ActiveBackend, String> {
    let mut nft_err = String::new();
    if let Some(script) = build_nft_install_script(spec) {
        match run_command_with_stdin("nft", &["-f", "-"], &script) {
            Ok(()) => {
                return Ok(ActiveBackend::Nft {
                    tag: spec.tag.clone(),
                });
            }
            Err(e) => {
                nft_err = e;
            }
        }
    }

    let rules = build_iptables_rules(spec);
    let mut installed = Vec::new();
    for rule in rules {
        if run_command(&rule.check_cmd()).is_ok() {
            installed.push(rule);
            continue;
        }
        match run_command(&rule.install_cmd()) {
            Ok(()) => installed.push(rule),
            Err(ipt_err) => {
                for prev in installed.into_iter().rev() {
                    let _ = run_command(&prev.delete_cmd());
                }
                return Err(format!(
                    "nft failed ({nft_err}); iptables fallback failed ({ipt_err})"
                ));
            }
        }
    }
    Ok(ActiveBackend::Iptables { rules: installed })
}

#[cfg(windows)]
fn install_platform(spec: &FirewallSpec) -> Result<ActiveBackend, String> {
    if spec.is_server {
        for &port in &spec.ports {
            if tcp_port_has_listener(port, &spec.local_ips, spec.ipv4, spec.ipv6) {
                eprintln!(
                    "[kaze] warning: skip auto-firewall on TCP port {port}; an unrelated listener already occupies it"
                );
                return Err(format!(
                    "refusing to install Windows fake-TCP firewall rules on occupied port {port}"
                ));
            }
        }
    }
    let commands = build_netsh_install_commands(spec);
    let mut installed = Vec::new();
    for (name, cmd) in commands {
        let _ = run_command(&CommandSpec::new(
            "netsh",
            vec![
                "advfirewall".into(),
                "firewall".into(),
                "delete".into(),
                "rule".into(),
                format!("name={name}"),
            ],
        ));
        match run_command(&cmd) {
            Ok(()) => installed.push(name),
            Err(e) => {
                for del in build_netsh_cleanup_commands(&installed) {
                    let _ = run_command(&del);
                }
                return Err(e);
            }
        }
    }
    Ok(ActiveBackend::Netsh {
        rule_names: installed,
    })
}

#[cfg(target_os = "macos")]
fn install_platform(spec: &FirewallSpec) -> Result<ActiveBackend, String> {
    let Some(script) = build_pf_install_script(spec) else {
        return Err("no pf rules generated".into());
    };
    let info = run_command_output("pfctl", &["-s", "info"])?;
    if !pf_status_enabled(&info) {
        return Err("pf is disabled; refusing to report auto-firewall active".into());
    }
    run_command_with_stdin("pfctl", &["-a", &spec.tag, "-f", "-"], &script)?;
    let rules = match run_command_output("pfctl", &["-sr"]) {
        Ok(rules) => rules,
        Err(err) => {
            let _ = run_command(&build_pf_cleanup_command(&spec.tag));
            return Err(format!(
                "pfctl -sr failed after loading anchor {}: {err}",
                spec.tag
            ));
        }
    };
    if !pf_ruleset_evaluates_anchor(&rules, &spec.tag) {
        let _ = run_command(&build_pf_cleanup_command(&spec.tag));
        return Err(format!(
            "pf main ruleset does not evaluate anchor {}; refusing to report auto-firewall active",
            spec.tag
        ));
    }
    Ok(ActiveBackend::Pf {
        anchor: spec.tag.clone(),
    })
}

#[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
fn install_platform(_spec: &FirewallSpec) -> Result<ActiveBackend, String> {
    Err("auto-firewall is not implemented on this OS".into())
}

fn cleanup_backend(backend: ActiveBackend) {
    match backend {
        ActiveBackend::Nft { tag } => {
            let script = build_nft_cleanup_script(&tag);
            let _ = run_command_with_stdin("nft", &["-f", "-"], &script);
        }
        ActiveBackend::Iptables { rules } => {
            for rule in rules.into_iter().rev() {
                let _ = run_command(&rule.delete_cmd());
            }
        }
        ActiveBackend::Netsh { rule_names } => {
            for cmd in build_netsh_cleanup_commands(&rule_names) {
                let _ = run_command(&cmd);
            }
        }
        ActiveBackend::Pf { anchor } => {
            let _ = run_command(&build_pf_cleanup_command(&anchor));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spec_deduplicates_sorts_and_drops_port_zero() {
        let spec = FirewallSpec::with_tag(
            vec![9001, 0, 443, 9001, 8443],
            true,
            true,
            true,
            "kaze-test.1",
        );
        assert_eq!(spec.ports, vec![443, 8443, 9001]);
        assert_eq!(spec.tag, "kaze_test_1");
        assert!(!spec.is_empty());

        let empty = FirewallSpec::with_tag(vec![0], true, false, false, "tag");
        assert!(empty.is_empty());
    }

    #[test]
    fn linux_nft_script_handles_single_multi_and_families() {
        let v4_single = FirewallSpec::with_tag(vec![443], true, false, true, "kaze_t1");
        let script = build_nft_install_script(&v4_single).unwrap();
        assert!(script.contains("add table inet kaze_t1"));
        assert!(script.contains("flush table inet kaze_t1"));
        assert!(script.contains("meta nfproto ipv4 tcp dport 443 notrack"));
        assert!(script.contains("meta nfproto ipv4 tcp sport 443 notrack"));
        assert!(script.contains("meta nfproto ipv4 tcp sport 443 tcp flags & rst == rst drop"));

        let dual_multi = FirewallSpec::with_tag(vec![9000, 9001], true, true, true, "kaze_t2");
        let script2 = build_nft_install_script(&dual_multi).unwrap();
        assert!(!script2.contains("meta nfproto"));
        assert!(script2.contains("tcp dport { 9000, 9001 } notrack"));
        assert!(script2.contains("tcp sport { 9000, 9001 } tcp flags & rst == rst drop"));

        let v6_only = FirewallSpec::with_tag(vec![443], false, true, false, "kaze_t3");
        let script3 = build_nft_install_script(&v6_only).unwrap();
        assert!(script3.contains("meta nfproto ipv6 tcp dport 443 notrack"));

        assert_eq!(
            build_nft_cleanup_script("kaze_t1"),
            "delete table inet kaze_t1\n"
        );
    }

    #[test]
    fn linux_iptables_rules_cover_v4_v6_and_idempotent_commands() {
        let spec = FirewallSpec::with_tag(vec![9000, 9001], true, true, true, "kaze_ipt");
        let rules = build_iptables_rules(&spec);
        assert_eq!(rules.len(), 12);
        assert_eq!(rules.iter().filter(|r| r.program == "iptables").count(), 6);
        assert_eq!(rules.iter().filter(|r| r.program == "ip6tables").count(), 6);
        let rst_rule = rules
            .iter()
            .find(|r| {
                r.program == "iptables"
                    && r.table == "filter"
                    && r.rule_args.contains(&"9000".to_string())
            })
            .unwrap();
        assert_eq!(
            rst_rule.check_cmd().args[..4],
            ["-t", "filter", "-C", "OUTPUT"]
        );
        assert_eq!(
            rst_rule.install_cmd().args[..5],
            ["-t", "filter", "-I", "OUTPUT", "1"]
        );
        assert_eq!(
            rst_rule.delete_cmd().args[..4],
            ["-t", "filter", "-D", "OUTPUT"]
        );
        assert!(rst_rule.rule_args.contains(&"RST".to_string()));
        assert!(rst_rule.rule_args.contains(&"kaze_ipt".to_string()));
    }

    #[test]
    fn windows_netsh_install_and_cleanup_match_rule_names() {
        let spec = FirewallSpec::with_tag(vec![443, 8443], true, true, true, "kaze_win");
        let cmds = build_netsh_install_commands(&spec);
        assert_eq!(cmds.len(), 2);
        assert_eq!(cmds[0].0, "KazeFakeTcp_kaze_win_in_443");
        assert_eq!(cmds[0].1.program, "netsh");
        assert!(cmds[0].1.args.contains(&"localport=443".to_string()));
        assert!(cmds[0].1.args.contains(&"action=block".to_string()));

        let names: Vec<String> = cmds.into_iter().map(|(n, _)| n).collect();
        let clean = build_netsh_cleanup_commands(&names);
        assert_eq!(clean.len(), 2);
        assert!(clean[0].args.contains(&"delete".to_string()));
        assert!(clean[0]
            .args
            .contains(&"name=KazeFakeTcp_kaze_win_in_443".to_string()));
    }

    #[test]
    fn windows_netsh_scopes_localip_and_remote_peer() {
        let spec = FirewallSpec::with_tag(vec![55555], true, false, false, "kaze_cli").with_scope(
            vec!["192.0.2.10".parse().unwrap()],
            vec!["198.51.100.20:443".parse().unwrap()],
        );
        let cmds = build_netsh_install_commands(&spec);
        assert_eq!(cmds.len(), 1);
        assert!(cmds[0].1.args.contains(&"localip=192.0.2.10".to_string()));
        assert!(cmds[0]
            .1
            .args
            .contains(&"remoteip=198.51.100.20".to_string()));
        assert!(cmds[0].1.args.contains(&"remoteport=443".to_string()));
        assert!(cmds[0].0.contains("lip_192_0_2_10"));
        assert!(cmds[0].0.contains("rp_443"));
    }

    #[test]
    fn tcp_listener_occupancy_detects_bound_server_port() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        assert!(tcp_port_has_listener(
            port,
            &["127.0.0.1".parse().unwrap()],
            true,
            false
        ));
        drop(listener);
        assert!(!tcp_port_has_listener(
            port,
            &["127.0.0.1".parse().unwrap()],
            true,
            false
        ));
    }

    #[test]
    fn pf_activation_requires_enabled_status_and_anchor_rule() {
        assert!(pf_status_enabled("Status: Enabled for 0 days\n"));
        assert!(!pf_status_enabled("Status: Disabled\n"));
        assert!(pf_ruleset_evaluates_anchor(
            "anchor \"kaze_pf\" all\n",
            "kaze_pf"
        ));
        assert!(!pf_ruleset_evaluates_anchor("block drop all\n", "kaze_pf"));
    }

    #[test]
    fn pf_cleanup_command_flushes_named_anchor() {
        let clean = build_pf_cleanup_command("kaze_rollback");
        assert_eq!(clean.program, "pfctl");
        assert_eq!(clean.args, vec!["-a", "kaze_rollback", "-F", "all"]);
    }

    #[test]
    fn macos_pf_install_and_cleanup_cover_v4_v6() {
        let spec = FirewallSpec::with_tag(vec![443, 9000], true, true, true, "kaze_pf");
        let script = build_pf_install_script(&spec).unwrap();
        assert!(script.contains("block drop out quick inet proto tcp from any port 443 flags R/R"));
        assert!(script.contains("block drop out quick inet6 proto tcp from any port 443 flags R/R"));
        assert!(script.contains("block drop out quick inet proto tcp from any port 9000 flags R/R"));
        assert!(
            script.contains("block drop out quick inet6 proto tcp from any port 9000 flags R/R")
        );

        let clean = build_pf_cleanup_command("kaze_pf");
        assert_eq!(clean.program, "pfctl");
        assert_eq!(clean.args, vec!["-a", "kaze_pf", "-F", "all"]);
    }

    #[test]
    fn guard_cleanup_is_idempotent_when_inactive() {
        let mut g = FirewallGuard::inactive();
        assert!(!g.is_active());
        assert_eq!(g.backend_name(), "none");
        g.cleanup();
        g.cleanup();
    }
}
