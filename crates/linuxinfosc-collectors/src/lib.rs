pub mod ctx;

#[cfg(target_os = "linux")]
mod p1;
#[cfg(target_os = "linux")]
mod p2;
#[cfg(target_os = "linux")]
mod p3;
#[cfg(target_os = "linux")]
mod p4;
#[cfg(target_os = "linux")]
mod p5;
#[cfg(target_os = "linux")]
mod p5_browser;
#[cfg(target_os = "linux")]
mod p6;
#[cfg(target_os = "linux")]
mod p6_hooks;
#[cfg(target_os = "linux")]
mod p7;

use ctx::CollectorContext;

#[cfg(not(target_os = "linux"))]
pub fn run_collector(ctx: &mut CollectorContext) {
    ctx.emit_job_status(linuxinfosc_report::ArtifactStatus::NotApplicable, Some("UNSUPPORTED"), Some("collectors require a Linux target"));
}

#[cfg(target_os = "linux")]
pub fn run_collector(ctx: &mut CollectorContext) {
    let id = ctx.id.as_str();
    match id {
        "volatile.system" => p1::system(ctx),
        "volatile.time_sync" => p1::time_sync(ctx),
        "volatile.dmesg" => p1::dmesg(ctx),
        "volatile.processes" => p1::processes(ctx),
        "volatile.process_tree" => p1::process_tree(ctx),
        "volatile.pid_hidden_check" => p1::pid_hidden_check(ctx),
        "volatile.network_sockets" => p1::network_sockets(ctx),
        "volatile.network_config" => p1::network_config(ctx),
        "volatile.packet_sockets" => p1::packet_sockets(ctx),
        "volatile.services" => p1::services(ctx),
        "volatile.login_sessions" => p1::login_sessions(ctx),
        "volatile.kernel_modules" => p1::kernel_modules(ctx),
        "volatile.ebpf" => p1::ebpf(ctx),
        "volatile.kernel_stacks" => p1::kernel_stacks(ctx),
        "volatile.audit" => p1::audit(ctx),
        "volatile.firewall" => p1::firewall(ctx),

        "config.sysctl" => p2::sysctl(ctx),
        "config.security_policy" => p2::security_policy(ctx),
        "config.pam" => p2::pam(ctx),
        "config.ssh" => p2::ssh(ctx),
        "config.sudo" => p2::sudo(ctx),
        "config.accounts" => p2::accounts(ctx),
        "baseline.packages" => p2::packages(ctx),
        "baseline.capabilities" => p2::capabilities(ctx),

        "logs.auditd" => p3::auditd(ctx),
        "logs.journal" => p3::journal(ctx),
        "logs.syslog" => p3::syslog(ctx),
        "logs.pkg_history" => p3::pkg_history(ctx),
        "logs.login_raw" => p3::login_raw(ctx),
        "logs.cloud_agents" => p3::cloud_agents(ctx),
        "logs.sysstat" => p3::sysstat(ctx),

        "runtime.containers" => p4::containers(ctx),
        "runtime.kubernetes" => p4::kubernetes(ctx),

        "user.shell_history" => p5::shell_history(ctx),
        "user.ssh_artifacts" => p5::ssh_artifacts(ctx),
        "user.recent_docs" => p5::recent_docs(ctx),
        "user.browser" => p5::browser(ctx),
        "user.remote_access" => p5::remote_access(ctx),
        "sensitive.credentials" => p5::credentials(ctx),

        "persistence.systemd" => p6::systemd(ctx),
        "persistence.cron_at" => p6::cron_at(ctx),
        "persistence.init_openrc" => p6::init_openrc(ctx),
        "persistence.shell_xdg" => p6::shell_xdg(ctx),
        "persistence.kernel_hooks" => p6::kernel_hooks(ctx),
        "persistence.dbus_polkit" => p6::dbus_polkit(ctx),
        "persistence.web" => p6::web(ctx),
        "fidelity.orphan_exe" => p6::orphan_exe(ctx),
        "fidelity.deleted_open" => p6::deleted_open(ctx),

        "inventory.volumes" => p7::volumes(ctx),
        "inventory.index" => p7::index(ctx),
        "inventory.kernel_meta" => p7::kernel_meta(ctx),
        "config.full_etc" => p7::full_etc(ctx),
        "filesystem.user_xattr" => p7::user_xattr(ctx),
        "filesystem.ext_raw" => p7::ext_raw(ctx),
        "inventory.recursive" => p7::recursive(ctx),
        other => {
            ctx.emit_job_status(linuxinfosc_report::ArtifactStatus::Failed, Some("UNSUPPORTED"), Some(&format!("unknown collector id {other}")));
        }
    }
    ctx.flush_stream();
}
