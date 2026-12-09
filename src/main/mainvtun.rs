/*
   VTun - Virtual Tunnel over TCP/IP network.

   Copyright (C) 1998-2016  Maxim Krasnyansky <max_mk@yahoo.com>
   Copyright (C) 2025 Jan-Espen Oversand <sigsegv@radiotube.org>

   VTun has been derived from VPPP package by Maxim Krasnyansky.

   This program is free software; you can redistribute it and/or modify
   it under the terms of the GNU General Public License as published by
   the Free Software Foundation; either version 2 of the License, or
   (at your option) any later version.

   This program is distributed in the hope that it will be useful,
   but WITHOUT ANY WARRANTY; without even the implied warranty of
   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
   GNU General Public License for more details.
*/

use crate::lfd_mod::VtunOpts;
use crate::syslog::SyslogObject;
#[cfg(test)]
use crate::vtun_host::VtunAddr;
use crate::{cfg_file, exitcode, lfd_mod};

/*
 * Options given on the command line. They take precedence over the
 * corresponding settings in the config file, so they are kept separately
 * and re-applied every time the config file is (re)read.
 */
#[derive(Clone, Default)]
pub struct CmdlineOverrides {
    /* Server listen address: an IPv4 address or a host name */
    pub addr: Option<String>,
    pub port: Option<libc::c_int>,
    pub timeout: Option<libc::c_int>,
    pub persist: bool,
}

impl CmdlineOverrides {
    pub fn apply(&self, vtun: &mut VtunOpts) {
        if let Some(ref addr) = self.addr {
            /* Replaces any address (or interface) from the config's bindaddr */
            match addr.parse::<std::net::Ipv4Addr>() {
                Ok(ip) => {
                    vtun.bind_addr.ip = Some(ip.to_string());
                    vtun.bind_addr.name = None;
                    vtun.bind_addr.type_ = 0;
                }
                Err(_) => {
                    vtun.bind_addr.name = Some(addr.clone());
                    vtun.bind_addr.ip = None;
                    vtun.bind_addr.type_ = lfd_mod::VTUN_ADDR_NAME;
                }
            }
        }
        if let Some(port) = self.port {
            vtun.bind_addr.port = port;
        }
        if let Some(timeout) = self.timeout {
            vtun.timeout = timeout;
        }
        if self.persist {
            vtun.persist = 1;
        }
    }
}

pub struct VtunContext {
    pub config: Option<cfg_file::VtunConfigRoot>,
    pub vtun: VtunOpts,
    pub cmdline: CmdlineOverrides,
    pub is_rmt_fd_connected: bool,
}

#[cfg(test)]
pub fn get_test_context() -> VtunContext {
    VtunContext {
        config: None,
        vtun: VtunOpts {
            timeout: 0,
            persist: 0,
            cfg_file: None,
            pid_file: None,
            shell: None,
            ppp: None,
            ifcfg: None,
            route: None,
            fwall: None,
            iproute: None,
            svr_name: None,
            bind_addr: VtunAddr {
                name: None,
                ip: None,
                port: 0,
                type_: 0,
            },
            svr_type: 0,
            syslog: 0,
            log_to_syslog: false,
            quiet: 0,
            set_uid_user: lfd_mod::SetUidIdentifier::Default,
            set_gid_user: lfd_mod::SetUidIdentifier::Default,
            dropcaps: false,
            setuid: false,
            setgid: false,
        },
        cmdline: CmdlineOverrides::default(),
        is_rmt_fd_connected: false,
    }
}

pub fn reread_config(ctx: &mut VtunContext) -> Result<(), exitcode::ExitCode> {
    let cfg_file = match ctx.vtun.cfg_file {
        Some(ref cfg_file) => cfg_file.clone(),
        None => {
            ctx.syslog(lfd_mod::LOG_ERR, "No config file specified");
            return Err(exitcode::ExitCode::from_code(1));
        }
    };
    let config = cfg_file::VtunConfigRoot::new(ctx, cfg_file.as_str());
    install_config(ctx, config)
}

/*
 * Parsing the config file applies its options section to ctx.vtun, so the
 * command line options are applied again afterwards to take precedence.
 */
fn install_config(
    ctx: &mut VtunContext,
    config: Option<cfg_file::VtunConfigRoot>,
) -> Result<(), exitcode::ExitCode> {
    ctx.config = match config {
        Some(config) => Some(config),
        None => {
            ctx.syslog(lfd_mod::LOG_ERR, "No hosts defined");
            return Err(exitcode::ExitCode::from_code(1));
        }
    };
    let cmdline = ctx.cmdline.clone();
    cmdline.apply(&mut ctx.vtun);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONFIG_WITH_OPTIONS: &str = "options {
        port 6000;
        timeout 10;
        persist no;
    };";

    fn load(ctx: &mut VtunContext, config: &str) {
        let config = cfg_file::VtunConfigRoot::new_from_string(ctx, config);
        assert!(install_config(ctx, config).is_ok());
    }

    #[test]
    fn config_options_apply_without_cmdline() {
        let mut ctx = get_test_context();
        load(&mut ctx, CONFIG_WITH_OPTIONS);
        assert_eq!(ctx.vtun.bind_addr.port, 6000);
        assert_eq!(ctx.vtun.timeout, 10);
        assert_eq!(ctx.vtun.persist, 0);
    }

    #[test]
    fn cmdline_overrides_config_options() {
        let mut ctx = get_test_context();
        ctx.cmdline = CmdlineOverrides {
            addr: None,
            port: Some(7000),
            timeout: Some(20),
            persist: true,
        };
        load(&mut ctx, CONFIG_WITH_OPTIONS);
        assert_eq!(ctx.vtun.bind_addr.port, 7000);
        assert_eq!(ctx.vtun.timeout, 20);
        assert_eq!(ctx.vtun.persist, 1);
    }

    const CONFIG_WITH_BINDADDR_IFACE: &str = "options {
        bindaddr {
            iface eth0;
        };
    };";

    #[test]
    fn config_bindaddr_applies_without_cmdline() {
        let mut ctx = get_test_context();
        load(&mut ctx, CONFIG_WITH_BINDADDR_IFACE);
        assert_eq!(ctx.vtun.bind_addr.type_, lfd_mod::VTUN_ADDR_IFACE);
        assert_eq!(ctx.vtun.bind_addr.name.as_deref(), Some("eth0"));
    }

    #[test]
    fn cmdline_ipv4_listen_address_overrides_config_bindaddr() {
        let mut ctx = get_test_context();
        ctx.cmdline.addr = Some("10.1.2.3".to_string());
        load(&mut ctx, CONFIG_WITH_BINDADDR_IFACE);
        assert_eq!(ctx.vtun.bind_addr.type_, 0);
        assert_eq!(ctx.vtun.bind_addr.name, None);
        assert_eq!(ctx.vtun.bind_addr.ip.as_deref(), Some("10.1.2.3"));
    }

    #[test]
    fn cmdline_hostname_listen_address_overrides_config_bindaddr() {
        let mut ctx = get_test_context();
        ctx.cmdline.addr = Some("vpn.example.org".to_string());
        load(
            &mut ctx,
            "options {
            bindaddr {
                addr 192.168.0.1;
            };
        };",
        );
        assert_eq!(ctx.vtun.bind_addr.type_, lfd_mod::VTUN_ADDR_NAME);
        assert_eq!(ctx.vtun.bind_addr.name.as_deref(), Some("vpn.example.org"));
        assert_eq!(ctx.vtun.bind_addr.ip, None);
    }

    #[test]
    fn cmdline_overrides_survive_config_reload() {
        let mut ctx = get_test_context();
        ctx.cmdline.port = Some(7000);
        load(&mut ctx, CONFIG_WITH_OPTIONS);
        load(
            &mut ctx,
            "options {
            port 6001;
            timeout 11;
        };",
        );
        assert_eq!(ctx.vtun.bind_addr.port, 7000);
        /* Not given on the command line, so the reloaded config applies */
        assert_eq!(ctx.vtun.timeout, 11);
    }
}
