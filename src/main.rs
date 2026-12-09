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

#[path = "main/auth.rs"]
mod auth;
#[path = "main/auth2.rs"]
mod auth2;
#[path = "main/cfg_file.rs"]
mod cfg_file;
#[path = "main/challenge.rs"]
mod challenge;
#[path = "main/challenge2.rs"]
mod challenge2;
#[path = "main/client.rs"]
mod client;
#[cfg(test)]
#[path = "main/crypto_compat_tests.rs"]
mod crypto_compat_tests;
#[path = "main/driver.rs"]
mod driver;
#[path = "main/exitcode.rs"]
mod exitcode;
#[path = "main/fdselect.rs"]
mod fdselect;
#[path = "main/filedes.rs"]
mod filedes;
#[path = "main/lexer.rs"]
mod lexer;
#[path = "main/lfd_gcm_encrypt.rs"]
mod lfd_gcm_encrypt;
#[path = "main/lfd_generic_encrypt.rs"]
mod lfd_generic_encrypt;
#[path = "main/lfd_iv_encrypt.rs"]
mod lfd_iv_encrypt;
#[path = "main/lfd_iv_stream_encrypt.rs"]
mod lfd_iv_stream_encrypt;
#[path = "main/lfd_legacy_encrypt.rs"]
mod lfd_legacy_encrypt;
#[path = "main/lfd_lzo.rs"]
mod lfd_lzo;
#[path = "main/lfd_mod.rs"]
mod lfd_mod;
#[path = "main/lfd_shaper.rs"]
mod lfd_shaper;
#[path = "main/lfd_zlib.rs"]
mod lfd_zlib;
#[path = "main/libfuncs.rs"]
mod libfuncs;
#[path = "main/linkfd.rs"]
mod linkfd;
#[path = "main/lock.rs"]
mod lock;
#[path = "main/lowpriv.rs"]
mod lowpriv;
#[path = "main/mainvtun.rs"]
mod mainvtun;
#[path = "main/netlib.rs"]
mod netlib;
#[path = "main/pipe_dev.rs"]
mod pipe_dev;
#[path = "main/pty_dev.rs"]
mod pty_dev;
#[path = "main/server.rs"]
mod server;
#[path = "main/setproctitle.rs"]
mod setproctitle;
#[path = "main/syslog.rs"]
mod syslog;
#[path = "main/tcp_proto.rs"]
mod tcp_proto;
#[path = "main/tun_dev.rs"]
mod tun_dev;
#[path = "main/tunnel.rs"]
mod tunnel;
#[path = "main/udp_proto.rs"]
mod udp_proto;
#[path = "main/vtun_host.rs"]
mod vtun_host;

use crate::filedes::FileDes;
use crate::mainvtun::VtunContext;
use crate::syslog::SyslogObject;
use getopts::Options;
use std::env;
use std::io::{Read, Write};

const VTUN_PORT: libc::c_int = 5000;
const VTUN_TIMEOUT: libc::c_int = 30;

const VTUN_CONFIG_FILE: &'static str = env!("VTUN_CONFIG_FILE");
const VTUN_PID_FILE: &'static str = env!("VTUN_PID_FILE");

fn main() -> Result<(), exitcode::ErrorCode> {
    setproctitle::init_title();

    /* Configure default settings */
    let mut svr = false;
    let mut daemon = true;
    let mut sock: FileDes = FileDes::new();
    let mut dofork = true;

    let mut ctx: VtunContext = VtunContext {
        config: None,
        vtun: lfd_mod::VtunOpts::new(),
        cmdline: mainvtun::CmdlineOverrides::default(),
        is_rmt_fd_connected: true,
    };
    {
        let cfg = format!("{}", VTUN_CONFIG_FILE);
        ctx.vtun.cfg_file = Some(cfg);
    }

    ctx.vtun.ppp = Some("/usr/sbin/pppd".to_string());
    ctx.vtun.ifcfg = Some("/sbin/ifconfig".to_string());
    ctx.vtun.route = Some("/sbin/route".to_string());
    ctx.vtun.fwall = Some("/sbin/ipchains".to_string());
    ctx.vtun.iproute = Some("/sbin/ip".to_string());

    ctx.vtun.bind_addr.port = -1;
    ctx.vtun.syslog = libc::LOG_DAEMON;

    /* Start logging to syslog and stderr */
    unsafe {
        libc::openlog(
            "vtunngd\0".as_ptr() as *mut libc::c_char,
            libc::LOG_PID | libc::LOG_NDELAY | libc::LOG_PERROR,
            libc::LOG_DAEMON,
        );
    }

    let args: Vec<String> = env::args().collect();
    let program = args[0].clone();

    let mut opts = Options::new();
    opts.optflag("h", "help", "print this help menu");
    opts.optflag("m", "mlockall", "mlockall() all memory");
    opts.optflag("i", "inetd", "run as inetd");
    opts.optflag("s", "server", "run as server");
    opts.optopt("P", "port", "listen port", "PORT");
    opts.optopt("L", "local", "listen address (server mode)", "ADDR");
    opts.optopt("f", "config", "config file", "FILE");
    opts.optopt("z", "pid-file", "pid file", "FILE");
    opts.optopt("t", "timeout", "timeout", "SEC");
    opts.optflag("n", "no-daemon", "don't daemonize");
    opts.optflag("p", "persist", "persist mode");
    opts.optflag("q", "quiet", "quiet mode");
    opts.optflag("", "license", "print license");
    opts.optflag("", "dependency-licenses", "print dependency licenses");
    let matches = match opts.parse(&args[1..]) {
        Ok(m) => m,
        Err(_) => {
            unsafe {
                libc::closelog();
            }
            print_usage(&program, opts);
            return exitcode::ExitCode::from_code(1).get_exit_code();
        }
    };
    if matches.opt_present("h") {
        unsafe {
            libc::closelog();
        }
        print_usage(&program, opts);
        return Ok(());
    }
    if matches.opt_present("license") {
        let license = include_str!("../license.txt");
        unsafe {
            libc::closelog();
        }
        println!("{}", license);
        return Ok(());
    }
    if matches.opt_present("dependency-licenses") {
        let compressed_licenses = include_bytes!("../DEPENDENCIES_LICENSE.gz");
        let mut decoder = flate2::read::GzDecoder::new(&compressed_licenses[..]);
        let mut s = String::new();
        match decoder.read_to_string(&mut s) {
            Ok(_) => {
                unsafe {
                    libc::closelog();
                }
                println!("{}", s);
                return Ok(());
            }
            Err(e) => {
                unsafe {
                    libc::closelog();
                }
                eprintln!("Error decompressing licenses: {}", e);
                return exitcode::ExitCode::from_code(1).get_exit_code();
            }
        }
    }
    if matches.opt_present("m") {
        unsafe {
            if libc::mlockall(libc::MCL_CURRENT | libc::MCL_FUTURE) < 0 {
                libc::perror("Unable to mlockall()\0".as_ptr() as *mut libc::c_char);
                return exitcode::ExitCode::from_code(1).get_exit_code();
            }
        }
    }
    if matches.opt_present("i") {
        ctx.vtun.svr_type = lfd_mod::VTUN_INETD;
        svr = true;
    }
    if matches.opt_present("s") {
        svr = true;
    }
    match matches.opt_str("L") {
        Some(str) => {
            /* The listener is IPv4 only */
            if str.is_empty() || str.parse::<std::net::Ipv6Addr>().is_ok() {
                let msg = format!("Invalid listen address: {}", str);
                ctx.syslog(lfd_mod::LOG_ERR, msg.as_str());
                return exitcode::ExitCode::from_code(1).get_exit_code();
            }
            ctx.cmdline.addr = Some(str);
        }
        None => {}
    }
    match matches.opt_str("P") {
        Some(str) => match str.parse::<u16>() {
            Ok(port) if port != 0 => ctx.cmdline.port = Some(port as libc::c_int),
            _ => {
                let msg = format!("Invalid port: {}", str);
                ctx.syslog(lfd_mod::LOG_ERR, msg.as_str());
                return exitcode::ExitCode::from_code(1).get_exit_code();
            }
        },
        None => {}
    }
    match matches.opt_str("f") {
        Some(str) => {
            ctx.vtun.cfg_file = Some(str);
        }
        None => {}
    }
    match matches.opt_str("z") {
        Some(str) => {
            ctx.vtun.pid_file = Some(str);
        }
        None => {}
    }
    match matches.opt_str("t") {
        Some(str) => match str.parse::<libc::c_int>() {
            Ok(timeout) if timeout >= 0 => ctx.cmdline.timeout = Some(timeout),
            _ => {
                let msg = format!("Invalid timeout: {}", str);
                ctx.syslog(lfd_mod::LOG_ERR, msg.as_str());
                return exitcode::ExitCode::from_code(1).get_exit_code();
            }
        },
        None => {}
    }
    if matches.opt_present("n") {
        daemon = false;
        ctx.vtun.log_to_syslog = false;
    }
    if matches.opt_present("p") {
        ctx.cmdline.persist = true;
    }
    if matches.opt_present("q") {
        ctx.vtun.quiet = 1;
    }
    match mainvtun::reread_config(&mut ctx) {
        Ok(_) => {}
        Err(e) => return e.get_exit_code(),
    };

    if ctx.vtun.syslog != libc::LOG_DAEMON {
        /* Restart logging to syslog using specified facility  */
        unsafe {
            libc::closelog();
            libc::openlog(
                "vtunngd\0".as_ptr() as *mut libc::c_char,
                libc::LOG_PID | libc::LOG_NDELAY | libc::LOG_PERROR,
                ctx.vtun.syslog,
            );
        }
    }

    match ctx.config {
        Some(ref mut config) => config.clear_nat_hack_flags(svr),
        None => {}
    };

    let mut host = None;
    if !svr {
        if matches.free.len() < 2 {
            print_usage(&program, opts);
            return exitcode::ExitCode::from_code(1).get_exit_code();
        }
        let hst = matches.free[0].clone();

        host = match match ctx.config {
            Some(ref config) => config.find_host(hst.as_str()),
            None => None,
        } {
            Some(host) => Some(host.clone()),
            None => None,
        };
        if host.is_none() {
            let msg = format!(
                "Host {} not found in {}",
                hst.as_str(),
                match ctx.vtun.cfg_file {
                    Some(ref s) => s.as_str(),
                    None => "<none>",
                }
            );
            ctx.syslog(lfd_mod::LOG_ERR, msg.as_str());
            return exitcode::ExitCode::from_code(1).get_exit_code();
        }

        ctx.vtun.svr_name = Some(matches.free[1].to_string());
    }

    /*
     * Now fill uninitialized fields of the options structure
     * with default values.
     */
    if ctx.vtun.bind_addr.port == -1 {
        ctx.vtun.bind_addr.port = VTUN_PORT;
    }
    if ctx.vtun.persist == -1 {
        ctx.vtun.persist = 0;
    }
    if ctx.vtun.timeout == -1 {
        ctx.vtun.timeout = VTUN_TIMEOUT;
    }

    match ctx.vtun.svr_type {
        lfd_mod::VTUN_INETD => {
            sock = FileDes::clone_stdin();
            dofork = false;
        }
        _ => {
            ctx.vtun.svr_type = lfd_mod::VTUN_STAND_ALONE;
        }
    }

    if daemon {
        if dofork && unsafe { libc::fork() } != 0 {
            return Ok(());
        }

        /* Direct stdin,stdout,stderr to '/dev/null' */
        let fd = unsafe { libc::open("/dev/null\0".as_ptr() as *mut libc::c_char, libc::O_RDWR) };
        unsafe {
            libc::close(0);
            libc::dup(fd);
            libc::close(1);
            libc::dup(fd);
            libc::close(2);
            libc::dup(fd);
            libc::close(fd);
        }

        unsafe {
            libc::setsid();
        }

        unsafe {
            libc::chdir("/\0".as_ptr() as *mut libc::c_char);
        }
    }

    let result = if svr {
        setproctitle::set_title("vtunngd[s]: ");

        if ctx.vtun.svr_type == lfd_mod::VTUN_STAND_ALONE {
            write_pid(&ctx);
        }

        match server::server_rs(&mut ctx, sock) {
            Ok(_) => Ok(()),
            Err(exitcode) => exitcode.get_exit_code(),
        }
    } else {
        setproctitle::set_title("vtunngd[c]: ");
        match match host {
            Some(ref mut host) => client::client_rs(&mut ctx, host),
            None => Ok(()),
        } {
            Ok(_) => Ok(()),
            Err(exitcode) => exitcode.get_exit_code(),
        }
    };

    unsafe {
        libc::closelog();
    }

    result
}

/*
 * Very simple PID file creation function. Used by server.
 * Overrides existing file.
 */
fn write_pid(ctx: &VtunContext) {
    let mut f = match std::fs::File::create(match ctx.vtun.pid_file {
        Some(ref pidfile) => pidfile.as_str(),
        None => VTUN_PID_FILE,
    }) {
        Ok(f) => f,
        Err(_) => {
            ctx.syslog(lfd_mod::LOG_ERR, "Can't write PID file");
            return;
        }
    };

    let pid = unsafe { libc::getpid() };
    let pid = format!("{}", pid);
    match f.write_all(pid.as_bytes()) {
        Ok(_) => {}
        Err(_) => {
            ctx.syslog(lfd_mod::LOG_ERR, "Can't write to PID file");
            return;
        }
    };
}

fn print_usage(program: &str, opts: Options) {
    let brief = format!(
        "Usage:\n server: {} -s [options]\n client: {} [options] CONFIGNAME REMOTEADDR\n",
        program, program
    );
    print!("{}", opts.usage(&brief));
}
