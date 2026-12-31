//! FiSH-11 FCEP-2 IRC bot.
//!
//! Multi-OS, static-friendly (no DLL loading, no external runtime deps),
//! single-binary bot with eggdrop-like simple features, FCEP-2 (MLS/RFC 9420)
//! support and authenticated cluster recognition.
#![allow(dead_code)]

mod bot;
mod cluster;
mod config;
mod fcep2;
mod hostmask;
mod irc;
mod logging;

use std::path::PathBuf;

use crate::bot::Bot;
use crate::config::Config;
use crate::logging::Logger;

fn usage() {
    eprintln!("fiSH-11 FCEP-2 bot");
    eprintln!("Usage: fish_11_bot [--config <file>] [--init-config] [--version]");
    eprintln!("  --config <file>   TOML config (default: fish_11_bot.toml next to the binary)");
    eprintln!("  --init-config     write a default config next to the binary and exit");
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut config_path: Option<PathBuf> = None;
    let mut init_config = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => {
                usage();
                return;
            }
            "--version" => {
                println!("fish_11_bot {}", env!("CARGO_PKG_VERSION"));
                return;
            }
            "--init-config" => {
                init_config = true;
            }
            "--config" | "-c" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("--config requires a path");
                    std::process::exit(2);
                }
                config_path = Some(PathBuf::from(&args[i]));
            }
            other => {
                eprintln!("unknown argument: {other}");
                usage();
                std::process::exit(2);
            }
        }
        i += 1;
    }

    let path = config_path.unwrap_or_else(Config::default_path);
    if init_config {
        match toml::to_string_pretty(&Config::default()) {
            Ok(text) => match std::fs::write(&path, text) {
                Ok(()) => {
                    println!("default configuration written to {}", path.display());
                }
                Err(e) => {
                    eprintln!("cannot write {}: {e}", path.display());
                    std::process::exit(1);
                }
            },
            Err(e) => {
                eprintln!("cannot serialize config: {e}");
                std::process::exit(1);
            }
        }
        return;
    }

    if !path.exists() {
        eprintln!("configuration file not found: {}", path.display());
        eprintln!("Run `fish_11_bot --init-config` then edit it (see fish_11_bot.toml.example).");
        std::process::exit(1);
    }

    let cfg = match Config::load(&path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("configuration error: {e}");
            std::process::exit(1);
        }
    };

    let base_dir = path
        .parent()
        .map(|p| p.to_path_buf())
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(config::exe_dir);
    let log_dir = config::resolve_dir(&base_dir, &cfg.logger.dir);
    let logger = match Logger::new(log_dir, cfg.logger.console) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("logger error: {e}");
            std::process::exit(1);
        }
    };
    logger.system(format!("fiSH-11 bot {} starting", env!("CARGO_PKG_VERSION")));

    let runtime = match tokio::runtime::Builder::new_multi_thread().enable_all().build() {
        Ok(r) => r,
        Err(e) => {
            eprintln!("runtime error: {e}");
            std::process::exit(1);
        }
    };

    runtime.block_on(async move {
        let mut bot = match Bot::new(cfg, logger, base_dir) {
            Ok(b) => b,
            Err(e) => {
                eprintln!("startup error: {e}");
                return;
            }
        };
        bot.run().await;
    });
}
