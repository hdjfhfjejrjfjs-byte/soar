#![forbid(unsafe_code)]

//! `soar` — Pure-Rust async DNS tunnel client and authoritative server built on `sing`.
//!
//! Carries multiplexed, authenticated, congestion- and PMTUD-controlled TCP streams inside
//! DNS `TXT` / `AAAA` queries through recursive UDP & RFC 7766 TCP/53 resolvers.

pub mod client;
pub mod conn;
pub mod discover;
pub mod server;
pub mod session_core;
pub mod wire;

pub use client::{Client, Config, PathStat, StreamOnlyFn, parse_public_key};
pub use conn::{PacketCipher, SessionHandle, SoarStream};
pub use discover::{Discovery, ResolverCache, parse_resolver_addr};
pub use server::{Server, ServerConfig, is_public_ip};
