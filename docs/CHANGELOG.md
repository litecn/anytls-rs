# Changelog

All notable changes to this project will be documented in this file. Dates use `YYYY-MM-DD`.

## [0.5.8] - 2026-12-14

Compatibility-first release: a full audit pass over the session, server, and UDP
subsystems, with every change verified against third-party clients (sing-box /
NekoBox Go library, ssrlive reference binaries). No wire-format or auth changes.

### Added
- **UoT Datagram mode (server)**: UDP-over-TCP streams with `isConnect=0`
  (ssrlive-style per-packet addressing) are now relayed in addition to the
  existing Connect mode, with source addresses tagged on replies
- `ANYTLS_PASSWORD` environment variable as a fallback for `-p`/`--password`
- `--handshake-timeout` (default 30s, 0 disables), `--max-connections`
  (default unlimited), `--max-streams-per-session` (default 1024, 0 disables)
- Fixed Linux build script `build-linux.sh` (Docker + rust:1-alpine musl,
  output to `dist/`)

### Fixed
- **Stream lifecycle (P0)**: FIN frames now implement half-close semantics;
  closed streams are removed from the session maps, so long-lived multiplexed
  sessions no longer leak stream slots until the per-session limit rejects
  new streams ("connection timeout" symptoms with NekoBox)
- Session reuse after concurrent traffic; `idle_since` only counts idle time
  (previously could retire sessions with active streams)
- Writer-lock reentrancy deadlock on weak-network write errors; close-notify
  race; Alert-path teardown now unified with session close
- Server: TLS handshake timeout + admission control, mutex poisoning recovery,
  `instrument`ed spans (correct session_id in logs)
- `--forward https://` outbound now verifies TLS against system root certs;
  decoy relay no longer replays attacker-controlled prefix bytes; decoy connect timeout
- UDP: connected per-family outbound sockets (IPv6 fixed, source filtering),
  domain passthrough to SOCKS5 proxy (no local DNS leak), EOF vs empty
  datagram distinction, FRAG handling, 15s ASSOCIATE timeout, 5min idle relay
  timeout, exact UoT magic match
- Auth: constant-time password/prefix comparison (`subtle`)
- Client: CONNECT pipelined bytes forwarded, case-insensitive `Host:`,
  heartbeat parameter validation, mixed-listener peek backoff
- Logging: auth failures at debug level, SynAck error details sanitized,
  destination addresses sanitized against log injection

## [0.5.7] - 2026-12-10

### Fixed
- NekoBox connection stalls when a custom `--padding-scheme` file randomizes
  first-packet padding: the server now reads the padding length from the auth
  prefix instead of consuming extra bytes, and the packet counter is 1-based
  to match the Go reference implementation

## [0.5.6] - 2026-11-11

### Added
- **Outbound SOCKS5 Proxy (`--outbound-proxy`)**: the server can route its outbound traffic through an upstream SOCKS5 proxy (`socks5://[user:pass@]host:port`)
  - TCP targets connect via SOCKS5 CONNECT, with optional RFC 1929 username/password auth and remote (socks5h) domain resolution by the proxy
  - UDP-over-TCP relays use SOCKS5 UDP ASSOCIATE with RFC 1928 UDP framing
  - Implemented natively without extra dependencies; direct outbound behavior is unchanged when the option is absent
  - Ported from ssrlive/anytls-rs (commit "add outbound proxy for server")

## [0.5.4] - 2025-11-11

### Added
- **Network Stability Toolkit**
  - Introduced `util::net::configure_tcp_stream` enabling `TCP_NODELAY` and keepalive hints for all client/server sockets
  - Added `util::dns_cache::resolve_host_with_cache` to provide timed DNS caching with round-robin address selection

### Changed
- Client and server now automatically apply low-latency socket options after each successful `TcpStream::connect`
- TCP/UDP proxy paths reuse the shared DNS cache, reducing repeated lookups and latency spikes on popular domains
- Updated benchmarking/test helpers to accommodate new utilities

### Fixed
- Eliminated repeated DNS timeouts on high-traffic domains by combining caching with connection timeout handling
- Resolved Clippy warnings by tightening stream configuration and DNS cache control flow


## [0.5.3] - 2025-11-11

### Added
- **Connection Timeout Protection**: Critical fix for slow/unreachable websites
  - TCP connection timeout: 15 seconds (includes DNS resolution + TCP handshake)
  - DNS resolution timeout: 10 seconds for UDP proxy
  - Prevents indefinite hanging on DNS poisoning or unreachable targets
  - Timeout errors are properly reported to clients via SYNACK frames

### Fixed
- **Major**: Server-side proxy connections no longer hang indefinitely
  - Fixes YouTube, Google and other websites not loading or loading very slowly
  - DNS resolution failures now fail fast (10s) instead of hanging forever
  - Connection attempts to unreachable hosts timeout after 15s
  - Resources are properly released after timeout
- Improved error messages for timeout scenarios

### Performance
- Significantly improved responsiveness when accessing slow or unreachable websites
- Reduced resource consumption by releasing blocked connections faster
- Better concurrent connection handling due to timeout-based resource cleanup

### Documentation
- Added `docs/PROXY_TIMEOUT_OPTIMIZATION.md` with detailed problem analysis and solutions

## [0.5.2] - 2025-11-11

### Changed
- **Logging Refinement**: Further optimized log levels for production use
  - FrameCodec logs downgraded from `info` to `debug` (high-frequency protocol operations)
  - Server-side proxy operations downgraded to `debug`/`trace` levels
  - Client-side operations (SOCKS5, HTTP, UDP, session pool) downgraded to `debug`
  - Removed all emoji from log messages for cleaner output
  - Info level now strictly reserved for connection-level events only:
    - Server: "Listening on", "New connection from", "Session created"
    - Client: Proxy listeners "Listening on"
    - Certificate reload events

### Performance
- Reduced log volume in production environments by 70-80%
- Debug and trace logs provide detailed troubleshooting when needed

## [0.5.1] - 2025-11-11

### Fixed
- Windows build compatibility: Added conditional compilation for Unix-only signal handling
  - `tokio::signal::unix` imports now restricted to Unix platforms with `#[cfg(unix)]`
  - SIGHUP signal handler only compiled on Unix-like systems (Linux, macOS)
  - Windows users are notified to use `--watch-cert` for automatic certificate reload
  - Help text for SIGHUP signal now only displayed on Unix platforms

## [0.5.0] - 2025-11-11

### Added
- **TLS Certificate Hot Reload**: Automatic and manual certificate reloading without downtime
  - File watching with `--watch-cert` flag for automatic reload on certificate changes
  - Manual reload via SIGHUP signal (`kill -HUP <pid>`)
  - Certificate information display with `--show-cert-info` flag
  - Certificate expiry monitoring and warnings with configurable threshold
  - Atomic TLS acceptor updates ensuring zero-downtime certificate rotation
- Certificate analysis utilities (`CertificateInfo`, `CertReloader`)
  - Detailed certificate information extraction (subject, issuer, validity, SANs)
  - Certificate status detection (valid, expiring, expired)
  - Self-signed certificate identification
- Comprehensive integration tests for certificate reload functionality

### Changed
- **Logging Optimization**: Refined log levels for better production use
  - Downgraded high-frequency operations from `info` to `debug`/`trace`
  - Retained important events (connections, sessions) at `info` level
  - Added `-L/--log-level` flag to server and client for runtime control
- **Tokio Dependencies**: Optimized from `full` feature to specific features
  - Reduced to: `macros`, `rt-multi-thread`, `io-util`, `io-std`, `net`, `sync`, `time`, `signal`, `fs`
  - Smaller binary size and faster compilation times
  - Maintained `full` feature as an optional fallback
- Server TLS acceptor architecture refactored to support hot-reloading via `Arc<RwLock<Arc<TlsAcceptor>>>`

### Dependencies
- Added `notify = "8.2"` for file system monitoring
- Added `x509-parser = "0.18"` for certificate parsing
- Added `chrono = "0.4"` for date/time handling
- Added `tempfile = "3.8"` and `base64 = "0.22"` for testing

### Documentation
- Added comprehensive TLS certificate reload guide (`docs/TLS_CERT_RELOAD_GUIDE.md`)
- Updated help text with certificate options and signal handling documentation

### Testing
- Added 5 integration tests for certificate loading and reload functionality
- All 73 tests passing with full coverage of new features

## [0.4.1] - 2025-11-09

### Fixed
- Session shutdown now notifies background tasks and times out lingering I/O,避免 `recv_loop`/`process_stream_data` 阻塞导致测试挂起。
- 服务器端遇到 `SessionClosed` 时降级为调试日志，减少重连流程中的误报警。

### Testing
- `tests/basic_proxy.rs` 改为使用动态端口与内建 echo server，彻底剥离对外部网络的依赖。
- `tests/server_restart.rs`、`tests/basic_proxy.rs` 的清理流程增强，所有后台任务在测试结尾都会显式关闭。

## [0.4.0] - 2025-11-08

### Added
- HTTP proxy support via `anytls-client -H/--http-listen`.
- Short CLI flags `-I/-T/-M` for session pool tuning on both client and server.
- Active heartbeat monitoring with automatic session recovery and enhanced tracing spans.
- Comprehensive performance baseline (`cargo bench`) documentation and release notes.

### Fixed
- Session pool no longer retains closed sessions after disconnections.
- Heartbeat failures immediately close stale connections and unblock SYNACK waiters.

### Packaging
- Release archives now include binaries, `LICENSE`, `README` files and changelog documentation.

## [0.3.0] - 2025-11-03

### Added
- Baseline AnyTLS client/server implementation with SOCKS5 proxy support.
- UDP-over-TCP support aligned with sing-box outbound behaviour.
- Session pool reuse and padding factory configuration.
- Initial automation scripts (`scripts/dev-up.sh`, `scripts/dev-verify.sh`) and troubleshooting docs.

### Fixed
- Stream reader refactor eliminating deadlocks and improving throughput.

---

For older history, refer to version tags in the Git repository.

