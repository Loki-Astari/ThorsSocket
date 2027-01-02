# Changelog

All notable changes to this project will be documented in this file.

This component is part of [ThorsAnvil](https://github.com/Loki-Astari/ThorsAnvil). See the [parent changelog](https://github.com/Loki-Astari/ThorsAnvil/blob/master/CHANGELOG.md) for full release history.

The format is based on [Keep a Changelog](https://keepachangelog.com/).

## [12.0.0]

### Breaking Changes
- `SSocketInfo` and `SSocketService` are now copyable and movable. The `ctx` member is now accessed via a method: `ctx()`
- `SocketStream` constructor from a `Socket` is now `explicit`
- `Server::accept()` returns a `Socket` that is not connected (rather than throwing) when there are no file descriptors or memory available. Check `isConnected()` and try again later

### Added
- `StdIOInfo`: use `std::cin`/`std::cout` as a connection
- `MessageInfo`: a connection that reads from a string and writes to a shared output
- `SharedOutput`: lets several connections write complete lines to one file descriptor
- Child executable as a stream source (`ExecutableFile`): read/write a child process via its stdout/stdin, with the same yield behavior as other streams
- `SocketStream` can be constructed directly from a `SocketInit`

### Fixed
- Handle a socket being closed by another thread while waiting to read/write
- `Server::accept()` ignores clients that disconnect before they are accepted
- Writing to a closed socket or pipe no longer kills the process (`SIGPIPE` is now ignored)
- Host and service names are correctly null terminated when calling `getaddrinfo()`

### Changed
- Logging macros updated to the RFC-5424 naming convention

## [11.1.0] - 2026-07-06

### Changed
- Improved low level logging of stream reads and writes

## [11.0.0] - 2026-06-24

### Fixed
- Fixed SSL integration tests to use local certs instead of Let's Encrypt

## [9.2.0] - 2026-04-10

### Added
- SSL client certificate validation (`AddClientValidationCheck`)
- SSL server certificate verification enabled by default
- Default values for client SSL connections
- Improved `CertificateAuthority` constructors
- Added `ClientCAListInfo` constructor
- Alternative `getaddrinfo()`-based socket setup
- Mechanism for tracking connection actions
- Load Windows root certificates for SSL

### Fixed
- Fixed buffer resize issue
- Fixed coverage for Homebrew
- Fixed Windows build and certificate handling
- Fixed Linux build
- Improved message handling and exception safety
- Standardized certificate macros

## [9.0.01] - 2026-01-15

### Fixed
- Fixed resize bug
- Improved mocking of standard functions and coverage
- Socket connectivity check before use
- Error now generates exception instead of silent failure
