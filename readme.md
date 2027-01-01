# TinyWeb Server

Version 2.09

Released 1 January 2027

Written by Maxim Masiutin

Copyright (C) 2021-2026 Maxim Masiutin

Copyright (C) 2000-2017 RITLABS S.R.L.

Copyright (C) 1997-2000 RIT Research Labs

## Setup

To set up the TinyWeb Server, just create a shortcut in the Startup menu with the following properties:

### Target

`c:\www\bin\tiny.exe c:\www\root`

### Start In

`c:\www\log`

Here, `c:\www\bin\tiny.exe` is the path to TinyWeb executable, `c:\www\root` is the path to www home (root) directory, and `c:\www\log` is the directory for log files that TinyWeb keeps.

**Note:** These paths are just examples. You can customize them to your needs. Also, make sure that an `index.html` file exists in your www home (root) directory, otherwise the server will fail to start.

TinyWeb 2.07 and later require Windows Vista or Windows Server 2008 or later.

TinyWeb is not a windowed application, so there is no window with TinyWeb. It is also not a console application, so there is no console window for TinyWeb. Moreover, it is not a Windows Service. Once started, the `tiny.exe` process will appear in Task List. There is no way to stop Tiny Web except via the "End Task" operation.

## Command-line Options

1. First parameter (mandatory) is a path to the www home (root) directory. It must be an existing directory on a drive letter (`c:\www\root`, or a relative path); UNC paths (`\\server\share\root`) and `\\?\` paths are not supported, and the server refuses to start with one.
2. Second parameter (optional) is a port number. By default, it is 80 for HTTP and 443 for HTTPS(SSL/TLS).
3. Third parameter (optional) is a dotted-decimal IP address to bind the server. By default, TinyWeb binds to all available local addresses.

## Examples

### Run TinyWeb on Port 8000

`c:\www\bin\tiny.exe c:\www\root 8000`

### Run TinyWeb on Port 8000 and Address 212.56.194.250

`c:\www\bin\tiny.exe c:\www\root 8000 212.56.194.250`

## Building CGI Executables with Docker

The Docker container is provided to cross-compile CGI test programs from C source code into Windows executables without requiring MinGW installation on your Windows system. This is particularly useful for:

- Testing CGI functionality without setting up a C compiler
- Building Windows executables on Linux/Mac systems
- Ensuring consistent build environments

### Docker Files

- **Dockerfile** - Uses `debian:stable-slim` with `mingw-w64` to cross-compile `CGITEST/login.c` into a 64-bit Windows executable (`login.exe`)
- **.dockerignore** - Excludes build artifacts, logs, and documentation from Docker context

### Build the Docker Image

```cmd
docker build -t tinyweb-builder .
```

### Extract the Compiled Executable

```cmd
docker create --name temp-builder tinyweb-builder
docker cp temp-builder:/home/builder/app/login.exe ./login.exe
docker rm temp-builder
```

The compiled `login.exe` can then be copied to your TinyWeb CGI directory (e.g., `c:\www\root\cgi-bin\`).

To build other CGI examples from `CGITEST/` (e.g., `hello.c`), modify the `COPY` and `RUN` lines in the Dockerfile.

## CGI Query Parameter Handling

A query string always reaches a CGI program in the `QUERY_STRING` environment variable. TinyWeb puts it on the program's command line only when built with the `CGI_ISINDEX_CMDLINE` define, which is off by default.

### ISINDEX Command Line

[RFC 3875 Section 4.4](https://datatracker.ietf.org/doc/html/rfc3875#section-4.4) describes passing an ISINDEX-style query, one without `=`, to the script as a command-line argument. A build with `CGI_ISINDEX_CMDLINE` does this for `GET` and `HEAD` requests. Versions up to 2.07 did it in every build, and for `POST` requests too.

The define is off by default because the client chooses the argument, and a program that parses its command line can read that argument as an option or as a file name. Enable it only for CGI programs written to take a client-chosen argument: add `{$DEFINE CGI_ISINDEX_CMDLINE}` to `SRC/define.inc`, or pass `-dCGI_ISINDEX_CMDLINE` to the compiler. A CGI program that read its ISINDEX query from the command line receives no argument from a default build and has to read `QUERY_STRING` instead.

### Security

In a build with `CGI_ISINDEX_CMDLINE`, the command-line argument is protected by two layers:

1. **Whitelist validation** (optional): Rejects parameters with unsafe characters
2. **Apache-style escaping** (always active): Escapes shell metacharacters

### Configuration

The `STRICT_CGI_PARAMS` define in `SRC/define.inc` controls whitelist validation:

- **Enabled (default)**: Only allows `[A-Za-z0-9._-/\:]` in query parameters, and refuses a parameter that begins with `-`, `/` or `\`, the characters that start a command-line option or a UNC path
- **Disabled**: Allows all characters (escaped for safety)

To disable strict mode, comment out `{$DEFINE STRICT_CGI_PARAMS}` in `define.inc`.

Even in strict mode the argument is a word the client chose, such as `help` or `C:/dir/file.txt`; a CGI program run from a build with `CGI_ISINDEX_CMDLINE` must treat it as untrusted input.

## CGI Time Limit

TinyWeb terminates a CGI program that runs longer than a time limit and answers the request with a 500 error page. The limit is 300 seconds by default. To change it, set the `TINYWEB_CGI_TIMEOUT` environment variable to a whole number of seconds from 1 to 86400 before starting TinyWeb; any other value selects the default. TinyWeb reads the variable once at startup.

## Security Model

TinyWeb serves files from the www home (root) directory and runs CGI programs from its `cgi-bin` directory. A CGI program may also answer with a filesystem path in its `Location` header, a TinyWeb extension; TinyWeb then sends that file only when it lies inside the root directory and outside `cgi-bin`. For every static file it sends, TinyWeb checks the final path of the opened file, after junctions and symbolic links are resolved.

Anyone who can create, replace or link files under the root directory is trusted. That includes the accounts with write access to it, upload handlers and CGI programs that write files there, and the tools that deploy or synchronize the site. TinyWeb does not defend against such a writer: a hard link inside the root to a file elsewhere is served, and a file replaced while a request is being handled may be the one sent. A deployment in which untrusted users can create files under the root directory is outside this model; keep upload directories outside the root.

What a CGI program writes to its standard error is diagnostic output for the administrator. TinyWeb writes the first 8192 bytes of it per request to `error_log`, with control bytes escaped, and never sends it to the client; a build without `LOGGING` discards it. The text of every error page TinyWeb generates is HTML-escaped.

## Security Vulnerabilities Fixed

TinyWeb has addressed the following security issues (using the CVE identifier where a CVE has been assigned, otherwise the GitHub Security Advisory identifier):

| Advisory | Type | Severity | Fixed In |
|----------|------|----------|----------|
| [CVE-2003-1510](https://www.masiutin.net/tinyweb-cve-2003-1510.html) | Denial of Service | High (7.8) | v1.93 |
| [CVE-2004-2636](https://www.masiutin.net/tinyweb-cve-2004-2636.html) | Path Traversal (CWE-22) | Medium (5.0) | v1.93 |
| [CVE-2026-22781](https://www.masiutin.net/tinyweb-cve-2025-cgi-command-injection.html) | Command Injection (CWE-78) | Critical (9.8) | v1.98 |
| [CVE-2024-5193](https://www.masiutin.net/tinyweb-cve-2024-5193.html) | CRLF Injection (CWE-93) | Medium (5.3) | v1.99 |
| [CVE-2024-34199](https://www.masiutin.net/tinyweb-cve-2024-34199.html) | Buffer Overflow (CWE-787) | High (8.6) | v1.99 |
| [CVE-2026-27613](https://www.masiutin.net/tinyweb-cve-2026-27613.html) | CGI Param Injection (CWE-88) | Critical (9.3) | v2.01 |
| [CVE-2026-27630](https://www.masiutin.net/tinyweb-cve-2026-27630.html) | Slowloris (CWE-400) | High (8.7) | v2.02 |
| [CVE-2026-27633](https://www.masiutin.net/tinyweb-cve-2026-27633.html) | Memory Exhaustion (CWE-400) | High (8.7) | v2.02 |
| [CVE-2026-28497](https://www.masiutin.net/tinyweb-cve-2026-28497.html) | Integer Overflow / HTTP Request Smuggling (CWE-190/CWE-444) | High (8.7) | v2.03 |
| [CVE-2026-29046](https://www.masiutin.net/tinyweb-cve-2026-29046.html) | Header Control Character Injection (CWE-113/CWE-93) | High (8.8) | v2.04 |
| [GHSA-rprm-fpv2-mwwf](https://www.masiutin.net/tinyweb-slowloris-socket-counter-v2.05.html) | Slowloris regression via socket-counter imbalance (CWE-400) | High (7.5) | v2.05 |
| [GHSA-wxxh-8845-3c89](https://www.masiutin.net/tinyweb-log-injection-uri-v2.05.html) | Log Injection via URI control characters (CWE-117/CWE-93) | Medium (5.3) | v2.05 |
| [GHSA-56x3-254q-j68q](https://www.masiutin.net/tinyweb-request-smuggling-transfer-encoding-v2.05.html) | HTTP Request Smuggling via Transfer-Encoding (CWE-444) | Medium (5.9) | v2.05 |

Each advisory identifier in the table links to its advisory page on masiutin.net.

**Recommendation:** Always use the latest version of TinyWeb.
