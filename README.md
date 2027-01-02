<div align="center">

# W3Panel

**Web hosting control panel for Debian 13 and Ubuntu 26.04, written in Go.**

[Website](https://w3panel.io/en/) · [User guide](https://w3panel.io/guide/en/discover/introduction) · [Forum](https://w3panel.io/en/forum)

**English** · [Français](README.fr.md)

[![CI](https://github.com/W3Panel-Community/w3panel/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/W3Panel-Community/w3panel/actions/workflows/ci.yml)
[![Version](https://img.shields.io/badge/version-0.64.3-blue)](https://github.com/W3Panel-Community/w3panel/releases/tag/w3panel-v0.64.3)
[![Go](https://img.shields.io/badge/Go-1.26-00ADD8?logo=go&logoColor=white)](W3Panel/go.mod)
[![License](https://img.shields.io/badge/license-GPL--3.0--only-blue)](LICENSE)
[![Debian](https://img.shields.io/badge/Debian-13-A81D33?logo=debian&logoColor=white)](#supported-systems)
[![Ubuntu](https://img.shields.io/badge/Ubuntu-26.04_LTS-E95420?logo=ubuntu&logoColor=white)](#supported-systems)

</div>

---

## Features

- **Sites**: PHP, WordPress, Node.js, Python, static, reverse proxy
- **PHP**: 5.6 to 8.5, one PHP-FPM per site
- **Databases**: MariaDB, PostgreSQL, SQLite, Adminer
- **Git**: GitHub, GitLab, Bitbucket
- **Certificates**: Let's Encrypt (HTTP-01, DNS-01)
- **Cache**: nginx page cache
- **Security**: ModSecurity and OWASP CRS, ClamAV, UFW, Login Protection
- **Access**: SSH, SFTP, FTPS
- **Backups**: rclone (S3, Google Drive, SFTP), `age` encryption
- **Modules**: Git, Console, MCP (three access levels), Staging, signed external modules
- **Automation**: REST API (OpenAPI 3.1), `wpanelctl` CLI
- **Interface**: 8 themes, 33 languages

---

## Supported systems

| System | amd64 | arm64 |
|---|---|---|
| Debian 13 | ✅ | planned, not tested |
| Ubuntu 26.04 LTS | ✅ | planned, not tested |

Requires a fresh machine, at least 6 GB free on `/` and root access.

---

## Installation

```bash
curl -fsSL https://w3panel.siladel.fr/release/install | sudo bash
```

Update:

```bash
sudo w3panel-update
```

Each version is signed; `w3panel-update` refuses a version whose signature is not valid. On a server installed before
this command existed, run `curl -fsSL https://w3panel.siladel.fr/release/install | sudo bash -s -- --update` once.

Options and details: [`installation.md`](W3Panel/docs/en/installation/installation.md).

---

## Documentation

- **User guide**, in 17 languages: [w3panel.io](https://w3panel.io/guide/en/discover/introduction)
- **Technical documentation**: [`W3Panel/docs/en/README.md`](W3Panel/docs/en/README.md) · in French: [`W3Panel/docs/fr/README.md`](W3Panel/docs/fr/README.md)
- **Questions and help**: [forum](https://w3panel.io/en/forum)

---

## Development

```bash
cd W3Panel
make test     # tests
make build    # binaries in build/bin/
make deb      # Debian package in build/deb/
```

---

## License

[GPL-3.0-only](LICENSE). Third-party components keep their own license.

To report a vulnerability, contact the maintainer directly (no public issue).
