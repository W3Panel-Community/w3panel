<div align="center">

# W3Panel

**Panneau d'hébergement web pour Debian 13 et Ubuntu 26.04, écrit en Go.**

[Site](https://w3panel.io/) · [Guide utilisateur](https://w3panel.io/guide/fr/discover/introduction) · [Forum](https://w3panel.io/forum)

[English](README.md) · **Français**

[![CI](https://github.com/W3Panel-Community/w3panel/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/W3Panel-Community/w3panel/actions/workflows/ci.yml)
[![Version](https://img.shields.io/badge/version-0.65.1-blue)](https://github.com/W3Panel-Community/w3panel/releases/tag/w3panel-v0.65.1)
[![Go](https://img.shields.io/badge/Go-1.26-00ADD8?logo=go&logoColor=white)](W3Panel/go.mod)
[![Licence](https://img.shields.io/badge/licence-GPL--3.0--only-blue)](LICENSE)
[![Debian](https://img.shields.io/badge/Debian-13-A81D33?logo=debian&logoColor=white)](#systèmes-pris-en-charge)
[![Ubuntu](https://img.shields.io/badge/Ubuntu-26.04_LTS-E95420?logo=ubuntu&logoColor=white)](#systèmes-pris-en-charge)

</div>

---

## Fonctionnalités

- **Sites** : PHP, WordPress, Node.js, Python, statiques, proxy inverse
- **PHP** : 5.6 à 8.5, un PHP-FPM par site
- **Bases de données** : MariaDB, PostgreSQL, SQLite, Adminer
- **Git** : GitHub, GitLab, Bitbucket
- **Certificats** : Let's Encrypt (HTTP-01, DNS-01)
- **Cache** : cache de pages nginx
- **Sécurité** : ModSecurity et OWASP CRS, ClamAV, UFW, Login Protection
- **Accès** : SSH, SFTP, FTPS
- **Sauvegardes** : rclone (S3, Google Drive, SFTP), chiffrement `age`
- **Modules** : Git, Console, MCP (trois niveaux d'accès), Staging, modules externes signés
- **Automatisation** : API REST (OpenAPI 3.1), CLI `wpanelctl`
- **Interface** : 8 thèmes, 33 langues

---

## Systèmes pris en charge

| Système | amd64 | arm64 |
|---|---|---|
| Debian 13 | ✅ | prévu, non essayé |
| Ubuntu 26.04 LTS | ✅ | prévu, non essayé |

Il faut une machine neuve, au moins 6 Go libres sur `/` et un accès root.

---

## Installation

```bash
curl -fsSL https://w3panel.siladel.fr/release/install | sudo bash
```

Mise à jour :

```bash
sudo w3panel-update
```

Chaque version est signée ; `w3panel-update` refuse une version dont la signature n'est pas valable. Sur un serveur installé
avant l'arrivée de cette commande, lancez une fois `curl -fsSL https://w3panel.siladel.fr/release/install | sudo bash -s -- --update`.

Options et détails : [`doc_installation.md`](W3Panel/docs/fr/installation/doc_installation.md).

---

## Documentation

- **Guide utilisateur**, en 17 langues : [w3panel.io](https://w3panel.io/guide/fr/discover/introduction)
- **Documentation technique** : [`W3Panel/docs/fr/README.md`](W3Panel/docs/fr/README.md) · en anglais : [`W3Panel/docs/en/README.md`](W3Panel/docs/en/README.md)
- **Questions et entraide** : [forum](https://w3panel.io/forum)

---

## Développement

```bash
cd W3Panel
make test     # tests
make build    # binaires dans build/bin/
make deb      # paquet Debian dans build/deb/
```

---

## Licence

[GPL-3.0-only](LICENSE). Les composants tiers gardent leur propre licence.

Pour signaler une vulnérabilité, contacter directement le mainteneur (pas d'issue publique).
