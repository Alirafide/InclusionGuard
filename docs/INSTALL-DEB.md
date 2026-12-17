# Debian / Ubuntu package installation

InclusionGuard is distributed as an architecture-independent `.deb` package. It installs a system command named `inclusionguard`; no virtual environment or `pip install` is required.

## Requirements

- Debian 12 or newer, or Ubuntu 22.04 or newer.
- Python 3.10 or newer (`python3`).
- `dpkg` / APT.

## Install

Download `inclusionguard_2.3.0-1_all.deb` from the [GitHub Releases page](https://github.com/Sp2ceT0ch/InclusionGuard/releases), then run:

```bash
sudo apt install ./inclusionguard_2.3.0-1_all.deb
```

APT installs the package and checks its Python dependency. If you use `dpkg -i` instead, resolve dependencies with:

```bash
sudo dpkg -i ./inclusionguard_2.3.0-1_all.deb
sudo apt-get -f install
```

## Verify

```bash
inclusionguard --help
inclusionguard --payloads
```

## Remove

```bash
sudo apt remove inclusionguard
```

## Build locally from source

```bash
sudo apt-get update
sudo apt-get install -y dpkg-dev python3
bash packaging/build-deb.sh
```

The package is named `inclusionguard_2.3.0-1_all.deb`. It installs the Python package under `/usr/lib/python3/dist-packages`, the launcher at `/usr/bin/inclusionguard`, and the manual page at `/usr/share/man/man1/inclusionguard.1`.

The CLI still requires the operator to confirm authorization before any target requests are sent.
