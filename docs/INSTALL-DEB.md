# Debian / Ubuntu package installation

InclusionGuard is distributed as an architecture-independent `.deb` package. It installs a system command named `inclusionguard`; no virtual environment or manual Python path configuration is required.

## Requirements and tested environment

- Python 3.10 or newer (`python3`).
- `dpkg` / APT.
- The CI package job builds and smoke-tests on a GitHub-hosted Ubuntu runner. Debian and Ubuntu releases should satisfy the declared Python dependency; this package has not been individually tested on every derivative distribution.

## Install

Download `inclusionguard_3.0.0-1_all.deb` from the [GitHub Releases page](https://github.com/Sp2ceT0ch/InclusionGuard/releases), then run:

```bash
sudo apt install ./inclusionguard_2.3.1-1_all.deb
```

## Verify

```bash
inclusionguard --help
inclusionguard --payloads
inclusionguard --inspect-payloads
inclusionguard --history
dpkg -s inclusionguard
dpkg -L inclusionguard
python3 -c 'import inclusionguard; print(inclusionguard.__version__)'
man inclusionguard
```

The live terminal monitor is enabled by default when a scan runs. Use `--no-live` for quiet scripts:

```bash
inclusionguard --url 'https://authorized.example/?file=fuzz' --no-live
```

## Update

```bash
sudo apt install ./inclusionguard_2.3.1-1_all.deb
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

The builder writes `dist/inclusionguard_2.3.1-1_all.deb` and validates package metadata. The package installs Python modules under `/usr/lib/python3/dist-packages/inclusionguard`, the executable at `/usr/bin/inclusionguard`, the man page at `/usr/share/man/man1/inclusionguard.1`, and documentation under `/usr/share/doc/inclusionguard/`.

Launch the optional Tkinter GUI with `inclusionguard --gui` after installing `python3-tk` if your distribution does not include it. PDF export requires `python3-reportlab` for Debian packages, or `python -m pip install 'inclusionguard[pdf]'` for source installations.\n\nThe CLI still requires the operator to confirm authorization before target requests are sent.
