# Cloudflare WARP MASQUE Registrar

[Language: RU](README.md)

> This repository is a **Python port** of part of the logic from the original project [usque](https://github.com/Diniboy1123/usque).
> There is **no new protocol implementation** here – only the registration flow and Cloudflare WARP/MASQUE config retrieval logic have been reimplemented in Python from the original project.

A small Python CLI script for registering and re‑registering devices in Cloudflare WARP (MASQUE mode) and retrieving the corresponding account configuration.

The script is **not a MASQUE/Connect-IP client**. It only:
- registers a WARP account via the Cloudflare API;
- attaches a MASQUE key (EC P‑256) to it;
- stores all required data in `config.json` for use by an external client.

## Origin / Upstream Project

The logic for obtaining and updating the Cloudflare WARP configuration in this script is a **direct Python conversion** of the code/approach from the Go project:

- **usque** – https://github.com/Diniboy1123/usque

The original usque:
- implements a full MASQUE/Connect‑IP client;
- includes a native tunnel, SOCKS5 proxy, and HTTP proxy;
- is the main research/exploration project.

This repository:
- **does not add any new protocol‑level research**,
- only reuses the interaction pattern and data format for the Cloudflare API,
- implements the same approach in Python as a standalone, minimal CLI utility.

For protocol details and a complete client implementation, it is recommended to review the original project.

## Features

- New WARP account registration:
  - generates a WireGuard key (curve25519) for registration;
  - generates an EC key (P‑256) for MASQUE;
  - automatically saves the configuration to `config.json`.
- Re‑attaching (enrolling) a device:
  - uses an existing private key from `config.json`;
  - sends its public key to Cloudflare;
  - supports forced key regeneration on `Invalid public key` error.
- **Raw API response output** (`-r` / `--raw-output`) for inspecting Cloudflare responses.
- **Manual endpoint configuration**:
  - IPv4 (`-4` / `--ipv4`);
  - IPv6 (`-6` / `--ipv6`);
  - HTTP/2 IPv4 (`--h2-v4`, default `162.159.198.2`);
  - HTTP/2 IPv6 (`--h2-v6`, default `2606:4700:103::2`).

## Installation

Requires Python 3.10+.

```bash
git clone https://github.com/4n0n4/cloudflare_warp_masque_registrar.git
cd cloudflare_warp_masque_registrar
pip install -r requirements.txt
```

(Minimal dependencies: `cryptography` and `requests`.)

## Usage

### Register a new account

```bash
python warp_reg.py \
  --skip-tos \
  --locale en_US \
  --model PC \
  --name "My Device" \
  --config config.json
```

Key points:
- Without `--skip-tos`, the script will interactively request confirmation of the Cloudflare ToS.
- `--name` sets the device name in the account.
- `--config` specifies the path to the config file (defaults to `config.json`).

### Re‑enroll an existing key

```bash
python warp_reg.py --enroll --config config.json
```

- Uses `id` and `access_token` from `config.json`.
- Reads the private key and sends its public part to Cloudflare.
- In case of an `Invalid public key` error you can:
  - either pre‑set `--regen-key`,
  - or agree to regeneration when prompted interactively.

### Raw API response output

```bash
python warp_reg.py --skip-tos --raw-output
```

The `-r` / `--raw-output` option prints the raw JSON responses from Cloudflare for registration and enroll calls. This is useful for reverse‑engineering and analysis.

### Manual endpoints

By default, IPv4/IPv6 endpoints are taken from the API response and slightly normalized (e.g., port suffixes/formatting stripped).

You can override them:

```bash
python warp_reg.py \
  --skip-tos \
  --ipv4 162.159.193.10 \
  --ipv6 2606:4700:100::10 \
  --h2-v4 162.159.198.2 \
  --h2-v6 2606:4700:103::2
```

In this case, the explicitly specified values are what will be stored in `config.json`.

### Zero Trust / CF‑Access JWT

If you are working behind Cloudflare Zero Trust, you can pass a JWT:

```bash
python warp_reg.py --skip-tos --jwt "<CF-Access-Jwt-Assertion>"
```

The token will be sent in the `CF-Access-Jwt-Assertion` header during registration.

> In `--enroll` mode, the `--jwt` parameter is ignored – the `access_token` from the config is used instead.

## CLI Arguments

```text
-s, --skip-tos          Skip interactive ToS confirmation
-l, --locale            Locale (default: en_US)
-m, --model             Device model (default: PC)
-n, --name              Device name
-c, --config            Path to config file (default: config.json)
-r, --raw-output        Print raw JSON API responses
-4, --ipv4              Manual IPv4 endpoint
-6, --ipv6              Manual IPv6 endpoint
    --h2-v4             HTTP/2 IPv4 endpoint (default: 162.159.198.2)
    --h2-v6             HTTP/2 IPv6 endpoint (default: 2606:4700:103::2)
-e, --enroll            Enroll an existing key only (no registration)
-j, --jwt               CF-Access-Jwt-Assertion (Zero Trust)
-k, --regen-key         Force key regeneration before enroll
```

## License

See [LICENSE](LICENSE).
