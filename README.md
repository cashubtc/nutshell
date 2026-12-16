# Cashu Nutshell

**Nutshell is a Chaumian Ecash wallet and mint for Bitcoin Lightning based on the Cashu protocol.**

<a href="https://pypi.org/project/cashu/"><img alt="Release" src="https://img.shields.io/pypi/v/cashu?color=black"></a> <a href="https://pepy.tech/project/cashu"> <img alt="Downloads" src="https://pepy.tech/badge/cashu"></a> <a href="https://app.codecov.io/gh/cashubtc/nutshell"><img alt="Coverage" src="https://img.shields.io/codecov/c/gh/cashubtc/nutshell"></a>

Cashu is a free and open-source [Ecash protocol](https://github.com/cashubtc/nuts) based on David Wagner's variant of Chaumian blinding called [Blind Diffie-Hellman Key Exchange](https://cypherpunks.venona.com/date/1996/03/msg01848.html) scheme written down [here](https://gist.github.com/RubenSomsen/be7a4760dd4596d06963d67baf140406).

<p align="center">
<a href="#the-cashu-protocol">Cashu protocol</a> ·
<a href="#easy-install-nutshell-wallet">Quick Install</a> ·
<a href="#manual-install-poetry">Manual install</a> ·
<a href="#configuration">Configuration</a> ·
<a href="#using-cashu">Using Cashu</a> ·
<a href="#running-a-mint">Run a mint</a>
</p>

### Feature overview

- Bitcoin Lightning support (LND, CLN, et al.)
- Full support for the Cashu protocol [specifications](https://github.com/cashubtc/nuts)
- Standalone CLI wallet and mint server
- Wallet and mint library you can include in other Python projects
- PostgreSQL and SQLite
- Wallet with builtin Tor
- Use multiple mints in a single wallet

### Advanced features

- Deterministic wallet with seed phrase backup ([NUT-13](https://github.com/cashubtc/nuts/blob/main/13.md))
- Programmable ecash: P2PK and HTLCs ([NUT-10](https://github.com/cashubtc/nuts/blob/main/10.md))
- Wallet and mint support for keyset rotations
- DLEQ proofs for offline transactions ([NUT-12](https://github.com/cashubtc/nuts/blob/main/legacy/12.md))
- Response caching in memory or Redis ([NUT-19](https://github.com/cashubtc/nuts/blob/main/19.md))
- Optional authentication using Keycloak ([NUT-21](https://github.com/cashubtc/nuts/blob/main/21.md))

## The Cashu protocol

Different Cashu clients and mints use the same protocol to achieve interoperability. See the [documentation page](https://docs.cashu.space/) for more information on other projects. If you are interested in developing on your own Cashu project, please refer to the [protocol specs](https://github.com/cashubtc/nuts).

## Easy Install: Nutshell wallet

Use Python 3.12 for installation. With Python 3.12 and
[pipx](https://pipx.pypa.io/) installed, run:

```bash
pipx install cashu --python python3.12
cashu --help
```

To update Cashu, use `pipx upgrade cashu`.

Alternatively, install with pip in a virtual environment:

```bash
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install cashu
cashu --help
```

On Windows, use `py -3.12 -m venv .venv` and activate with
`.venv\Scripts\Activate.ps1` in PowerShell. For pipx, select the installed
Python 3.12 executable with `--python`.

To update a pip installation, use `python -m pip install --upgrade cashu`.

Python 3.13/3.14 installations currently encounter Coincurve source-build failures:
the version required by `bip32` has no wheels for these interpreters. Selecting
Python 3.12 avoids that build. Pipx uses its default interpreter unless you pass
`--python`; it does not automatically switch to Python 3.12.

You can skip the entire next section about Poetry and jump right to [Using Cashu](#using-cashu).

## Easy Install: Nutshell mint

The easiest way to get a mint running is through Docker.

You can build the image yourself by running the following command. Make sure to adjust the environment variables in `docker-compose.yaml`, and replace the public test `MINT_MNEMONIC` with your own.

```bash
docker compose up mint
```

**Note:** If you have a local `.env` file, it will be copied into the container and may override docker-compose environment variables. To ensure the mint is accessible from your host machine, either:

- Set `MINT_LISTEN_HOST=0.0.0.0` in your `.env` file, or
- Use the pre-built Docker image command in the [Running a mint](#running-a-mint) section which sets environment variables directly.

## Manual install: Poetry

These steps help you install Python via pyenv and Poetry. If you already have Poetry running on your computer, you can skip this step and jump right to [Poetry: Install Cashu Nutshell](#poetry-install-cashu-nutshell).

#### Poetry: Prerequisites

```bash
# on ubuntu:
sudo apt install -y build-essential pkg-config libffi-dev libpq-dev zlib1g-dev libssl-dev python3-dev libsqlite3-dev ncurses-dev libbz2-dev libreadline-dev lzma-dev liblzma-dev

# install python using pyenv
curl https://pyenv.run | bash

# !! follow the instructions of pyenv init to setup pyenv !!
pyenv init

# restart your shell (or source your .rc file), then install python:
pyenv install 3.10

# install poetry
curl -sSL https://install.python-poetry.org | python3 - --version 2.3.2
echo export PATH=\"$HOME/.local/bin:$PATH\" >> ~/.bashrc
source ~/.bashrc
```

#### Poetry: Install Cashu Nutshell

```bash
# install nutshell
git clone https://github.com/cashubtc/nutshell.git nutshell
cd nutshell
git checkout <latest_tag>
pyenv local 3.10
poetry install
```

#### Poetry: Update Cashu

To update Cashu to the newest version enter

```bash
git pull && poetry install
```

#### Poetry: Using the Nutshell wallet

Cashu should be now installed. To execute the following commands, activate your virtual Poetry environment via

```bash
poetry shell
```

If you don't activate your environment, just prepend `poetry run` to all following commands.

## Configuration

```bash
mv .env.example .env
# edit .env file
vim .env
```

To use the wallet with the [public test mint](#test-instance), you need to change the appropriate entries in the `.env` file.

#### Test instance
*Warning: this instance is just for demonstration purposes and development only. The satoshis are not real.*

Change the appropriate `.env` file settings to

```bash
MINT_URL=https://testnut.cashu.space
```

# Using Cashu

```bash
cashu info
```

This command shows information about your wallet.

#### Check balance

```bash
cashu balance
```

#### Generate a Lightning invoice

This command will return a Lightning invoice that you need to pay to mint new ecash tokens.

```bash
cashu invoice 420
```

The client will check every few seconds if the invoice has been paid. If you abort this step but still pay the invoice, you can use the command `cashu invoice <amount> --id <id>`.

#### Pay a Lightning invoice

```bash
cashu pay lnbc120n1p3jfmdapp5r9jz...
```

#### Send tokens

To send tokens to another user, enter

```bash
cashu send 69
```

You should see the encoded token. Copy the token and send it to another user such as via email or a messenger. The token looks like this:

```bash
cashuBo2F0gaJhaUgA2...
```

#### Receive tokens

To receive tokens, another user enters:

```bash
cashu receive cashuBo2F0gaJhaUgA2...
```

# Running a mint

This command runs the mint on your local computer. Skip this step if you want to use the [public test mint](#test-instance) instead.

For per-client rate limits, see [Configuring the mint behind a proxy](docs/mint-proxy-setup.md).

## Docker

Run the mint using the pre-built Docker image. This method sets environment variables directly and works reliably regardless of local `.env` files:

```bash
docker run -d -p 3338:3338 --name nutshell -e MINT_BACKEND_BOLT11_SAT=FakeWallet -e MINT_LISTEN_HOST=0.0.0.0 -e MINT_LISTEN_PORT=3338 -e MINT_PRIVATE_KEY=TEST_PRIVATE_KEY cashubtc/nutshell:0.22.1 poetry run mint
```

## From this repository

Before you can run your own mint, make sure to enable a Lightning backend in `MINT_BACKEND_BOLT11_SAT` and set `MINT_MNEMONIC` to a BIP-39 mnemonic in your `.env` file. The mint derives all of its keys from the mnemonic, so back it up securely: without it, the mint can't start.

```bash
poetry run mint
```

For testing, you can use Nutshell without a Lightning backend by setting `MINT_BACKEND_BOLT11_SAT=FakeWallet` in the `.env` file.

### Automatic Keyset Rotations

Nutshell supports automatic keyset rotations to ensure active keysets are regularly rotated. This behavior is **enabled by default** with a default rotation interval of **90 days**.

When a keyset rotation occurs:
1. A new keyset is activated using the next unused derivation counter. With `MINT_MNEMONIC` configured, the replacement is derived from the mnemonic.
2. The old keyset is set to inactive but remains usable for redeeming existing ecash proofs.
3. The mint automatically recovers the latest active keyset from the database on subsequent restarts. You do **not** need to manually update `MINT_DERIVATION_PATH` in your `.env` file.

Each automatic rotation replaces the keyset that reached the interval and preserves its fee and amounts. Other active keysets for the same unit stay active until they reach the interval themselves.

#### Configuration
You can customize or disable automatic keyset rotations in your `.env`:

```bash
# Enable or disable automatic rotations (default: TRUE)
MINT_KEYSET_ROTATION_ENABLED=TRUE

# Set the rotation interval in seconds (default: 7776000 for 90 days)
MINT_KEYSET_ROTATION_INTERVAL_SECONDS=7776000
```

### Melt execution and recovery

Melt execution uses a renewable database lease. Its duration defaults to 60
seconds (`MINT_MELT_LEASE_SECONDS`), and execution has a 120-second budget
(`MINT_MELT_EXECUTION_TIMEOUT_SECONDS`). Starting another worker preserves live
leases. After a lease expires, status polling or periodic reconciliation can
claim recovery without sending another payment.

Payments awaiting a definitive backend result remain pending. Before manual
recovery, confirm that no executor can resume and verify the current payment
outcome with the Lightning backend. To release execution ownership, use the
management RPC command:

```bash
poetry run mint-cli update unlock-melt-quote <quote-id>
```

Unlocking retains the current quote and proof states. Reconciliation continues
through the normal status polling and periodic recovery paths.

Stop all older workers before upgrading. Migration `m042` adds lease expiry and
payment uncertainty, treating existing pending payments as uncertain.

### Keyset accounting

Mint, swap, and melt operations append accounting deltas in the same database
transaction as the corresponding signature or proof change. A background worker
aggregates these deltas into `keysets.balance` and `keysets.fees_paid`. It runs
immediately at startup, then waits `MINT_KEYSET_ACCOUNTING_INTERVAL_SECONDS`
(default: 1 second) between checks. Each batch processes at most
`MINT_KEYSET_ACCOUNTING_BATCH_SIZE` events (default: 1000); full batches are
followed immediately by another batch.

The stored keyset columns can lag behind transactions. The
`keyset_accounting_totals` view and the mint's balance and management queries
include unapplied deltas, including pending reservations and their releases.
The redemption balance check is a best-effort observation and does not lock a
shared keyset row. Proof reservation and spending still use their existing
database coordination.

Events are applied and removed in one transaction. Failures, restarts, and
worker cancellation leave unapplied events available for the next attempt.
PostgreSQL workers claim separate event batches with `SKIP LOCKED`; SQLite
retains its single-writer behavior. A failed worker logs the error and retries
after the configured interval.

Stop all mint and auth workers before upgrading to migrations `m044` and auth
`m007`. Existing keyset totals are retained as the starting values. Before
downgrading, stop transaction processing and drain the journal completely;
older versions do not include journal entries in balance reads. Applications
that embed `Ledger` should use `startup_ledger()` / `shutdown_ledger()`, or
`start_keyset_accounting()` / `shutdown_ledger()` for a separate auth ledger.

### NUT-19 Response caching

Nutshell caches successful mint, swap, and melt responses in memory by default so wallets can recover lost responses ([NUT-19](https://github.com/cashubtc/nuts/blob/main/19.md)). Redis can be enabled for shared caching across workers or instances. See [Response caching](docs/response-caching.md) for configuration and cache limits.

### NUT-21 Authentication with Keycloak

Cashu supports clear and blind authentication as defined in [NUT-21](https://github.com/cashubtc/nuts/blob/main/21.md) and [NUT-22](https://github.com/cashubtc/nuts/blob/main/22.md) to limit the use of a mint to a registered set of users. Clear authentication is supported via an OIDC provider such as Keycloak. You can set up and run Keycloak instance using the docker compose file `docker/keycloak/docker-compose.yml` in this repository.

### Migrate SQLite mint DB to Postgres

Use the standalone tool at `cashu/mint/sqlite_to_postgres.py` to migrate a mint database from SQLite to Postgres.

```bash
# 1) optionally reset the target Postgres database (DROPS ALL DATA)
psql -U <user> -h <host> -p <port> -d <database> -c "DROP SCHEMA public CASCADE; CREATE SCHEMA public; GRANT ALL PRIVILEGES ON SCHEMA public TO <user>;"

# 2) run migration (inside poetry env)
poetry run python cashu/mint/sqlite_to_postgres.py \
  --sqlite data/mint/mint.sqlite3 \
  --postgres postgres://<user>:<pass>@<host>:<port>/<database> \
  --batch-size 2000
```

- The tool aborts if the Postgres DB appears populated and prints the exact reset command with your connection details.
- After copying, it verifies row counts and compares the `balance` view across both databases.

# Running tests

To run the tests in this repository, first install the dev dependencies with

```bash
poetry install --with dev
```

Then, make sure to set up your mint's `.env` file to use a fake Lightning backend and disable Tor:

```bash
MINT_BACKEND_BOLT11_SAT=FakeWallet
TOR=FALSE
```

You can run the tests with

```bash
poetry run pytest tests
```

# Contributing

Developers are invited to contribute to Nutshell. Please see the [contribution guide](CONTRIBUTING.md).
