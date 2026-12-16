# Nutshell 1.0.0 -> CDK v0.18.0 Migration Tool

Pure-Python offline database migrator pinning **Nutshell 1.0.0** (schema 38–47) to **CDK v0.18.0** (schema identical across `v0.18.0`–`v0.18.8`, and forward-compatible with future CDK releases via CDK's built-in `migrations` runner).

No patched `cdk-mintd` binary is required: when given the mint's seed, mnemonic, or BIP32 root pubkey, this tool seeds CDK's `kv_store` identity record so **stock, official `cdk-mintd v0.18.x`** accepts `config init --existing-mint` directly.

## What Is Migrated

- **Keysets** (`keysets` -> `keyset`, `keyset_epoch`): derivation paths, units, fees, 64-amount lists (repaired if empty), `final_expiry`, and `issuer_version`. Pre-0.15 / non-BIP32 / base64 keysets are skipped and reported.
- **Mint quotes** (`mint_quotes` -> `mint_quote`, `mint_quote_payments`, `mint_quote_issued`): exact `amount_paid` and `amount_issued` totals without double-counting.
- **Melt quotes** (`melt_quotes` -> `melt_quote`): BOLT11/custom request JSON, states (`PAID`/`PENDING`/`UNPAID`), payment preimages, Y2038 expiry clamping.
- **Blinded messages & promises** (`promises` -> `blind_signature`): both signed promises (`c IS NOT NULL`) and pending blinded messages (`c IS NULL`), preserving `order_index` and normalizing historical uncompressed/whitespace-padded `b_` points (`m047`) to 33-byte compressed secp256k1 pubkeys.
- **Proofs** (`proofs_used`, `proofs_pending` -> `proof`): both `SPENT` and `PENDING` proofs with `SPENT` winning on duplicates, optional `--allow-empty-c` placeholder for spent melt inputs (`nutshell#1199`), and `keyset_amounts` aggregates rebuilt in SQL.
- **Cross-engine support**: SQLite -> SQLite, PostgreSQL -> PostgreSQL, and SQLite -> PostgreSQL.

## Operator Runbook

> **Always migrate offline against a stopped cold backup.** Never run against a live Nutshell database.

### 1. Preflight (read-only)

```bash
poetry run python nutshell-to-cdk/migrate.py preflight \
  --source /path/to/nutshell/mint.sqlite3
```

### 2. Migrate

```bash
# SQLite -> SQLite (passes MINT_MNEMONIC via env var or --mnemonic-file)
MINT_MNEMONIC="..." poetry run python nutshell-to-cdk/migrate.py migrate \
  --source /path/to/nutshell/mint.sqlite3 \
  --target /var/lib/cdk-mintd/cdk-mintd.sqlite \
  --allow-empty-c

# PostgreSQL -> PostgreSQL (or SQLite -> PostgreSQL)
MINT_MNEMONIC="..." poetry run python nutshell-to-cdk/migrate.py migrate \
  --source "postgresql://nutshell:pass@127.0.0.1:5432/nutshell" \
  --target "postgresql://cdk:pass@127.0.0.1:5432/cdk_mint" \
  --allow-empty-c
```

For legacy mints that used `MINT_PRIVATE_KEY` instead of `MINT_MNEMONIC`, set `MINT_PRIVATE_KEY` (or pass `--seed-file`). To avoid passing the seed at all, pass `--mint-pubkey <66-char-compressed-hex-root-pubkey>`.

### 3. Re-run independent verification (also runs automatically at end of `migrate`)

```bash
poetry run python nutshell-to-cdk/migrate.py verify \
  --source /path/to/nutshell/mint.sqlite3 \
  --target /var/lib/cdk-mintd/cdk-mintd.sqlite
```

### 4. Initialize and start stock CDK `v0.18.x`

```bash
cdk-mintd --work-dir /var/lib/cdk-mintd \
  config init --existing-mint --file /path/to/cdk-config.toml

cdk-mintd --work-dir /var/lib/cdk-mintd
```

### 5. Verify served NUT-02 keyset IDs before reopening traffic

```bash
poetry run python nutshell-to-cdk/migrate.py verify-keys http://127.0.0.1:3338
```

> Expect CDK to rotate the active keyset on first startup (Nutshell uses 64 denominations vs CDK's 32-denomination default). All migrated Nutshell keysets remain valid for spending and NUT-09 restore.

## Running Tests

```bash
PYTHONPATH=nutshell-to-cdk poetry run pytest nutshell-to-cdk/tests
```

To also run the Docker end-to-end test against the official `cashubtc/mintd:0.18.0` image:

```bash
RUN_CDK_DOCKER_E2E=1 PYTHONPATH=nutshell-to-cdk poetry run pytest nutshell-to-cdk/tests/test_cdk_docker_e2e.py -s
```
