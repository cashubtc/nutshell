"""Real stock CDK v0.18.0 Docker end-to-end integration test.

Boots the official unpatched `cashubtc/mintd:0.18.0` container against a SQLite
database migrated by `nutshell_to_cdk`, runs `config init --existing-mint`,
starts the mint, and verifies `/v1/keys`, NUT-02 keyset-ID hashes, `/v1/checkstate`,
and `/v1/restore` (NUT-09).

Run with:
    RUN_CDK_DOCKER_E2E=1 PYTHONPATH=nutshell-to-cdk poetry run pytest \
        nutshell-to-cdk/tests/test_cdk_docker_e2e.py -s
"""

from __future__ import annotations

import asyncio
import os
import pathlib
import socket
import subprocess
import time
from typing import Tuple

import httpx
import pytest
from nutshell_to_cdk.migrator import migrate_database
from nutshell_to_cdk.models import MigrationOptions
from nutshell_to_cdk.verifier import verify_live_mint_keys

from .conftest import (
    MELT_FAILED_ID,
    MELT_PAID_ID,
    MELT_PENDING_ID,
    MELT_UNPAID_ID,
    MQ_ISSUED_ID,
    MQ_PAID_ID,
    MQ_UNPAID_ID,
    TEST_MNEMONIC,
    FixtureMeta,
)

CDK_IMAGE = os.environ.get("CDK_MINTD_IMAGE", "cashubtc/mintd:0.18.0")


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@pytest.mark.skipif(
    os.environ.get("RUN_CDK_DOCKER_E2E") != "1",
    reason="Set RUN_CDK_DOCKER_E2E=1 to run Docker E2E test against official cashubtc/mintd:0.18.0",
)
def test_stock_cdk_v0180_boots_and_serves_migrated_sqlite_db(
    standard_nutshell_db: Tuple[pathlib.Path, FixtureMeta],
    tmp_path: pathlib.Path,
) -> None:
    src_path, meta = standard_nutshell_db
    work_dir = tmp_path / "cdk_work"
    work_dir.mkdir(parents=True)
    target_db = work_dir / "cdk-mintd.sqlite"

    report = asyncio.run(
        migrate_database(
            MigrationOptions(
                source=str(src_path),
                target=str(target_db),
                mnemonic=TEST_MNEMONIC,
                verify_after=True,
            )
        )
    )
    assert report.mint_info_seeded is True
    assert report.verification is not None and report.verification.passed

    # Write mnemonic secret file & CDK v0.18.0 config.toml
    secret_file = work_dir / "mnemonic.txt"
    secret_file.write_text(TEST_MNEMONIC, encoding="utf-8")

    config_toml = work_dir / "config.toml"
    config_toml.write_text(
        """
[info]
url = "http://127.0.0.1:3338"
listen_host = "0.0.0.0"
listen_port = 3338
mnemonic = "file:/data/mnemonic.txt"

[info.quote_ttl]
mint_ttl = 3600
melt_ttl = 3600

[mint_info]
name = "Migrated Nutshell Test Mint"
description = "Migrated from Nutshell 1.0.0 to stock CDK v0.18.0"

[database]
engine = "sqlite"

[[payment_backend]]
backend = "fakewallet"
unit = "sat"

[[payment_backend]]
backend = "fakewallet"
unit = "usd"

[fake_wallet]
fee_percent = 0.0
reserve_fee_min = 1
min_delay_time = 0
max_delay_time = 0
""".lstrip(),
        encoding="utf-8",
    )

    # 1. Run stock `cdk-mintd config init --existing-mint`
    init_cmd = [
        "docker",
        "run",
        "--rm",
        "-v",
        f"{work_dir}:/data",
        CDK_IMAGE,
        "cdk-mintd",
        "--work-dir",
        "/data",
        "config",
        "init",
        "--existing-mint",
        "--file",
        "/data/config.toml",
    ]
    init_res = subprocess.run(init_cmd, capture_output=True, text=True, check=False)
    assert init_res.returncode == 0, (
        f"stock cdk-mintd config init --existing-mint failed:\n"
        f"STDOUT:\n{init_res.stdout}\nSTDERR:\n{init_res.stderr}"
    )

    # 2. Boot stock `cdk-mintd` container and verify HTTP endpoints
    port = _find_free_port()
    container_name = f"cdk-e2e-{port}"
    run_cmd = [
        "docker",
        "run",
        "-d",
        "--rm",
        "--name",
        container_name,
        "-p",
        f"127.0.0.1:{port}:3338",
        "-v",
        f"{work_dir}:/data",
        CDK_IMAGE,
        "cdk-mintd",
        "--work-dir",
        "/data",
    ]
    subprocess.run(run_cmd, check=True, capture_output=True, text=True)
    base_url = f"http://127.0.0.1:{port}"
    try:
        # Wait for /v1/info
        ready = False
        for _ in range(40):
            try:
                resp = httpx.get(f"{base_url}/v1/info", timeout=2.0)
                if resp.status_code == 200:
                    ready = True
                    break
            except Exception:
                pass
            time.sleep(0.5)
        if not ready:
            logs = subprocess.run(
                ["docker", "logs", container_name], capture_output=True, text=True
            )
            pytest.fail(
                f"cdk-mintd failed to become ready:\n{logs.stdout}\n{logs.stderr}"
            )

        # Verify every served keyset hashes to its advertised NUT-02 ID
        ok, errs = verify_live_mint_keys(base_url)
        assert ok, f"NUT-02 keyset hash verification failed: {errs}"

        # Confirm migrated Nutshell keysets are served by stock CDK
        ks_ids = {
            ks["id"] for ks in httpx.get(f"{base_url}/v1/keysets").json()["keysets"]
        }
        assert meta["sat_ks_id"] in ks_ids
        assert meta["usd_ks_id"] in ks_ids

        # Verify NUT-07 /v1/checkstate returns exact SPENT and PENDING states
        spent_ys = meta["spent_ys"]
        pending_ys = meta["pending_ys"]
        cs_resp = httpx.post(
            f"{base_url}/v1/checkstate",
            json={"Ys": [*spent_ys, *pending_ys]},
            timeout=5.0,
        )
        assert cs_resp.status_code == 200, cs_resp.text
        states_map = {item["Y"]: item["state"] for item in cs_resp.json()["states"]}
        for y in spent_ys:
            assert states_map[y] == "SPENT"
        for y in pending_ys:
            assert states_map[y] == "PENDING"

        # Verify NUT-09 /v1/restore returns all migrated signed promises with exact C_
        signed_promises = meta["signed_promises"]
        restore_outputs = [
            {"amount": amt, "id": ks_id, "B_": b_hex}
            for amt, ks_id, b_hex, _c_hex, _ord in signed_promises
        ]
        res_resp = httpx.post(
            f"{base_url}/v1/restore",
            json={"outputs": restore_outputs},
            timeout=5.0,
        )
        assert res_resp.status_code == 200, res_resp.text
        body = res_resp.json()
        assert len(body["signatures"]) == len(signed_promises)
        returned_c = {
            out["B_"]: sig["C_"]
            for out, sig in zip(body["outputs"], body["signatures"])
        }
        for _amt, _ks_id, b_hex, c_hex, _ord in signed_promises:
            assert returned_c[b_hex] == c_hex

        # Verify migrated mint quotes deserialize cleanly in stock CDK v0.18.0
        for q_id, expected_state in (
            (MQ_ISSUED_ID, "ISSUED"),
            (MQ_PAID_ID, "PAID"),
            (MQ_UNPAID_ID, "UNPAID"),
        ):
            mq_resp = httpx.get(f"{base_url}/v1/mint/quote/bolt11/{q_id}", timeout=5.0)
            assert mq_resp.status_code == 200, f"{q_id}: {mq_resp.text}"
            assert mq_resp.json()["state"] == expected_state

        # Verify migrated melt quotes deserialize cleanly in stock CDK v0.18.0
        for q_id, expected_state in (
            (MELT_PAID_ID, "PAID"),
            (MELT_PENDING_ID, "PENDING"),
            (MELT_UNPAID_ID, "UNPAID"),
            (MELT_FAILED_ID, "UNPAID"),
        ):
            melt_resp = httpx.get(
                f"{base_url}/v1/melt/quote/bolt11/{q_id}", timeout=5.0
            )
            assert melt_resp.status_code == 200, f"{q_id}: {melt_resp.text}"
            assert melt_resp.json()["state"] == expected_state
    finally:
        subprocess.run(["docker", "stop", container_name], capture_output=True)
