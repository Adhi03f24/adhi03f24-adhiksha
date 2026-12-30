"""BTC, ETH, and TRC-20 public blockchain explorer wallet tracing tool."""

from __future__ import annotations

import datetime as dt
import os
import time
from decimal import Decimal
from typing import Any
from urllib.parse import quote

import httpx

from adhiksha.schemas.enums import ExecutionMode, IOCType, ProviderMode
from adhiksha.security.ioc_validator import validate_ioc
from adhiksha.security.ssrf_guard import DnsResolver, SSRFBlockedError
from mcp_servers.common.envelope import (
    ToolEnvelope,
    build_envelope,
    error_envelope,
    load_demo_dataset,
)
from mcp_servers.mcp_osint_free.domain_ip_tools import (
    SafeHTTPStatusError,
    parse_execution_mode,
    safe_http_get_json,
    scrub_exact,
)

_CHAIN_ALIASES: dict[str, tuple[str, IOCType]] = {
    "btc": ("btc", IOCType.CRYPTO_BTC),
    "bitcoin": ("btc", IOCType.CRYPTO_BTC),
    "eth": ("eth", IOCType.CRYPTO_ETH),
    "ethereum": ("eth", IOCType.CRYPTO_ETH),
    "trc20": ("trc20", IOCType.CRYPTO_TRC20),
    "tron": ("trc20", IOCType.CRYPTO_TRC20),
    "trx": ("trc20", IOCType.CRYPTO_TRC20),
}


def _epoch_to_iso(value: Any, *, millis: bool = False) -> str | None:
    if value is None:
        return None
    try:
        numeric = float(value)
    except (TypeError, ValueError):
        return str(value) if str(value).strip() else None
    if millis:
        numeric = numeric / 1000.0
    if numeric <= 0:
        return None
    return dt.datetime.fromtimestamp(numeric, tz=dt.UTC).isoformat().replace("+00:00", "Z")


def _format_units(raw_amount: int | str, decimals: int, symbol: str) -> str:
    try:
        amount = Decimal(str(raw_amount)) / (Decimal(10) ** decimals)
    except Exception:
        return f"0 {symbol}"
    normalized = format(amount.normalize(), "f") if amount != 0 else "0"
    return f"{normalized} {symbol}"


def _update_bounds(
    timestamps: list[str],
) -> tuple[str | None, str | None]:
    if not timestamps:
        return None, None
    sorted_ts = sorted(timestamps)
    return sorted_ts[0], sorted_ts[-1]


async def _trace_btc(
    address: str,
    max_txs: int,
    *,
    transport: httpx.AsyncBaseTransport | None,
    ssrf_resolver: DnsResolver | None,
) -> tuple[dict[str, Any], list[str]]:
    quoted_addr = quote(address, safe="")
    info, _h1, _u1 = await safe_http_get_json(
        f"https://blockstream.info/api/address/{quoted_addr}",
        transport=transport,
        ssrf_resolver=ssrf_resolver,
        execution_mode=ExecutionMode.LIVE,
    )
    if not isinstance(info, dict):
        raise ValueError("Unexpected non-object Blockstream address response")

    raw_chain = info.get("chain_stats")
    chain_stats = raw_chain if isinstance(raw_chain, dict) else {}
    raw_mempool = info.get("mempool_stats")
    mempool_stats = raw_mempool if isinstance(raw_mempool, dict) else {}
    funded = int(chain_stats.get("funded_txo_sum", 0))
    spent = int(chain_stats.get("spent_txo_sum", 0))
    balance_sats = funded - spent
    tx_count = int(chain_stats.get("tx_count", 0)) + int(mempool_stats.get("tx_count", 0))

    warnings: list[str] = []
    counterparties: list[dict[str, Any]] = []
    timestamps: list[str] = []

    try:
        txs, _h2, _u2 = await safe_http_get_json(
            f"https://blockstream.info/api/address/{quoted_addr}/txs",
            transport=transport,
            ssrf_resolver=ssrf_resolver,
            execution_mode=ExecutionMode.LIVE,
        )
    except (SafeHTTPStatusError, ValueError, RuntimeError) as exc:
        warnings.append(f"Blockstream /txs lookup failed: {exc}")
        txs = []

    if isinstance(txs, list):
        for tx in txs[:max_txs]:
            if not isinstance(tx, dict):
                continue
            tx_hash = str(tx.get("txid", ""))
            raw_status = tx.get("status")
            status = raw_status if isinstance(raw_status, dict) else {}
            ts = _epoch_to_iso(status.get("block_time"))
            if ts:
                timestamps.append(ts)

            in_addrs: list[tuple[str, int]] = []
            for vin in tx.get("vin", []):
                if not isinstance(vin, dict):
                    continue
                raw_prevout = vin.get("prevout")
                prevout = raw_prevout if isinstance(raw_prevout, dict) else {}
                src = prevout.get("scriptpubkey_address")
                if isinstance(src, str) and src:
                    in_addrs.append((src, int(prevout.get("value", 0))))

            out_addrs: list[tuple[str, int]] = []
            for vout in tx.get("vout", []):
                if not isinstance(vout, dict):
                    continue
                dst = vout.get("scriptpubkey_address")
                if isinstance(dst, str) and dst:
                    out_addrs.append((dst, int(vout.get("value", 0))))

            sent_from_target = any(src == address for src, _ in in_addrs)
            if sent_from_target:
                for dst, val in out_addrs:
                    if dst != address:
                        counterparties.append(
                            {
                                "address": dst,
                                "direction": "outbound",
                                "value": _format_units(val, 8, "BTC"),
                                "tx_hash": tx_hash,
                                "timestamp": ts,
                                "known_exchange_tag": None,
                            }
                        )
                        if len(counterparties) >= max_txs:
                            break
            else:
                received_val = sum(val for dst, val in out_addrs if dst == address)
                src_addr = in_addrs[0][0] if in_addrs else "coinbase"
                counterparties.append(
                    {
                        "address": src_addr,
                        "direction": "inbound",
                        "value": _format_units(received_val, 8, "BTC"),
                        "tx_hash": tx_hash,
                        "timestamp": ts,
                        "known_exchange_tag": None,
                    }
                )
            if len(counterparties) >= max_txs:
                break

    first_seen, last_seen = _update_bounds(timestamps)
    return (
        {
            "chain": "btc",
            "address": address,
            "balance": _format_units(balance_sats, 8, "BTC"),
            "tx_count": tx_count,
            "first_seen": first_seen,
            "last_seen": last_seen,
            "counterparties": counterparties[:max_txs],
        },
        warnings,
    )


async def _trace_eth(
    address: str,
    max_txs: int,
    *,
    transport: httpx.AsyncBaseTransport | None,
    ssrf_resolver: DnsResolver | None,
    etherscan_api_key: str,
) -> tuple[dict[str, Any], list[str]]:
    warnings: list[str] = []
    counterparties: list[dict[str, Any]] = []
    timestamps: list[str] = []
    target_lower = address.lower()

    if etherscan_api_key:
        scrub_vals = (etherscan_api_key,)
        bal_resp, _h1, _u1 = await safe_http_get_json(
            "https://api.etherscan.io/api",
            params={
                "module": "account",
                "action": "balance",
                "address": address,
                "tag": "latest",
                "apikey": etherscan_api_key,
            },
            transport=transport,
            ssrf_resolver=ssrf_resolver,
            execution_mode=ExecutionMode.LIVE,
            scrub_values=scrub_vals,
        )
        raw_balance = bal_resp.get("result", "0") if isinstance(bal_resp, dict) else "0"
        tx_resp, _h2, _u2 = await safe_http_get_json(
            "https://api.etherscan.io/api",
            params={
                "module": "account",
                "action": "txlist",
                "address": address,
                "startblock": 0,
                "endblock": 99999999,
                "page": 1,
                "offset": max_txs,
                "sort": "desc",
                "apikey": etherscan_api_key,
            },
            transport=transport,
            ssrf_resolver=ssrf_resolver,
            execution_mode=ExecutionMode.LIVE,
            scrub_values=scrub_vals,
        )
        tx_list = tx_resp.get("result", []) if isinstance(tx_resp, dict) and isinstance(tx_resp.get("result"), list) else []
        for tx in tx_list[:max_txs]:
            if not isinstance(tx, dict):
                continue
            src = str(tx.get("from", "")).lower()
            dst = str(tx.get("to", "")).lower()
            ts = _epoch_to_iso(tx.get("timeStamp"))
            if ts:
                timestamps.append(ts)
            is_outbound = src == target_lower
            counterparties.append(
                {
                    "address": dst if is_outbound else src,
                    "direction": "outbound" if is_outbound else "inbound",
                    "value": _format_units(str(tx.get("value", "0")), 18, "ETH"),
                    "tx_hash": str(tx.get("hash", "")),
                    "timestamp": ts,
                    "known_exchange_tag": None,
                }
            )
        first_seen, last_seen = _update_bounds(timestamps)
        return (
            {
                "chain": "eth",
                "address": target_lower,
                "balance": _format_units(str(raw_balance), 18, "ETH"),
                "tx_count": len(tx_list),
                "first_seen": first_seen,
                "last_seen": last_seen,
                "counterparties": counterparties[:max_txs],
            },
            warnings,
        )

    # Public Blockscout v2 fallback when ETHERSCAN_API_KEY is not set.
    quoted_addr = quote(target_lower, safe="")
    info, _h1, _u1 = await safe_http_get_json(
        f"https://eth.blockscout.com/api/v2/addresses/{quoted_addr}",
        transport=transport,
        ssrf_resolver=ssrf_resolver,
        execution_mode=ExecutionMode.LIVE,
    )
    if not isinstance(info, dict):
        raise ValueError("Unexpected non-object Blockscout address response")
    raw_balance = str(info.get("coin_balance") or "0")

    try:
        tx_resp, _h2, _u2 = await safe_http_get_json(
            f"https://eth.blockscout.com/api/v2/addresses/{quoted_addr}/transactions",
            transport=transport,
            ssrf_resolver=ssrf_resolver,
            execution_mode=ExecutionMode.LIVE,
        )
    except (SafeHTTPStatusError, ValueError, RuntimeError) as exc:
        warnings.append(f"Blockscout /transactions lookup failed: {exc}")
        tx_resp = {}

    items = tx_resp.get("items", []) if isinstance(tx_resp, dict) and isinstance(tx_resp.get("items"), list) else []
    for tx in items[:max_txs]:
        if not isinstance(tx, dict):
            continue
        raw_src = tx.get("from")
        src_obj = raw_src if isinstance(raw_src, dict) else {}
        raw_dst = tx.get("to")
        dst_obj = raw_dst if isinstance(raw_dst, dict) else {}
        src = str(src_obj.get("hash", "")).lower()
        dst = str(dst_obj.get("hash", "")).lower()
        ts_raw = tx.get("timestamp")
        ts = str(ts_raw) if isinstance(ts_raw, str) and ts_raw else None
        if ts:
            timestamps.append(ts)
        is_outbound = src == target_lower
        peer_obj = dst_obj if is_outbound else src_obj
        tag = peer_obj.get("name") if isinstance(peer_obj.get("name"), str) else None
        counterparties.append(
            {
                "address": dst if is_outbound else src,
                "direction": "outbound" if is_outbound else "inbound",
                "value": _format_units(str(tx.get("value") or "0"), 18, "ETH"),
                "tx_hash": str(tx.get("hash", "")),
                "timestamp": ts,
                "known_exchange_tag": tag,
            }
        )

    tx_count_raw = info.get("tx_count")
    tx_count = int(tx_count_raw) if isinstance(tx_count_raw, (int, str)) and str(tx_count_raw).isdigit() else len(items)
    first_seen, last_seen = _update_bounds(timestamps)
    return (
        {
            "chain": "eth",
            "address": target_lower,
            "balance": _format_units(raw_balance, 18, "ETH"),
            "tx_count": tx_count,
            "first_seen": first_seen,
            "last_seen": last_seen,
            "counterparties": counterparties[:max_txs],
        },
        warnings,
    )


async def _trace_trc20(
    address: str,
    max_txs: int,
    *,
    transport: httpx.AsyncBaseTransport | None,
    ssrf_resolver: DnsResolver | None,
    trongrid_api_key: str,
) -> tuple[dict[str, Any], list[str]]:
    warnings: list[str] = []
    counterparties: list[dict[str, Any]] = []
    timestamps: list[str] = []
    quoted_addr = quote(address, safe="")

    if trongrid_api_key:
        scrub_vals = (trongrid_api_key,)
        payload, _h1, _u1 = await safe_http_get_json(
            f"https://api.trongrid.io/v1/accounts/{quoted_addr}/transactions/trc20",
            headers={"TRON-PRO-API-KEY": trongrid_api_key, "Accept": "application/json"},
            params={"limit": max_txs},
            transport=transport,
            ssrf_resolver=ssrf_resolver,
            execution_mode=ExecutionMode.LIVE,
            scrub_values=scrub_vals,
        )
        tx_rows = payload.get("data", []) if isinstance(payload, dict) and isinstance(payload.get("data"), list) else []
        for tx in tx_rows[:max_txs]:
            if not isinstance(tx, dict):
                continue
            src = str(tx.get("from", ""))
            dst = str(tx.get("to", ""))
            raw_token_info = tx.get("token_info")
            token_info = raw_token_info if isinstance(raw_token_info, dict) else {}
            decimals = int(token_info.get("decimals", 6))
            symbol = str(token_info.get("symbol", "USDT"))
            ts = _epoch_to_iso(tx.get("block_timestamp"), millis=True)
            if ts:
                timestamps.append(ts)
            is_outbound = src == address
            counterparties.append(
                {
                    "address": dst if is_outbound else src,
                    "direction": "outbound" if is_outbound else "inbound",
                    "value": _format_units(str(tx.get("value", "0")), decimals, symbol),
                    "tx_hash": str(tx.get("transaction_id", "")),
                    "timestamp": ts,
                    "known_exchange_tag": None,
                }
            )
        first_seen, last_seen = _update_bounds(timestamps)
        return (
            {
                "chain": "trc20",
                "address": address,
                "balance": "unknown (TronGrid TRC20 history)",
                "tx_count": len(tx_rows),
                "first_seen": first_seen,
                "last_seen": last_seen,
                "counterparties": counterparties[:max_txs],
            },
            warnings,
        )

    # Public TronScan API fallback when TRONGRID_API_KEY is not set.
    info, _h1, _u1 = await safe_http_get_json(
        "https://apilist.tronscanapi.com/api/accountv2",
        params={"address": address},
        transport=transport,
        ssrf_resolver=ssrf_resolver,
        execution_mode=ExecutionMode.LIVE,
    )
    balance_str = "0 TRX"
    tx_count = 0
    if isinstance(info, dict):
        balance_str = _format_units(str(info.get("balance", 0)), 6, "TRX")
        tx_count = int(info.get("totalTransactionCount", 0))
        trc20_tokens = info.get("trc20token_balances")
        if isinstance(trc20_tokens, list):
            for tok in trc20_tokens:
                if isinstance(tok, dict) and str(tok.get("tokenAbbr", "")).upper() == "USDT":
                    decimals = int(tok.get("tokenDecimal", 6))
                    balance_str = _format_units(str(tok.get("balance", 0)), decimals, "USDT")
                    break

    try:
        tx_resp, _h2, _u2 = await safe_http_get_json(
            "https://apilist.tronscanapi.com/api/token_trc20/transfers",
            params={"limit": max_txs, "relatedAddress": address},
            transport=transport,
            ssrf_resolver=ssrf_resolver,
            execution_mode=ExecutionMode.LIVE,
        )
    except (SafeHTTPStatusError, ValueError, RuntimeError) as exc:
        warnings.append(f"TronScan TRC-20 transfers lookup failed: {exc}")
        tx_resp = {}

    transfers = (
        tx_resp.get("token_transfers", [])
        if isinstance(tx_resp, dict) and isinstance(tx_resp.get("token_transfers"), list)
        else []
    )
    for tx in transfers[:max_txs]:
        if not isinstance(tx, dict):
            continue
        src = str(tx.get("from_address", ""))
        dst = str(tx.get("to_address", ""))
        raw_token_info = tx.get("tokenInfo")
        token_info = raw_token_info if isinstance(raw_token_info, dict) else {}
        decimals = int(token_info.get("tokenDecimal", 6))
        symbol = str(token_info.get("tokenAbbr", "USDT"))
        ts = _epoch_to_iso(tx.get("block_ts"), millis=True)
        if ts:
            timestamps.append(ts)
        is_outbound = src == address
        tag_key = "to_address_tag" if is_outbound else "from_address_tag"
        tag_obj = tx.get(tag_key)
        if isinstance(tag_obj, dict):
            exchange_tag = tag_obj.get(tag_key) or tag_obj.get("tag")
        elif isinstance(tag_obj, str) and tag_obj:
            exchange_tag = tag_obj
        else:
            exchange_tag = None
        counterparties.append(
            {
                "address": dst if is_outbound else src,
                "direction": "outbound" if is_outbound else "inbound",
                "value": _format_units(str(tx.get("quant", "0")), decimals, symbol),
                "tx_hash": str(tx.get("transaction_id", "")),
                "timestamp": ts,
                "known_exchange_tag": exchange_tag,
            }
        )

    first_seen, last_seen = _update_bounds(timestamps)
    return (
        {
            "chain": "trc20",
            "address": address,
            "balance": balance_str,
            "tx_count": tx_count or len(transfers),
            "first_seen": first_seen,
            "last_seen": last_seen,
            "counterparties": counterparties[:max_txs],
        },
        warnings,
    )


async def crypto_wallet_trace(
    chain: str,
    address: str,
    max_txs: int = 20,
    execution_mode: str = "demo",
    *,
    transport: httpx.AsyncBaseTransport | None = None,
    ssrf_resolver: DnsResolver | None = None,
    etherscan_api_key: str | None = None,
    trongrid_api_key: str | None = None,
) -> ToolEnvelope:
    """Trace public BTC, ETH, or TRC-20 wallets (strict Base58 enforced in live mode)."""
    started = time.monotonic()
    tool_name = "osint_crypto_wallet_trace"
    mode = parse_execution_mode(execution_mode)
    if mode is None:
        return error_envelope(
            tool_name=tool_name,
            error_code="INVALID_EXECUTION_MODE",
            message=f"Unsupported execution_mode: {execution_mode}",
            provider_mode=ProviderMode.UNCONFIGURED,
            started_at=started,
            tainted=True,
        )

    chain_entry = _CHAIN_ALIASES.get((chain or "").strip().lower())
    if chain_entry is None:
        return error_envelope(
            tool_name=tool_name,
            error_code="UNSUPPORTED_CHAIN",
            message=f"Unsupported blockchain '{chain}'. Allowed: btc, eth, trc20",
            provider_mode=ProviderMode.DEMO_FIXTURE if mode == ExecutionMode.DEMO else ProviderMode.LIVE,
            started_at=started,
            tainted=True,
        )
    norm_chain, ioc_type = chain_entry

    validated = validate_ioc(ioc_type, address, execution_mode=mode)
    if validated is None:
        return error_envelope(
            tool_name=tool_name,
            error_code="INVALID_WALLET_ADDRESS",
            message=f"Invalid {norm_chain.upper()} wallet address for {mode.value} mode: {address}",
            provider_mode=ProviderMode.DEMO_FIXTURE if mode == ExecutionMode.DEMO else ProviderMode.LIVE,
            started_at=started,
            tainted=True,
        )
    norm_addr = validated.normalized_value
    tx_cap = max(1, min(int(max_txs), 100))

    if mode == ExecutionMode.DEMO:
        dataset = load_demo_dataset()
        wallets_map = dataset.get("crypto_wallets", {})
        hit: dict[str, Any] | None = None
        if isinstance(wallets_map, dict):
            if norm_addr in wallets_map:
                hit = dict(wallets_map[norm_addr])
            else:
                for k, v in wallets_map.items():
                    if str(k).lower() == norm_addr.lower() and isinstance(v, dict):
                        hit = dict(v)
                        break
        if hit is not None:
            hit["counterparties"] = list(hit.get("counterparties", []))[:tx_cap]
            return build_envelope(
                tool_name=tool_name,
                data=hit,
                provider_mode=ProviderMode.DEMO_FIXTURE,
                tainted=True,
                started_at=started,
            )
        return build_envelope(
            tool_name=tool_name,
            data={
                "chain": norm_chain,
                "address": norm_addr,
                "balance": "0",
                "tx_count": 0,
                "first_seen": None,
                "last_seen": None,
                "counterparties": [],
            },
            provider_mode=ProviderMode.MOCK,
            tainted=True,
            started_at=started,
            warnings=[
                f"Wallet '{norm_addr}' not found in syndicate_demo_dataset.json crypto_wallets; returned synthetic MOCK response"
            ],
        )

    es_key = (etherscan_api_key if etherscan_api_key is not None else os.getenv("ETHERSCAN_API_KEY", "")).strip()
    tg_key = (trongrid_api_key if trongrid_api_key is not None else os.getenv("TRONGRID_API_KEY", "")).strip()
    scrub_vals = tuple(k for k in (es_key, tg_key) if k)

    try:
        if norm_chain == "btc":
            data, warnings = await _trace_btc(
                norm_addr, tx_cap, transport=transport, ssrf_resolver=ssrf_resolver
            )
        elif norm_chain == "eth":
            data, warnings = await _trace_eth(
                norm_addr,
                tx_cap,
                transport=transport,
                ssrf_resolver=ssrf_resolver,
                etherscan_api_key=es_key,
            )
        else:
            data, warnings = await _trace_trc20(
                norm_addr,
                tx_cap,
                transport=transport,
                ssrf_resolver=ssrf_resolver,
                trongrid_api_key=tg_key,
            )
    except SSRFBlockedError as exc:
        return error_envelope(
            tool_name=tool_name,
            error_code=exc.error_code,
            message=scrub_exact(str(exc), scrub_vals),
            provider_mode=ProviderMode.LIVE,
            started_at=started,
            tainted=True,
        )
    except (SafeHTTPStatusError, ValueError, RuntimeError) as exc:
        return error_envelope(
            tool_name=tool_name,
            error_code="CRYPTO_TRACE_FAILED",
            message=scrub_exact(str(exc), scrub_vals),
            provider_mode=ProviderMode.LIVE,
            started_at=started,
            tainted=True,
        )

    return build_envelope(
        tool_name=tool_name,
        data=data,
        provider_mode=ProviderMode.LIVE,
        tainted=True,
        started_at=started,
        warnings=warnings,
    )
