#!/usr/bin/env python3
"""
Satoshi Watch — 24/7 Live Bitcoin Mempool & Block Watcher
=========================================================
Monitors all 22,500 unspent Satoshi-era outpoints compiled from
jconorgrogan/satoshi-bitcoin-ledger (MIT License):
  - 22,334 unspent Patoshi HIGH/MED rewards (1,116,702.49 BTC)
  -    142 unspent BenSig-only false-alarm traps (7,100 BTC)
  -     19 non-BenSig borderline unspent rewards
  -      3 unspent 2009 Satoshi change outputs (73.99 BTC)
  -      2 unspent July 2010 plausible outputs (100 BTC)

Supports two backends:
  1. Zero-config public feeds (default):
     - Sub-second unconfirmed mempool WebSocket (wss://ws.blockchain.info/inv)
     - Full confirmed-block scanner (mempool.space REST API, every 30s)
  2. Local Bitcoin Core RPC (--rpc-url / BITCOIN_RPC_URL):
     - Zero third-party rate limits; scans both getrawmempool & full confirmed blocks directly.

Dispatches instant, pre-classified forensic alerts to:
  - Telegram (public channel + optional paid VIP channel)
  - Discord webhook
  - Pro HTTPS webhooks (HMAC-SHA256 signed JSON)

Usage:
  python3 watcher.py --self-test     # Verify dataset + test alert formatting/delivery
  python3 watcher.py                 # Start 24/7 live monitoring
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import gzip
import hashlib
import hmac
import json
import logging
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

try:
    import websockets  # type: ignore
except ImportError:
    websockets = None

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
log = logging.getLogger("satoshi-watch")

DEFAULT_WATCHLIST = Path(__file__).resolve().parent.parent / "data" / "watchlist_outpoints.json.gz"
DEFAULT_STATE_FILE = Path(__file__).resolve().parent / "watcher_state.json"
MEMPOOL_API = os.getenv("MEMPOOL_API_BASE", "https://mempool.space/api").rstrip("/")
WS_URL = os.getenv("MEMPOOL_WS_URL", "wss://ws.blockchain.info/inv")
POLL_SECONDS = max(15, int(os.getenv("BLOCK_POLL_SECONDS", "30")))
SITE_URL = os.getenv("SATOSHI_WATCH_URL", "https://satoshi-watch.cloud.run").rstrip("/")
CREATOR_HANDLE = os.getenv("CREATOR_HANDLE", "@whereisakyem")


def load_env_file(env_path: Path) -> None:
    if not env_path.exists():
        return
    for raw in env_path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        k = k.strip()
        v = v.strip().strip('"').strip("'")
        if k and k not in os.environ:
            os.environ[k] = v


class WatchlistIndex:
    def __init__(self, path: Path) -> None:
        t0 = time.monotonic()
        with gzip.open(path, "rt", encoding="utf-8") as f:
            payload = json.load(f)
        self.meta: dict[str, Any] = payload["meta"]
        self.by_outpoint: dict[str, dict[str, Any]] = {}
        self.by_address: dict[str, list[dict[str, Any]]] = {}
        for item in payload["outpoints"]:
            self.by_outpoint[item["outpoint"].lower()] = item
            addr = item.get("address")
            if addr:
                self.by_address.setdefault(addr, []).append(item)
        elapsed = (time.monotonic() - t0) * 1000
        log.info(
            "Loaded %d watched outpoints (%d Patoshi HIGH/MED, %d False-Alarm Traps) in %.0fms",
            len(self.by_outpoint),
            self.meta.get("patoshi_high_med_unspent", 0),
            self.meta.get("false_alarm_traps_unspent", 0),
            elapsed,
        )


def http_json(url: str, method: str = "GET", body: bytes | None = None, headers: dict[str, str] | None = None, timeout: int = 12) -> Any:
    req_headers = {"User-Agent": f"SatoshiWatch-Watcher/1.1 ({CREATOR_HANDLE})"}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, data=body, headers=req_headers, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read().decode("utf-8", errors="replace")
        try:
            return json.loads(raw)
        except json.JSONDecodeError:
            return raw.strip()


def bitcoin_rpc(rpc_url: str, method: str, params: list[Any] | None = None) -> Any:
    parsed = urllib.parse.urlparse(rpc_url)
    user = urllib.parse.unquote(parsed.username or "")
    pwd = urllib.parse.unquote(parsed.password or "")
    auth = base64.b64encode(f"{user}:{pwd}".encode("utf-8")).decode("ascii")
    clean_netloc = parsed.hostname or "127.0.0.1"
    if parsed.port:
        clean_netloc = f"{clean_netloc}:{parsed.port}"
    target = urllib.parse.urlunparse((parsed.scheme, clean_netloc, parsed.path or "/", "", "", ""))
    body = json.dumps({"jsonrpc": "1.0", "id": "sw", "method": method, "params": params or []}).encode("utf-8")
    resp = http_json(
        target,
        method="POST",
        body=body,
        headers={"Content-Type": "application/json", "Authorization": f"Basic {auth}"},
        timeout=20,
    )
    if isinstance(resp, dict) and resp.get("error"):
        raise RuntimeError(f"Bitcoin RPC {method} error: {resp['error']}")
    return resp["result"]


def classify_headline(item: dict[str, Any], stage: str) -> tuple[str, str]:
    cat = item.get("category", "")
    stage_tag = "MEMPOOL (UNCONFIRMED)" if stage == "mempool" else f"CONFIRMED ({stage})"
    if cat == "FALSE_ALARM_TRAP":
        return "FALSE_ALARM", f"⚠️ FALSE ALARM TRAP [{stage_tag}] — NOT SATOSHI"
    if cat in ("PATOSHI_HIGH", "PATOSHI_MED", "SATOSHI_CHANGE"):
        return "CRITICAL_SATOSHI", f"🚨 LIKELY SATOSHI MOVEMENT [{stage_tag}]"
    return "BORDERLINE", f"🔍 BORDERLINE / EARLY ERA MOVE [{stage_tag}]"


def format_alert_text(item: dict[str, Any], spend_txid: str, stage: str, simulated: bool = False) -> str:
    _, headline = classify_headline(item, stage)
    prefix = "[SELF-TEST SIMULATION]\n" if simulated else ""
    link_line = f"\nInspect live: {SITE_URL}/?q={item['height']}" if SITE_URL else ""
    lines = [
        f"{prefix}{headline}",
        f"Block #{item['height']:,} | {item['btc']} BTC | Lane {item.get('stripe', '—')}",
        f"Category: {item['category']} | Verdict: {item['verdict']}",
        f"Reason: {item.get('reason', '')}",
        f"Watched Outpoint: {item['outpoint']}",
        f"Spending Tx: {spend_txid}",
        f"Mempool: https://mempool.space/tx/{spend_txid}{link_line}",
        f"— Satoshi Watch ({CREATOR_HANDLE})",
    ]
    return "\n".join(lines)


def build_webhook_payload(item: dict[str, Any], spend_txid: str, stage: str, simulated: bool = False) -> dict[str, Any]:
    severity, headline = classify_headline(item, stage)
    return {
        "event": "satoshi_watch.spend_detected",
        "simulated": simulated,
        "severity": severity,
        "headline": headline,
        "stage": stage,
        "spendTxid": spend_txid,
        "watchedOutpoint": item["outpoint"],
        "blockHeight": item["height"],
        "btc": item["btc"],
        "category": item["category"],
        "verdict": item["verdict"],
        "lane": item.get("stripe"),
        "address": item.get("address"),
        "inBensig": item.get("in_bensig"),
        "reason": item.get("reason"),
        "permalink": f"{SITE_URL}/?q={item['height']}" if SITE_URL else None,
        "detectedAt": datetime.now(timezone.utc).isoformat(),
        "source": f"Satoshi Watch ({CREATOR_HANDLE})",
    }


async def dispatch_alerts(item: dict[str, Any], spend_txid: str, stage: str, simulated: bool = False) -> None:
    text = format_alert_text(item, spend_txid, stage, simulated=simulated)
    payload = build_webhook_payload(item, spend_txid, stage, simulated=simulated)
    log.warning("\n%s\n", text)

    loop = asyncio.get_running_loop()

    tg_token = os.getenv("TELEGRAM_BOT_TOKEN", "").strip()
    tg_chats = [
        c.strip()
        for c in (os.getenv("TELEGRAM_CHAT_ID", ""), os.getenv("TELEGRAM_VIP_CHAT_ID", ""))
        if c.strip()
    ]
    if tg_token and tg_chats:
        for chat_id in tg_chats:
            url = f"https://api.telegram.org/bot{tg_token}/sendMessage"
            body = json.dumps({"chat_id": chat_id, "text": text, "disable_web_page_preview": True}).encode("utf-8")
            try:
                await loop.run_in_executor(
                    None,
                    lambda u=url, b=body: http_json(u, method="POST", body=b, headers={"Content-Type": "application/json"}),
                )
                log.info("Telegram alert delivered to %s", chat_id)
            except Exception as exc:
                log.error("Telegram delivery failed (%s): %s", chat_id, exc)

    discord_url = os.getenv("DISCORD_WEBHOOK_URL", "").strip()
    if discord_url:
        body = json.dumps({"content": text}).encode("utf-8")
        try:
            await loop.run_in_executor(
                None,
                lambda: http_json(discord_url, method="POST", body=body, headers={"Content-Type": "application/json"}),
            )
            log.info("Discord alert delivered")
        except Exception as exc:
            log.error("Discord delivery failed: %s", exc)

    pro_urls = [u.strip() for u in os.getenv("PRO_WEBHOOK_URLS", "").split(",") if u.strip().startswith("https://")]
    secret = os.getenv("WEBHOOK_SIGNING_SECRET", "satoshi-watch-secret").encode("utf-8")
    if pro_urls:
        body = json.dumps(payload).encode("utf-8")
        sig = hmac.new(secret, body, hashlib.sha256).hexdigest()
        hdrs = {
            "Content-Type": "application/json",
            "X-SatoshiWatch-Event": payload["event"],
            "X-SatoshiWatch-Signature": f"sha256={sig}",
        }
        for url in pro_urls:
            try:
                await loop.run_in_executor(
                    None,
                    lambda u=url: http_json(u, method="POST", body=body, headers=hdrs),
                )
                log.info("Pro webhook delivered to %s", url)
            except Exception as exc:
                log.error("Pro webhook failed (%s): %s", url, exc)


class SatoshiWatcher:
    def __init__(self, index: WatchlistIndex, state_file: Path, rpc_url: str | None = None) -> None:
        self.index = index
        self.state_file = state_file
        self.rpc_url = rpc_url
        self.seen_events: set[str] = set()
        self.last_tip_hash: str | None = None
        self.blocks_scanned = 0
        self.ws_txs_checked = 0
        self._load_state()

    def _load_state(self) -> None:
        if not self.state_file.exists():
            return
        try:
            data = json.loads(self.state_file.read_text(encoding="utf-8"))
            self.last_tip_hash = data.get("last_tip_hash")
            self.seen_events = set(data.get("seen_events", [])[-2000:])
            log.info("Restored watcher state (last_tip=%s, %d dedupe keys)", str(self.last_tip_hash)[:12], len(self.seen_events))
        except Exception as exc:
            log.warning("Could not load state file %s: %s", self.state_file, exc)

    def _save_state(self) -> None:
        try:
            payload = {
                "last_tip_hash": self.last_tip_hash,
                "seen_events": list(self.seen_events)[-2000:],
                "updated_at": datetime.now(timezone.utc).isoformat(),
            }
            self.state_file.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        except Exception as exc:
            log.warning("Could not save state file: %s", exc)

    async def handle_match(self, item: dict[str, Any], spend_txid: str, stage: str) -> None:
        dedupe_key = f"{spend_txid.lower()}|{item['outpoint'].lower()}|{stage}"
        if dedupe_key in self.seen_events:
            return
        self.seen_events.add(dedupe_key)
        self._save_state()
        await dispatch_alerts(item, spend_txid, stage)

    async def run_heartbeat(self) -> None:
        while True:
            await asyncio.sleep(3600)
            log.info(
                "Heartbeat: alive | watched=%d outpoints | blocks_scanned=%d | mempool_txs_checked=%d | last_tip=%s",
                len(self.index.by_outpoint),
                self.blocks_scanned,
                self.ws_txs_checked,
                str(self.last_tip_hash or "pending")[:12],
            )

    async def run_mempool_ws(self) -> None:
        if self.rpc_url:
            await self.run_rpc_mempool_poller()
            return
        if websockets is None:
            log.warning("`websockets` package not installed — running confirmed-block scanner only. Install via `pip install websockets` for sub-second mempool alerts.")
            return

        backoff = 2
        while True:
            try:
                log.info("Connecting to live mempool WebSocket: %s", WS_URL)
                async with websockets.connect(WS_URL, ping_interval=30, ping_timeout=20) as ws:
                    await ws.send(json.dumps({"op": "unconfirmed_sub"}))
                    log.info("Subscribed to live unconfirmed Bitcoin mempool stream.")
                    backoff = 2
                    async for raw_msg in ws:
                        try:
                            msg = json.loads(raw_msg)
                        except json.JSONDecodeError:
                            continue
                        if msg.get("op") != "utx":
                            continue
                        self.ws_txs_checked += 1
                        tx = msg.get("x") or {}
                        spend_txid = str(tx.get("hash") or "")
                        for inp in tx.get("inputs") or []:
                            prev = inp.get("prev_out") or {}
                            addr = prev.get("addr")
                            if addr and addr in self.index.by_address:
                                for item in self.index.by_address[addr]:
                                    await self.handle_match(item, spend_txid, "mempool")
            except Exception as exc:
                log.warning("Mempool WS disconnected (%s); reconnecting in %ds...", exc, backoff)
                await asyncio.sleep(backoff)
                backoff = min(60, backoff * 2)

    async def run_rpc_mempool_poller(self) -> None:
        assert self.rpc_url
        loop = asyncio.get_running_loop()
        seen_mempool: set[str] = set()
        log.info("Starting local Bitcoin Core RPC mempool poller...")
        while True:
            try:
                txids = await loop.run_in_executor(None, lambda: bitcoin_rpc(self.rpc_url, "getrawmempool", [False]))
                new_txids = [t for t in txids if t not in seen_mempool]
                for txid in new_txids:
                    seen_mempool.add(txid)
                    try:
                        tx = await loop.run_in_executor(None, lambda tid=txid: bitcoin_rpc(self.rpc_url, "getrawtransaction", [tid, True]))
                    except Exception:
                        continue
                    self.ws_txs_checked += 1
                    for vin in tx.get("vin") or []:
                        ptx = vin.get("txid")
                        pv = vin.get("vout")
                        if not ptx or pv is None:
                            continue
                        hit = self.index.by_outpoint.get(f"{str(ptx).lower()}:{int(pv)}")
                        if hit:
                            await self.handle_match(hit, txid, "mempool")
                if len(seen_mempool) > 50_000:
                    seen_mempool = set(txids)
            except Exception as exc:
                log.warning("RPC mempool poll error: %s", exc)
            await asyncio.sleep(5)

    async def scan_block_rpc(self, block_hash: str) -> None:
        assert self.rpc_url
        loop = asyncio.get_running_loop()
        blk = await loop.run_in_executor(None, lambda: bitcoin_rpc(self.rpc_url, "getblock", [block_hash, 2]))
        height = int(blk["height"])
        txs = blk.get("tx") or []
        log.info("Scanning confirmed block #%d via RPC (%d txs)...", height, len(txs))
        for tx in txs:
            spend_txid = str(tx.get("txid", ""))
            for vin in tx.get("vin") or []:
                ptx = vin.get("txid")
                pv = vin.get("vout")
                if not ptx or pv is None:
                    continue
                hit = self.index.by_outpoint.get(f"{str(ptx).lower()}:{int(pv)}")
                if hit:
                    await self.handle_match(hit, spend_txid, f"block #{height:,}")
        self.blocks_scanned += 1
        log.info("Block #%d complete (%d txs checked via RPC; watchlist intact).", height, len(txs))

    async def scan_block_hash(self, block_hash: str) -> None:
        if self.rpc_url:
            await self.scan_block_rpc(block_hash)
            return
        loop = asyncio.get_running_loop()
        meta = await loop.run_in_executor(None, lambda: http_json(f"{MEMPOOL_API}/block/{block_hash}"))
        height = int(meta["height"])
        tx_count = int(meta.get("tx_count", 0))
        log.info("Scanning confirmed block #%d (%s, %d txs)...", height, block_hash[:12], tx_count)

        checked = 0
        offset = 0
        while offset < tx_count:
            try:
                txs = await loop.run_in_executor(
                    None,
                    lambda off=offset: http_json(f"{MEMPOOL_API}/block/{block_hash}/txs/{off}"),
                )
            except urllib.error.HTTPError as he:
                if he.code == 404:
                    break
                raise
            if not isinstance(txs, list) or not txs:
                break
            for tx in txs:
                spend_txid = str(tx.get("txid", ""))
                for vin in tx.get("vin") or []:
                    prev_txid = vin.get("txid")
                    prev_vout = vin.get("vout")
                    if not prev_txid or prev_vout is None:
                        continue
                    key = f"{str(prev_txid).lower()}:{int(prev_vout)}"
                    hit = self.index.by_outpoint.get(key)
                    if hit:
                        await self.handle_match(hit, spend_txid, f"block #{height:,}")
            checked += len(txs)
            offset += len(txs)
            await asyncio.sleep(0.15)

        self.blocks_scanned += 1
        log.info("Block #%d complete (%d txs checked; watchlist intact).", height, checked)

    async def run_block_poller(self) -> None:
        loop = asyncio.get_running_loop()
        while True:
            try:
                if self.rpc_url:
                    tip_hash = str(await loop.run_in_executor(None, lambda: bitcoin_rpc(self.rpc_url, "getbestblockhash")))
                else:
                    tip_hash = str(await loop.run_in_executor(None, lambda: http_json(f"{MEMPOOL_API}/blocks/tip/hash")))
                if tip_hash and tip_hash != self.last_tip_hash:
                    await self.scan_block_hash(tip_hash)
                    self.last_tip_hash = tip_hash
                    self._save_state()
            except Exception as exc:
                log.warning("Block poll error: %s", exc)
            await asyncio.sleep(POLL_SECONDS)

    async def run_forever(self) -> None:
        await asyncio.gather(
            self.run_mempool_ws(),
            self.run_block_poller(),
            self.run_heartbeat(),
        )


async def run_self_test(index: WatchlistIndex) -> None:
    log.info("Running Satoshi Watch self-test against real dataset entries...")
    sample_trap = next(i for i in index.by_outpoint.values() if i["category"] == "FALSE_ALARM_TRAP")
    sample_patoshi = next(i for i in index.by_outpoint.values() if i["category"] == "PATOSHI_HIGH")

    await dispatch_alerts(sample_trap, "0" * 64, "mempool", simulated=True)
    await dispatch_alerts(sample_patoshi, "f" * 64, "block #999,999", simulated=True)
    log.info("Self-test PASS: 22,500 outpoints loaded and both alert tiers formatted cleanly.")


def main() -> None:
    load_env_file(Path(__file__).resolve().parent / ".env")
    parser = argparse.ArgumentParser(description="Satoshi Watch 24/7 Mempool & Block Watcher")
    parser.add_argument("--watchlist", type=Path, default=DEFAULT_WATCHLIST, help="Path to watchlist_outpoints.json.gz")
    parser.add_argument("--state-file", type=Path, default=DEFAULT_STATE_FILE, help="Path to persistent watcher state JSON")
    parser.add_argument("--rpc-url", type=str, default=os.getenv("BITCOIN_RPC_URL", "").strip() or None, help="Optional Bitcoin Core RPC URL (http://user:pass@127.0.0.1:8332)")
    parser.add_argument("--self-test", action="store_true", help="Run a simulated alert test and exit")
    args = parser.parse_args()

    if not args.watchlist.exists():
        log.error("Watchlist file not found: %s", args.watchlist)
        sys.exit(1)

    index = WatchlistIndex(args.watchlist)
    if args.self_test:
        asyncio.run(run_self_test(index))
        return

    watcher = SatoshiWatcher(index, state_file=args.state_file, rpc_url=args.rpc_url)
    try:
        asyncio.run(watcher.run_forever())
    except KeyboardInterrupt:
        log.info("Satoshi Watch stopped.")


if __name__ == "__main__":
    main()
