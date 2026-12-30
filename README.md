# Satoshi Watch

Live Satoshi Nakamoto on-chain false-alarm checker, interactive 22,368-block Patoshi mining lanes map, 142 BenSig false-alarm trap watchlist, and 24/7 Bitcoin mempool & block watcher.

**Live App:** https://satoshi-watch.cloud.run  
**Curated by:** [@whereisakyem](https://x.com/whereisakyem)  
**Forensic Data Source:** [jconorgrogan/satoshi-bitcoin-ledger](https://github.com/jconorgrogan/satoshi-bitcoin-ledger) (MIT License)

---

## Features

- **Instant False-Alarm Checker (`#0–#55,000`):** Search any early Bitcoin block height, address, or transaction ID for an immediate Patoshi vs. BenSig forensic verdict, `extraNonce` neighbor bracket, lane retirement status, and 1-click live mainnet UTXO check.
- **Interactive 5-Lane Patoshi Mining Map:** Clickable canvas scatter plot of all **22,368 Patoshi blocks** (`hdr76`), the BenSig `#49,973` cutoff, Spring 2010 `+350` tail, and `#30,178` / `#3,654` false alarms.
- **142 Unspent BenSig False-Alarm Traps:** Filterable table and CSV export (`/api/watchlist.csv`) of the 142 unspent blocks (7,100 BTC) on Ben Sigman's legacy list excluded by mining-only forensics.
- **1-Click Shareable X Verdict Card PNG & `?q=` Permalinks:** Generate 1200×630 forensic cards directly in the browser for X replies.
- **Live Alerts & Pro Webhooks:** Google Sign-In + persistent alert subscriptions (Webhook, Discord, Telegram, Email) with authenticated HMAC-SHA256 test-ping delivery and SSRF protection.
- **Standalone 24/7 Mempool & Block Watcher (`watcher/`):** Lightweight Python `asyncio` daemon loading all **22,500 exact unspent outpoints** in ~15 MB RAM, supporting live mempool WebSockets, `mempool.space` block scanning, or local Bitcoin Core RPC (`--rpc-url`).

## Quick Start

### Web App & REST API

```bash
npm install   # or: bun install
npm start     # listens on http://localhost:8080
```

Key endpoints:
- `GET /api/inspect?q=30178` — Forensic verdict for any block `0–55000`, address, or txid
- `GET /api/traps` — Filterable JSON feed of the 142 false-alarm traps
- `GET /api/watchlist.csv` — CSV export of the 142 false-alarm traps
- `GET /api/live-utxo/:txid/:vout` — Live mainnet outspend check via `mempool.space`
- `GET /api/lanes-plot` — Compact 22,368-block Patoshi lanes plot data
- `GET /api/stats` — Summary metrics, live BTC/USD price, and latest tip scan telemetry

### Standalone 24/7 Mempool & Block Watcher

```bash
cd watcher
pip install -r requirements.txt
cp .env.example .env
# Test end-to-end formatting & delivery:
python3 watcher.py --self-test
# Start 24/7 live watcher (or pass --rpc-url for local Bitcoin Core):
python3 watcher.py
```

## License

MIT License — see [LICENSE](LICENSE). Built on forensic ledger data from [jconorgrogan/satoshi-bitcoin-ledger](https://github.com/jconorgrogan/satoshi-bitcoin-ledger) (MIT License, Conor Grogan, 2026).
