# Satoshi Watch — 24/7 Mempool & Block Watcher

Monitors all **22,500 unspent Satoshi-era outpoints** in ~15 MB of RAM:
- **22,334** unspent Patoshi HIGH/MED rewards (`1,116,702.49 BTC`)
- **142** unspent BenSig-only false-alarm traps (`7,100 BTC`)
- **19** non-BenSig borderline rewards
- **3** unspent 2009 Satoshi change outputs (`73.99 BTC`)
- **2** unspent July 2010 plausible outputs (`100 BTC`)

## Quick Start (Any $5 VPS, Railway, Fly.io, or Local Machine)

```bash
cd watcher
pip install -r requirements.txt
cp .env.example .env
# Edit .env with your TELEGRAM_BOT_TOKEN / DISCORD_WEBHOOK_URL / PRO_WEBHOOK_URLS

# Verify end-to-end formatting and delivery immediately:
python3 watcher.py --self-test

# Run 24/7 live mempool WebSocket + confirmed block scanner:
python3 watcher.py
```

## Verifying Pro Webhook Signatures

Every Pro webhook POST includes `X-SatoshiWatch-Signature: sha256=<hex>`, computed as `HMAC-SHA256(WEBHOOK_SIGNING_SECRET, raw_body)`.
