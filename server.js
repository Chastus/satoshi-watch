import crypto from 'node:crypto';
import dns from 'node:dns/promises';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import zlib from 'node:zlib';
import express from 'express';
import { getApps, initializeApp } from 'firebase-admin/app';
import { getAuth } from 'firebase-admin/auth';
import { getFirestore } from 'firebase-admin/firestore';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PUBLIC_SITE_URL = 'https://satoshi-watch.cloud.run';

// ---------------------------------------------------------------------------
// Load Firebase config & initialize Firebase Admin SDK
// ---------------------------------------------------------------------------
const firebaseConfigPath = path.join(__dirname, 'firebase-applet-config.json');
const firebaseConfig = JSON.parse(fs.readFileSync(firebaseConfigPath, 'utf8'));

let adminDb = null;
let adminAuth = null;
try {
  const adminApp = getApps().length
    ? getApps()[0]
    : initializeApp({ projectId: firebaseConfig.projectId });
  adminDb = getFirestore(adminApp, firebaseConfig.firestoreDatabaseId);
  adminAuth = getAuth(adminApp);
} catch (err) {
  console.warn('Firebase Admin initialization warning:', err.message);
}

// ---------------------------------------------------------------------------
// Load compiled Satoshi forensic dataset (22,500 watched outpoints + 55,001 blocks)
// ---------------------------------------------------------------------------
console.time('load-forensics');
const forensicsRaw = zlib.gunzipSync(
  fs.readFileSync(path.join(__dirname, 'data', 'forensics_index.json.gz'))
);
const forensics = JSON.parse(forensicsRaw.toString('utf8'));

const watchlistRaw = zlib.gunzipSync(
  fs.readFileSync(path.join(__dirname, 'data', 'watchlist_outpoints.json.gz'))
);
const watchlistData = JSON.parse(watchlistRaw.toString('utf8'));
console.timeEnd('load-forensics');

const blocks = forensics.blocks; // [h, ntime, lane, hdr79, extranonce, cb_value_sat, cb_txid, cb_addr]
const masterMap = forensics.master;
const diffMap = forensics.bensig_diff;
const spendsMap = forensics.spends;
const disputedMap = forensics.disputed;
const trapsList = forensics.false_alarm_traps;
const controlsByHeight = new Map(
  (forensics.controls || []).map((c) => [Number(c.height), c])
);

const byOutpoint = new Map();
const byAddress = new Map();
const byTxid = new Map();

function pushMap(map, key, val) {
  if (!key) return;
  const k = key.toLowerCase();
  if (!map.has(k)) map.set(k, []);
  map.get(k).push(val);
}

// Precompute nearest accepted Patoshi (HIGH/MED) prev/next height for all 55,001 blocks
const prevAccepted = new Int32Array(blocks.length).fill(-1);
const nextAccepted = new Int32Array(blocks.length).fill(-1);
let lastAcc = -1;
for (let h = 0; h < blocks.length; h++) {
  prevAccepted[h] = lastAcc;
  const m = masterMap[String(h)];
  if (m && (m.label === 'PATOSHI_HIGH' || m.label === 'PATOSHI_MED')) {
    lastAcc = h;
  }
}
let nextAcc = -1;
for (let h = blocks.length - 1; h >= 0; h--) {
  nextAccepted[h] = nextAcc;
  const m = masterMap[String(h)];
  if (m && (m.label === 'PATOSHI_HIGH' || m.label === 'PATOSHI_MED')) {
    nextAcc = h;
  }
}

// Precompute compact scatter-plot payload for the interactive Mining Lanes canvas
// Only blocks with hdr79 <= 64 (where all 5 Patoshi lanes live): flat typed pairs [h, b79]
const patoshiPoints = [];
const otherPoints = [];
for (let h = 0; h < blocks.length; h++) {
  const b = blocks[h];
  pushMap(byAddress, b[7], { type: 'block', height: h });
  pushMap(byTxid, b[6], { type: 'block', height: h });

  const b76 = b[8];
  if (h > 0 && b76 <= 64) {
    const m = masterMap[String(h)];
    if (m && (m.label === 'PATOSHI_HIGH' || m.label === 'PATOSHI_MED')) {
      patoshiPoints.push(h, b76);
    } else if (h % 2 === 0 || diffMap[String(h)]) {
      otherPoints.push(h, b76);
    }
  }
}
const lanesPlotJson = JSON.stringify({
  maxHeight: 55000,
  maxByte: 64,
  bensigCutoff: 49973,
  springStart: 50878,
  springEnd: 54316,
  patoshi: patoshiPoints,
  other: otherPoints
});
const lanesPlotGzip = zlib.gzipSync(lanesPlotJson);

// Index spend txids
for (const [hStr, sp] of Object.entries(spendsMap)) {
  if (sp.txid) {
    pushMap(byTxid, sp.txid, { type: 'spend', height: Number(hStr) });
  }
}

// Index all 22,500 watched outpoints
const changeOutpoints = [];
for (const item of watchlistData.outpoints) {
  byOutpoint.set(item.outpoint.toLowerCase(), item);
  if (item.category === 'SATOSHI_CHANGE') {
    changeOutpoints.push(item);
  }
  if (item.category === 'SATOSHI_CHANGE' || item.category === 'PLAUSIBLE_2010') {
    pushMap(byTxid, item.txid, { type: 'special', item });
    pushMap(byAddress, item.address, { type: 'special', item });
  }
}

const LANE_SHUTDOWNS = {
  S5: { lastHeight: 18004, lastDate: '2009-06-25', blocks: 2868 },
  S4: { lastHeight: 21296, lastDate: '2009-08-14', blocks: 3206 },
  S3: { lastHeight: 25735, lastDate: '2009-10-24', blocks: 4418 },
  S2: { lastHeight: 54301, lastDate: '2010-05-03', blocks: 6445 },
  S0: { lastHeight: 54316, lastDate: '2010-05-03', blocks: 5431 }
};

function formatUtc(unixSec) {
  return new Date(unixSec * 1000).toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
}

function buildBlockInspection(h, originHint = null) {
  const b = blocks[h];
  if (!b) return null;
  const [, ntime, lane, hdr79, extranonce, cbValueSat, cbTxid, cbAddr, hdr76] = b;
  const btc = Number((cbValueSat / 1e8).toFixed(8));
  const m = masterMap[String(h)] || null;
  const diff = diffMap[String(h)] || null;
  const spend = spendsMap[String(h)] || null;
  const disp = disputedMap[String(h)] || null;
  const ctrl = controlsByHeight.get(h) || null;
  const laneInfo = LANE_SHUTDOWNS[lane] || null;
  const retiredBeforeBlock = Boolean(laneInfo && h > laneInfo.lastHeight);

  const prevH = prevAccepted[h];
  const nextH = nextAccepted[h];
  const prevNode = prevH >= 0 ? { height: prevH, extranonce: blocks[prevH][4], lane: blocks[prevH][2] } : null;
  const nextNode = nextH >= 0 ? { height: nextH, extranonce: blocks[nextH][4], lane: blocks[nextH][2] } : null;

  let verdictCode = 'EXTERNAL_MINER';
  let verdictLabel = 'NOT SATOSHI · EXTERNAL MINER';
  let severity = 'neutral';
  let summary = '';
  let inBensig = false;

  if (h === 0) {
    verdictCode = 'GENESIS';
    verdictLabel = 'GENESIS BLOCK · UNSPENDABLE';
    severity = 'info';
    summary = 'Block #0 is the Bitcoin Genesis block. Its 50 BTC coinbase reward is excluded from the spendable UTXO set by protocol rules.';
  } else if (m && (m.label === 'PATOSHI_HIGH' || m.label === 'PATOSHI_MED')) {
    inBensig = Boolean(m.in_bensig);
    verdictCode = m.label;
    verdictLabel =
      m.label === 'PATOSHI_HIGH'
        ? 'LIKELY SATOSHI · PATOSHI HIGH'
        : 'LIKELY SATOSHI · PATOSHI MED';
    severity = 'satoshi';
    const extraNote = h > 49973
      ? ' Part of the 350 Spring 2010 Patoshi blocks missed by the older BenSig list.'
      : (!inBensig ? ' Added in the 2026 forensic rebuild (missed by BenSig).' : ' Confirmed on both the 2026 forensic ledger and BenSig list.');
    summary = `Matches Satoshi's ${lane} mining lane (Run #${m.run_id}, byte79=${hdr79}, extraNonce=${extranonce.toLocaleString('en-US')}).${extraNote}`;
  } else if (diff && diff.comparison === 'only_in_bensig') {
    inBensig = true;
    verdictCode = 'FALSE_ALARM_TRAP';
    verdictLabel = 'FALSE ALARM · BENSIG-ONLY EXCLUSION';
    severity = 'false_alarm';
    const reasons = [];
    if (retiredBeforeBlock && laneInfo) {
      reasons.push(`Lane ${lane} retired at Block #${laneInfo.lastHeight.toLocaleString('en-US')} (${laneInfo.lastDate}), well before this block was mined.`);
    } else if (diff.rule === 'retired') {
      reasons.push(`Mined in inactive lane ${lane} after Satoshi shut it down.`);
    }
    if (diff.rule === 'off_EN_track' || diff.reason === 'off_EN_track') {
      reasons.push('Its extraNonce counter breaks the surrounding Patoshi sequence.');
    } else if (diff.rule === 'mono_drop') {
      reasons.push('Its extraNonce reverses direction inside the run and fails the ordering check.');
    } else if (diff.rule === 'borderline') {
      reasons.push('Scored below the medium-confidence Patoshi threshold (borderline only).');
    } else if (diff.rule === 'outside_lanes') {
      reasons.push('Its nonce falls outside all five Patoshi mining lanes.');
    } else if (diff.reason && diff.rule !== 'retired') {
      reasons.push(`Excluded under rule: ${diff.reason}.`);
    }
    if (
      prevNode &&
      nextNode &&
      (extranonce > nextNode.extranonce || extranonce < prevNode.extranonce) &&
      !reasons.some((r) => r.includes('extraNonce'))
    ) {
      reasons.push(
        `Its extraNonce (${extranonce.toLocaleString('en-US')}) falls outside neighboring Patoshi counters (${prevNode.extranonce.toLocaleString('en-US')} → ${nextNode.extranonce.toLocaleString('en-US')}).`
      );
    }
    if (disp && disp.note) {
      reasons.push(disp.note);
    }
    summary = `Listed on Ben Sigman's legacy Patoshi list—making it a classic market false-alarm trap—but rejected by mining-only forensics. ${reasons.join(' ')}`;
  } else if (m && m.label === 'BORDERLINE') {
    verdictCode = 'BORDERLINE';
    verdictLabel = 'BORDERLINE · LOW CONFIDENCE';
    severity = 'warning';
    summary = `Falls in ${lane} near Run #${m.run_id} with low nonce byte (${hdr79}) and score below medium threshold. Excluded from the main 1,116,702.49 BTC balance.`;
  } else if (ctrl) {
    verdictCode = 'FALSE_ALARM_CONTROL';
    verdictLabel = 'FALSE ALARM · KNOWN NON-SATOSHI CONTROL';
    severity = 'false_alarm';
    summary = `Recorded non-Satoshi control block. Nonce lands in ${lane}, but extraNonce (${extranonce.toLocaleString('en-US')}) breaks Satoshi's neighboring Patoshi sequence.`;
  } else {
    const laneMsg = laneInfo
      ? (retiredBeforeBlock
          ? `Lane ${lane} had already retired on ${laneInfo.lastDate} (#${laneInfo.lastHeight.toLocaleString('en-US')}).`
          : `Falls inside ${lane} range by chance (~19.1% collision rate), but counter/timing do not fit any Patoshi run.`)
      : `Nonce lane ${lane} is outside Satoshi's five active lanes (S0, S2, S3, S4, S5).`;
    summary = `Ordinary early miner block outside the Patoshi pattern. ${laneMsg}`;
  }

  let snapshotStatus = 'unspent_or_external';
  if (h === 0) snapshotStatus = 'unspendable';
  else if (spend) snapshotStatus = 'spent';
  else if (m) snapshotStatus = m.spent_status;
  else if (diff) snapshotStatus = diff.spent_status === 'unspent_snapshot' ? 'unspent' : diff.spent_status;
  else if (ctrl) snapshotStatus = 'spent';

  const statusHuman =
    snapshotStatus === 'spent'
      ? 'Spent (historical)'
      : snapshotStatus === 'unspendable'
        ? 'Unspendable'
        : snapshotStatus === 'unspent'
          ? 'Unspent (Dec 19, 2026 census)'
          : 'Outside Patoshi census (use Live Check)';

  const xVerdictTag =
    verdictCode === 'FALSE_ALARM_TRAP' || verdictCode === 'FALSE_ALARM_CONTROL'
      ? '🚨 FALSE ALARM — NOT SATOSHI'
      : verdictCode === 'PATOSHI_HIGH' || verdictCode === 'PATOSHI_MED'
        ? `⚡ CONFIRMED PATOSHI (${verdictCode === 'PATOSHI_HIGH' ? 'HIGH' : 'MED'})`
        : verdictCode === 'BORDERLINE'
          ? '⚠️ BORDERLINE — LOW CONFIDENCE'
          : 'ℹ️ EXTERNAL EARLY MINER';

  const enChainStr = [
    prevNode ? `#${prevNode.height.toLocaleString('en-US')} (${prevNode.extranonce.toLocaleString('en-US')})` : null,
    `#${h.toLocaleString('en-US')} (${extranonce.toLocaleString('en-US')})`,
    nextNode ? `#${nextNode.height.toLocaleString('en-US')} (${nextNode.extranonce.toLocaleString('en-US')})` : null
  ]
    .filter(Boolean)
    .join(' → ');

  const permalink = `${PUBLIC_SITE_URL}/?q=${h}`;
  const xShareText = [
    `${xVerdictTag} | Bitcoin Block #${h.toLocaleString('en-US')} (${btc} BTC)`,
    `Lane: ${lane}${retiredBeforeBlock && laneInfo ? ` (retired ${laneInfo.lastDate})` : ''} | extraNonce: ${enChainStr}`,
    inBensig && verdictCode === 'FALSE_ALARM_TRAP'
      ? 'On BenSig legacy list, excluded by mining-only Patoshi forensics.'
      : summary.slice(0, 140),
    `Verify live: ${permalink} (via @whereisakyem)`
  ].join('\n');

  return {
    type: 'block',
    height: h,
    utc: formatUtc(ntime),
    ntime,
    lane,
    laneShutdown: laneInfo,
    retiredBeforeBlock,
    byte76: hdr76,
    byte79: hdr79,
    extranonce,
    btc,
    satoshis: cbValueSat,
    coinbaseTxid: cbTxid,
    vout: 0,
    address: cbAddr,
    verdictCode,
    verdictLabel,
    severity,
    summary,
    inBensig,
    spring2010: h > 49973 && (verdictCode === 'PATOSHI_HIGH' || verdictCode === 'PATOSHI_MED'),
    runId: m ? m.run_id : 0,
    score: m ? m.score : null,
    snapshotStatus,
    statusHuman,
    neighbors: { prev: prevNode, next: nextNode },
    bensigDiff: diff,
    spendAudit: spend,
    disputed52: disp,
    originHint,
    permalink,
    xShareText
  };
}

// ---------------------------------------------------------------------------
// Live Mempool.space helpers, BTC Price Cache, Rate Limiter & DNS SSRF Guard
// ---------------------------------------------------------------------------
const utxoCache = new Map();
const UTXO_TTL_MS = 60_000;

let priceCache = { ts: 0, usd: null };
const PRICE_TTL_MS = 300_000;

async function fetchJsonWithTimeout(url, timeoutMs = 8000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const resp = await fetch(url, {
      signal: controller.signal,
      headers: { 'User-Agent': 'SatoshiWatch/1.1 (+https://satoshi-watch.cloud.run)' }
    });
    if (!resp.ok) {
      throw new Error(`Upstream HTTP ${resp.status}`);
    }
    const text = await resp.text();
    try {
      return JSON.parse(text);
    } catch {
      return text.trim();
    }
  } finally {
    clearTimeout(timer);
  }
}

async function getLiveBtcUsd() {
  if (priceCache.usd && Date.now() - priceCache.ts < PRICE_TTL_MS) {
    return priceCache.usd;
  }
  try {
    const data = await fetchJsonWithTimeout('https://mempool.space/api/v1/prices', 4500);
    const usd = Number(data?.USD);
    if (Number.isFinite(usd) && usd > 0) {
      priceCache = { ts: Date.now(), usd };
      return usd;
    }
  } catch {
    // Keep stale cache if available
  }
  return priceCache.usd;
}

// Lightweight per-IP sliding window rate limiter for network-calling routes
function createRateLimiter(maxHits, windowMs) {
  const buckets = new Map();
  return (req, res, next) => {
    const ip = req.ip || req.socket?.remoteAddress || 'unknown';
    const now = Date.now();
    const list = (buckets.get(ip) || []).filter((ts) => now - ts < windowMs);
    if (list.length >= maxHits) {
      return res.status(429).json({ error: 'Rate limit exceeded. Please wait a moment and try again.' });
    }
    list.push(now);
    buckets.set(ip, list);
    if (buckets.size > 2000) {
      const oldest = buckets.keys().next().value;
      buckets.delete(oldest);
    }
    next();
  };
}

function isPrivateIp(ip) {
  const v = net.isIP(ip);
  if (v === 4) {
    const [a, b] = ip.split('.').map(Number);
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
    if (a === 169 && b === 254) return true; // Link-local / Cloud metadata
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a >= 224) return true; // Multicast/reserved
    return false;
  }
  if (v === 6) {
    const lower = ip.toLowerCase();
    if (lower === '::1' || lower === '::') return true;
    if (lower.startsWith('fc') || lower.startsWith('fd') || lower.startsWith('fe80') || lower.startsWith('ff')) return true;
    if (lower.startsWith('::ffff:')) {
      return isPrivateIp(lower.slice(7));
    }
    return false;
  }
  return true;
}

async function validatePublicWebhookUrl(rawUrl) {
  let u;
  try {
    u = new URL(rawUrl);
  } catch {
    return false;
  }
  if (u.protocol !== 'https:') return false;
  const host = u.hostname.toLowerCase();
  if (
    host === 'localhost' ||
    host.endsWith('.local') ||
    host.endsWith('.internal') ||
    host === 'metadata.google.internal'
  ) {
    return false;
  }
  if (net.isIP(host)) {
    return !isPrivateIp(host);
  }
  try {
    const records = await dns.lookup(host, { all: true });
    if (!records.length) return false;
    return records.every((rec) => !isPrivateIp(rec.address));
  } catch {
    return false;
  }
}

let lastScanAt = 0;
let lastScanEvent = null;

async function getLatestScanEvents() {
  if (adminDb) {
    try {
      const snap = await adminDb
        .collection('scanEvents')
        .orderBy('scannedAt', 'desc')
        .limit(5)
        .get();
      if (!snap.empty) {
        return snap.docs.map((d) => ({ id: d.id, ...d.data() }));
      }
    } catch (err) {
      console.warn('Could not read scanEvents from Firestore:', err.message);
    }
  }
  return lastScanEvent ? [lastScanEvent] : [];
}

// ---------------------------------------------------------------------------
// Express App
// ---------------------------------------------------------------------------
const app = express();
app.set('trust proxy', 1);
app.disable('x-powered-by');
app.use(express.json({ limit: '64kb' }));

app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  next();
});

const liveUtxoLimiter = createRateLimiter(30, 60_000);
const webhookTestLimiter = createRateLimiter(5, 60_000);

app.get('/firebase-config.json', (req, res) => {
  res.setHeader('Cache-Control', 'public, max-age=300');
  res.json(firebaseConfig);
});

app.get('/api/health', (req, res) => {
  res.json({
    ok: true,
    watchedOutpoints: byOutpoint.size,
    indexedBlocks: blocks.length
  });
});

app.get('/api/lanes-plot', (req, res) => {
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Cache-Control', 'public, max-age=86400');
  if (String(req.headers['accept-encoding'] || '').includes('gzip')) {
    res.setHeader('Content-Encoding', 'gzip');
    return res.send(lanesPlotGzip);
  }
  return res.send(lanesPlotJson);
});

const BTC_SEGWIT_ADDR = process.env.BTC_SEGWIT_ADDRESS || 'bc1qt9qqkk2dx96ap9edlcsl5w5m2z0zrxdp77ju3z';
const BTC_TAPROOT_ADDR = process.env.BTC_TAPROOT_ADDRESS || 'bc1psfqk7ntv8x2d4qd5lgxd7rh84nalyne4dr8cyydt6rs6pusqr2csejsynx';

app.get('/api/stats', async (req, res) => {
  const ruleCounts = {};
  for (const t of trapsList) {
    const k = t.rule || 'other';
    ruleCounts[k] = (ruleCounts[k] || 0) + 1;
  }
  const [recentScans, btcPriceUsd] = await Promise.all([
    getLatestScanEvents(),
    getLiveBtcUsd()
  ]);
  res.setHeader('Cache-Control', 'public, max-age=30');
  res.json({
    meta: watchlistData.meta,
    unspentPatoshiBtc: 1116702.49,
    deltaVsBensigBtc: 20800,
    unspentChangeBtc: 73.99,
    btcPriceUsd,
    laneShutdowns: LANE_SHUTDOWNS,
    trapRuleCounts: ruleCounts,
    recentScans,
    creator: '@whereisakyem',
    siteUrl: PUBLIC_SITE_URL,
    sourceRepo: 'https://github.com/jconorgrogan/satoshi-bitcoin-ledger',
    checkout: {
      proUrl: process.env.PRO_CHECKOUT_URL || '',
      sponsorUrl: process.env.SPONSOR_CHECKOUT_URL || '',
      btcSegwit: BTC_SEGWIT_ADDR,
      btcTaproot: BTC_TAPROOT_ADDR,
      usdcAddress: process.env.USDC_TIP_ADDRESS || '',
      chipperTag: process.env.CHIPPER_TAG || ''
    }
  });
});

// Live on-chain payment verifier for Satoshi Watch BTC payments
app.get('/api/verify-payment/:txid', liveUtxoLimiter, async (req, res) => {
  const txid = String(req.params.txid || '').trim().toLowerCase();
  if (!/^[a-f0-9]{64}$/.test(txid)) {
    return res.status(400).json({ error: 'Enter a valid 64-character Bitcoin transaction ID.' });
  }
  try {
    const [tx, btcPriceUsd] = await Promise.all([
      fetchJsonWithTimeout(`https://mempool.space/api/tx/${txid}`, 8000),
      getLiveBtcUsd()
    ]);
    const validTargets = new Set([BTC_SEGWIT_ADDR.toLowerCase(), BTC_TAPROOT_ADDR.toLowerCase()]);
    let paidSats = 0;
    let matchedAddr = null;
    for (const out of tx.vout || []) {
      const addr = String(out.scriptpubkey_address || '').toLowerCase();
      if (validTargets.has(addr)) {
        paidSats += Number(out.value || 0);
        matchedAddr = out.scriptpubkey_address;
      }
    }
    if (paidSats <= 0) {
      return res.json({
        verified: false,
        txid,
        message: 'Transaction found on-chain, but no output paid Satoshi Watch’s BTC address.'
      });
    }
    const btcPaid = Number((paidSats / 1e8).toFixed(8));
    const usdEst = btcPriceUsd ? Number((btcPaid * btcPriceUsd).toFixed(2)) : null;
    const confirmed = Boolean(tx.status?.confirmed);
    return res.json({
      verified: true,
      txid,
      matchedAddress: matchedAddr,
      satoshis: paidSats,
      btcPaid,
      usdEstimate: usdEst,
      confirmed,
      blockHeight: tx.status?.block_height ?? null,
      tierQualified: usdEst !== null ? (usdEst >= 180 ? 'Sponsor ($199/mo)' : usdEst >= 25 ? 'Pro ($29/mo)' : 'Support Tip') : 'Bitcoin Payment'
    });
  } catch (err) {
    return res.status(502).json({
      error: `Could not verify transaction yet (${err.message}). If just broadcast, wait 5–10 seconds and retry.`
    });
  }
});

app.get('/api/inspect', (req, res) => {
  const raw = String(req.query.q || '').trim();
  if (!raw) {
    return res.status(400).json({ error: 'Provide a block height (0-55000), Bitcoin address, or txid.' });
  }

  res.setHeader('Cache-Control', 'public, max-age=3600');

  const cleanNum = raw.replace(/^#/, '').replace(/,/g, '');
  if (/^\d{1,5}$/.test(cleanNum)) {
    const h = Number(cleanNum);
    if (h >= 0 && h < blocks.length) {
      return res.json(buildBlockInspection(h));
    }
    return res.status(404).json({
      error: `Block #${h.toLocaleString('en-US')} is outside the Satoshi era index (0 to 55,000).`
    });
  }

  const lower = raw.toLowerCase();

  if (byOutpoint.has(lower)) {
    const item = byOutpoint.get(lower);
    if (item.category === 'SATOSHI_CHANGE' || item.category === 'PLAUSIBLE_2010') {
      const permalink = `${PUBLIC_SITE_URL}/?q=${encodeURIComponent(item.outpoint)}`;
      return res.json({
        type: 'special',
        ...item,
        verdictLabel:
          item.category === 'SATOSHI_CHANGE'
            ? 'LIKELY SATOSHI · 2009 CHANGE OUTPUT'
            : 'PLAUSIBLE SATOSHI · JULY 2010 OUTPUT',
        severity: 'satoshi',
        statusHuman: 'Unspent (Dec 27, 2026 spot check)',
        permalink,
        xShareText: `⚡ ${item.category === 'SATOSHI_CHANGE' ? 'SATOSHI 2009 CHANGE OUTPUT' : 'PLAUSIBLE 2010 SATOSHI OUTPUT'} | ${item.btc} BTC\n${item.reason}\nVerify live: ${permalink} (via @whereisakyem)`
      });
    }
    return res.json(buildBlockInspection(item.height, `Matched outpoint ${item.outpoint}`));
  }

  if (/^[a-f0-9]{64}$/.test(lower)) {
    const hits = byTxid.get(lower);
    if (hits && hits.length) {
      const first = hits[0];
      if (first.type === 'special') {
        const item = first.item;
        const permalink = `${PUBLIC_SITE_URL}/?q=${encodeURIComponent(item.txid)}`;
        return res.json({
          type: 'special',
          ...item,
          verdictLabel:
            item.category === 'SATOSHI_CHANGE'
              ? 'LIKELY SATOSHI · 2009 CHANGE OUTPUT'
              : 'PLAUSIBLE SATOSHI · JULY 2010 OUTPUT',
          severity: 'satoshi',
          statusHuman: 'Unspent (Dec 27, 2026 spot check)',
          permalink,
          xShareText: `⚡ ${item.category} | ${item.btc} BTC\n${item.reason}\nVerify live: ${permalink} (via @whereisakyem)`
        });
      }
      const primary = buildBlockInspection(
        first.height,
        first.type === 'spend'
          ? `Matched first-spend transaction (${hits.length} audited reward${hits.length > 1 ? 's' : ''})`
          : 'Matched coinbase transaction'
      );
      primary.relatedHeights = hits.slice(0, 20).map((x) => x.height);
      return res.json(primary);
    }
    return res.status(404).json({
      error: 'Transaction ID not found in the first 55,001 blocks or audited Satoshi spends.'
    });
  }

  const addrHits = byAddress.get(lower);
  if (addrHits && addrHits.length) {
    const first = addrHits[0];
    if (first.type === 'special') {
      const item = first.item;
      const permalink = `${PUBLIC_SITE_URL}/?q=${encodeURIComponent(item.address)}`;
      return res.json({
        type: 'special',
        ...item,
        verdictLabel:
          item.category === 'SATOSHI_CHANGE'
            ? 'LIKELY SATOSHI · 2009 CHANGE OUTPUT'
            : 'PLAUSIBLE SATOSHI · JULY 2010 OUTPUT',
        severity: 'satoshi',
        statusHuman: 'Unspent (Dec 27, 2026 spot check)',
        permalink,
        xShareText: `⚡ ${item.category} | ${item.btc} BTC (${item.address})\n${item.reason}\nVerify live: ${permalink} (via @whereisakyem)`
      });
    }
    return res.json(buildBlockInspection(first.height, `Matched coinbase address ${raw}`));
  }

  return res.status(404).json({
    error: 'No matching block height (0-55,000), address, or transaction ID found.'
  });
});

app.get('/api/traps', (req, res) => {
  const rule = String(req.query.rule || '').trim();
  const stripe = String(req.query.stripe || '').trim().toUpperCase();
  const disputedOnly = req.query.disputed === '1' || req.query.disputed === 'true';
  const q = String(req.query.q || '').trim().toLowerCase();
  const page = Math.max(1, Number(req.query.page) || 1);
  const limit = Math.min(100, Math.max(10, Number(req.query.limit) || 25));

  let filtered = trapsList;
  if (rule) filtered = filtered.filter((t) => t.rule === rule);
  if (stripe) filtered = filtered.filter((t) => t.stripe === stripe);
  if (disputedOnly) filtered = filtered.filter((t) => t.disputed_52);
  if (q) {
    const cleanQ = q.replace(/^#/, '').replace(/,/g, '');
    filtered = filtered.filter(
      (t) =>
        String(t.height).includes(cleanQ) ||
        t.address.toLowerCase().includes(q) ||
        t.txid.toLowerCase().includes(q) ||
        (t.reason || '').toLowerCase().includes(q)
    );
  }

  const total = filtered.length;
  const start = (page - 1) * limit;
  const items = filtered.slice(start, start + limit);

  res.setHeader('Cache-Control', 'public, max-age=3600');
  res.json({
    total,
    page,
    limit,
    pages: Math.max(1, Math.ceil(total / limit)),
    items
  });
});

app.get('/api/watchlist.csv', (req, res) => {
  const header = 'height,utc,stripe,extranonce,byte79,btc,address,coinbase_txid,rule,reason,prev_patoshi_h,prev_patoshi_en,next_patoshi_h,next_patoshi_en,disputed_52';
  const lines = trapsList.map((t) =>
    [
      t.height,
      t.utc,
      t.stripe,
      t.extranonce,
      t.byte79,
      t.btc,
      t.address,
      t.txid,
      t.rule,
      `"${String(t.reason || '').replace(/"/g, '""')}"`,
      t.prev_h ?? '',
      t.prev_en ?? '',
      t.next_h ?? '',
      t.next_en ?? '',
      t.disputed_52 ? 'true' : 'false'
    ].join(',')
  );
  res.setHeader('Content-Type', 'text/csv; charset=utf-8');
  res.setHeader('Cache-Control', 'public, max-age=3600');
  res.setHeader('Content-Disposition', 'attachment; filename="satoshi-watch-142-false-alarm-traps.csv"');
  res.send([header, ...lines].join('\n') + '\n');
});

app.get('/api/live-utxo/:txid/:vout', liveUtxoLimiter, async (req, res) => {
  const txid = String(req.params.txid || '').toLowerCase();
  const vout = Number(req.params.vout);
  if (!/^[a-f0-9]{64}$/.test(txid) || !Number.isInteger(vout) || vout < 0 || vout > 999) {
    return res.status(400).json({ error: 'Invalid txid or vout.' });
  }

  const cacheKey = `${txid}:${vout}`;
  const cached = utxoCache.get(cacheKey);
  if (cached && Date.now() - cached.ts < UTXO_TTL_MS) {
    return res.json({ ...cached.data, cached: true });
  }

  try {
    const outspend = await fetchJsonWithTimeout(
      `https://mempool.space/api/tx/${txid}/outspend/${vout}`,
      8000
    );
    const data = {
      txid,
      vout,
      spent: Boolean(outspend.spent),
      spendTxid: outspend.txid || null,
      spendVin: outspend.vin ?? null,
      confirmed: outspend.status ? Boolean(outspend.status.confirmed) : null,
      spendHeight: outspend.status?.block_height ?? null,
      spendBlockTime: outspend.status?.block_time
        ? formatUtc(outspend.status.block_time)
        : null,
      checkedAt: new Date().toISOString(),
      source: 'mempool.space'
    };
    utxoCache.set(cacheKey, { ts: Date.now(), data });
    if (utxoCache.size > 500) {
      const oldestKey = utxoCache.keys().next().value;
      utxoCache.delete(oldestKey);
    }
    return res.json(data);
  } catch (err) {
    return res.status(502).json({
      error: `Live Bitcoin network check temporarily unavailable (${err.message}).`
    });
  }
});

// Live Tip Scan: checks up to 150 tip block txs + live outspend status of the 3 iconic 2009 change outputs
app.post('/api/scan-tip', async (req, res) => {
  const now = Date.now();
  if (lastScanEvent && now - lastScanAt < 45_000) {
    return res.json({ ...lastScanEvent, throttled: true });
  }

  try {
    const tipHash = await fetchJsonWithTimeout('https://mempool.space/api/blocks/tip/hash', 8000);
    const blockMeta = await fetchJsonWithTimeout(`https://mempool.space/api/block/${tipHash}`, 8000);
    const tipHeight = Number(blockMeta.height);
    const txCount = Number(blockMeta.tx_count || 0);

    // Fetch up to 6 pages (150 txs) in parallel + check all 3 unspent 2009 change outputs directly
    const offsets = [];
    for (let off = 0; off < Math.min(txCount, 150); off += 25) {
      offsets.push(off);
    }

    const [pageResults, changeChecks] = await Promise.all([
      Promise.all(
        offsets.map((off) =>
          fetchJsonWithTimeout(`https://mempool.space/api/block/${tipHash}/txs/${off}`, 8000).catch(() => [])
        )
      ),
      Promise.all(
        changeOutpoints.map(async (item) => {
          try {
            const st = await fetchJsonWithTimeout(
              `https://mempool.space/api/tx/${item.txid}/outspend/${item.vout}`,
              6000
            );
            return { item, spent: Boolean(st?.spent), spendTxid: st?.txid || null };
          } catch {
            return { item, spent: false, spendTxid: null };
          }
        })
      )
    ]);

    const matches = [];
    let txScanned = 0;
    for (const page of pageResults) {
      if (!Array.isArray(page)) continue;
      txScanned += page.length;
      for (const tx of page) {
        for (const vin of tx.vin || []) {
          if (!vin.txid) continue;
          const key = `${String(vin.txid).toLowerCase()}:${vin.vout}`;
          const hit = byOutpoint.get(key);
          if (hit) {
            matches.push({
              spendTxid: tx.txid,
              outpoint: key,
              height: hit.height,
              category: hit.category,
              verdict: hit.verdict,
              btc: hit.btc
            });
          }
        }
      }
    }

    for (const cc of changeChecks) {
      if (cc.spent) {
        matches.push({
          spendTxid: cc.spendTxid,
          outpoint: cc.item.outpoint,
          height: cc.item.height,
          category: cc.item.category,
          verdict: cc.item.verdict,
          btc: cc.item.btc
        });
      }
    }

    const event = {
      tipHeight,
      tipHash: String(tipHash),
      txScanned,
      blockTxTotal: txCount,
      changeVerifiedUnspent: changeChecks.filter((c) => !c.spent).length,
      matchesFound: matches.length,
      matches,
      status: matches.length > 0 ? 'alert' : 'clear',
      scannedAt: new Date().toISOString()
    };

    if (adminDb) {
      try {
        await adminDb.collection('scanEvents').doc(`block-${tipHeight}`).set({
          tipHeight: event.tipHeight,
          tipHash: event.tipHash,
          txScanned: event.txScanned,
          matchesFound: event.matchesFound,
          status: event.status,
          scannedAt: event.scannedAt
        });
      } catch (dbErr) {
        console.warn('Could not persist scanEvent to Firestore:', dbErr.message);
      }
    }

    lastScanAt = now;
    lastScanEvent = event;
    return res.json(event);
  } catch (err) {
    return res.status(502).json({
      error: `Could not reach Bitcoin network tip (${err.message}).`
    });
  }
});

// Authenticated Webhook Test Endpoint (verifies Firebase ID token + DNS SSRF check)
app.post('/api/test-webhook', webhookTestLimiter, async (req, res) => {
  if (!adminAuth || !adminDb) {
    return res.status(503).json({ error: 'Authentication service is unavailable.' });
  }
  const authHeader = String(req.headers.authorization || '');
  if (!authHeader.startsWith('Bearer ')) {
    return res.status(401).json({ error: 'Missing Authorization Bearer token.' });
  }
  const idToken = authHeader.slice(7).trim();
  let decoded;
  try {
    decoded = await adminAuth.verifyIdToken(idToken);
  } catch {
    return res.status(401).json({ error: 'Invalid or expired sign-in token.' });
  }

  const subId = String(req.body?.subscriptionId || '').trim();
  if (!subId || subId.length > 128) {
    return res.status(400).json({ error: 'Valid subscriptionId is required.' });
  }

  try {
    const docSnap = await adminDb.collection('alertSubscriptions').doc(subId).get();
    if (!docSnap.exists) {
      return res.status(404).json({ error: 'Alert subscription not found.' });
    }
    const sub = docSnap.data();
    if (sub.ownerId !== decoded.uid) {
      return res.status(403).json({ error: 'Not authorized to test this alert subscription.' });
    }
    if (sub.channelType !== 'webhook' && sub.channelType !== 'discord') {
      return res.status(400).json({
        error: 'Live HTTP ping tests are available for Webhook and Discord endpoints.'
      });
    }
    const isSafe = await validatePublicWebhookUrl(sub.endpoint);
    if (!isSafe) {
      return res.status(400).json({
        error: 'Endpoint must resolve to a public HTTPS host.'
      });
    }

    const samplePayload =
      sub.channelType === 'discord'
        ? {
            content:
              '⚠️ **[SATOSHI WATCH TEST ALERT]** Simulated False-Alarm Detection\n' +
              '• **Block #30,178** (`50 BTC`) — **FALSE ALARM (BenSig-Only Trap)**\n' +
              '• **Why:** Lane S5 retired June 25, 2009 (#18,004); extraNonce 123 overshoots neighbors 55 → 85.\n' +
              `• Inspect live: ${PUBLIC_SITE_URL}/?q=30178 (via @whereisakyem)`
          }
        : {
            event: 'satoshi_watch.test',
            simulated: true,
            verdict: 'FALSE_ALARM_BENSIG_ONLY',
            blockHeight: 30178,
            btc: 50,
            lane: 'S5',
            reason: 'Lane S5 retired June 25, 2009 (#18,004); extraNonce 123 exceeds neighbors 55 and 85.',
            permalink: `${PUBLIC_SITE_URL}/?q=30178`,
            timestamp: new Date().toISOString(),
            source: 'Satoshi Watch (@whereisakyem)'
          };

    const bodyStr = JSON.stringify(samplePayload);
    const sig = crypto
      .createHmac('sha256', subId)
      .update(bodyStr)
      .digest('hex');

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 7000);
    let resp;
    try {
      resp = await fetch(sub.endpoint, {
        method: 'POST',
        redirect: 'error',
        signal: controller.signal,
        headers: {
          'Content-Type': 'application/json',
          'X-SatoshiWatch-Event': 'satoshi_watch.test',
          'X-SatoshiWatch-Signature': `sha256=${sig}`
        },
        body: bodyStr
      });
    } finally {
      clearTimeout(timer);
    }

    return res.json({
      ok: resp.ok,
      statusCode: resp.status,
      message: resp.ok
        ? `Delivered simulated #30,178 test alert (HTTP ${resp.status}).`
        : `Endpoint responded with HTTP ${resp.status}.`
    });
  } catch (err) {
    return res.status(502).json({
      error: `Webhook delivery failed: ${err.message}`
    });
  }
});

app.use(express.static(path.join(__dirname, 'public'), { extensions: ['html'], maxAge: '10m' }));

app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

const port = Number(process.env.PORT) || 8080;
const host = process.env.K_SERVICE ? '0.0.0.0' : '127.0.0.1';

app.listen(port, host, () => {
  console.log(`Satoshi Watch listening on http://localhost:${port}`);
});
