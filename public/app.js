import { initializeApp } from 'https://www.gstatic.com/firebasejs/11.6.0/firebase-app.js';
import {
  getAuth,
  GoogleAuthProvider,
  onAuthStateChanged,
  signInWithPopup,
  signOut
} from 'https://www.gstatic.com/firebasejs/11.6.0/firebase-auth.js';
import {
  addDoc,
  collection,
  deleteDoc,
  doc,
  getFirestore,
  onSnapshot,
  query,
  updateDoc,
  where
} from 'https://www.gstatic.com/firebasejs/11.6.0/firebase-firestore.js';

// ---------------------------------------------------------------------------
// Localhost normalization guard for Firebase Auth (127.0.0.1 -> localhost)
// ---------------------------------------------------------------------------
const currentUrl = new URL(window.location.href);
if (currentUrl.hostname === '127.0.0.1') {
  currentUrl.hostname = 'localhost';
  window.location.replace(currentUrl.toString());
}

export const SUPPORT_WALLETS = {
  xHandle: '@whereisakyem',
  btc: '',
  usdc: ''
};

// ---------------------------------------------------------------------------
// Firebase initialization & structured Firestore error handling
// ---------------------------------------------------------------------------
let auth = null;
let db = null;
let currentUser = null;
let unsubSubs = null;
let unsubWatch = null;

const OperationType = {
  CREATE: 'create',
  UPDATE: 'update',
  DELETE: 'delete',
  LIST: 'list',
  GET: 'get',
  WRITE: 'write'
};

function handleFirestoreError(error, operationType, path) {
  const u = auth?.currentUser;
  const errInfo = {
    error: error instanceof Error ? error.message : String(error),
    operationType,
    path,
    authInfo: {
      userId: u?.uid ?? null,
      email: u?.email ?? null,
      emailVerified: u?.emailVerified ?? null,
      isAnonymous: u?.isAnonymous ?? null,
      tenantId: u?.tenantId ?? null,
      providerInfo:
        u?.providerData?.map((p) => ({
          providerId: p.providerId,
          email: p.email
        })) || []
    }
  };
  console.error('Firestore Error: ', JSON.stringify(errInfo));
  throw new Error(JSON.stringify(errInfo));
}

function showAuthFallback(reason) {
  const banner = document.getElementById('auth-fallback-banner');
  const msg = document.getElementById('auth-fallback-msg');
  const link = document.getElementById('auth-fallback-link');
  const standalone = new URL(window.location.href);
  if (standalone.hostname === '127.0.0.1') standalone.hostname = 'localhost';
  msg.textContent = reason;
  link.href = standalone.toString();
  banner.hidden = false;
}

async function ensureSignedIn() {
  if (!auth) throw new Error('Sign-in is still initializing. Please try again in a moment.');
  if (auth.currentUser) return auth.currentUser;

  const standalone = new URL(window.location.href);
  if (standalone.hostname === '127.0.0.1') {
    standalone.hostname = 'localhost';
    window.location.replace(standalone.toString());
    return null;
  }

  if (window.self !== window.top) {
    showAuthFallback('Sign-in popups are blocked inside embedded preview frames. Open Satoshi Watch in a full browser tab to sign in with Google.');
  }

  try {
    const cred = await signInWithPopup(auth, new GoogleAuthProvider());
    document.getElementById('auth-fallback-banner').hidden = true;
    return cred.user;
  } catch (err) {
    const code = err?.code || '';
    if (
      code === 'auth/popup-blocked' ||
      code === 'auth/popup-closed-by-user' ||
      code === 'auth/cancelled-popup-request' ||
      code === 'auth/unauthorized-domain'
    ) {
      showAuthFallback(
        code === 'auth/unauthorized-domain'
          ? 'This domain is still propagating for Google Sign-In. Wait ~60 seconds and reload, or open in a standalone browser window.'
          : 'Google Sign-In popup was blocked or closed. Open Satoshi Watch in a standalone browser tab to sign in.'
      );
    }
    throw err;
  }
}

async function initFirebase() {
  try {
    const resp = await fetch('/firebase-config.json');
    if (!resp.ok) throw new Error('Could not load Firebase config');
    const cfg = await resp.json();
    const app = initializeApp(cfg);
    auth = getAuth(app);
    db = getFirestore(app, cfg.firestoreDatabaseId);

    onAuthStateChanged(auth, (user) => {
      currentUser = user;
      renderAuthSlot(user);
      syncUserListeners(user);
    });
  } catch (err) {
    console.error('Firebase init failed:', err);
  }
}

function renderAuthSlot(user) {
  const slot = document.getElementById('auth-slot');
  const hint = document.getElementById('sub-auth-hint');
  if (!user) {
    slot.innerHTML = '<button type="button" class="btn btn-outline" id="signin-btn">Sign in with Google</button>';
    document.getElementById('signin-btn').addEventListener('click', () => {
      ensureSignedIn().catch(() => {});
    });
    if (hint) hint.textContent = 'Sign in with Google on save to manage & test your webhooks.';
    return;
  }
  const safeName = escapeHtml(user.displayName || user.email || 'Signed In');
  slot.innerHTML = `
    <div class="auth-user-chip">
      <span>${safeName}</span>
      <button type="button" class="text-btn" id="signout-btn">Sign out</button>
    </div>
  `;
  document.getElementById('signout-btn').addEventListener('click', () => signOut(auth));
  if (hint) hint.textContent = `Signed in as ${user.email || user.displayName}. Saved alerts sync instantly.`;
}

function syncUserListeners(user) {
  unsubSubs?.();
  unsubSubs = null;
  unsubWatch?.();
  unsubWatch = null;

  if (!user || !db) {
    renderSubscriptions([]);
    renderWatchlist([]);
    return;
  }

  const subsQuery = query(
    collection(db, 'alertSubscriptions'),
    where('ownerId', '==', user.uid)
  );
  unsubSubs = onSnapshot(
    subsQuery,
    (snap) => {
      const rows = snap.docs
        .map((d) => ({ id: d.id, ...d.data() }))
        .sort((a, b) => String(b.createdAt || '').localeCompare(String(a.createdAt || '')));
      renderSubscriptions(rows);
    },
    (err) => {
      try {
        handleFirestoreError(err, OperationType.LIST, 'alertSubscriptions');
      } catch {
        document.getElementById('my-subscriptions-list').innerHTML =
          '<p class="empty-state">Could not load alert subscriptions. Please reload.</p>';
      }
    }
  );

  const watchQuery = query(
    collection(db, 'savedWatchItems'),
    where('ownerId', '==', user.uid)
  );
  unsubWatch = onSnapshot(
    watchQuery,
    (snap) => {
      const rows = snap.docs
        .map((d) => ({ id: d.id, ...d.data() }))
        .sort((a, b) => String(b.createdAt || '').localeCompare(String(a.createdAt || '')));
      renderWatchlist(rows);
    },
    (err) => {
      try {
        handleFirestoreError(err, OperationType.LIST, 'savedWatchItems');
      } catch {
        document.getElementById('saved-watchlist-container').innerHTML =
          '<p class="empty-state">Could not load saved watchlist.</p>';
      }
    }
  );
}

// ---------------------------------------------------------------------------
// Utility helpers
// ---------------------------------------------------------------------------
function escapeHtml(str) {
  return String(str ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

const fmtNum = (n) => Number(n).toLocaleString('en-US');

function fmtUsdCompact(usd) {
  if (!Number.isFinite(usd)) return '';
  if (usd >= 1e9) return `$${(usd / 1e9).toFixed(1)}B`;
  if (usd >= 1e6) return `$${(usd / 1e6).toFixed(0)}M`;
  return `$${Math.round(usd).toLocaleString('en-US')}`;
}

// ---------------------------------------------------------------------------
// 1. Live Chain Tip, BTC/USD Valuation & Stats
// ---------------------------------------------------------------------------
let liveBtcUsd = null;

async function loadStats() {
  try {
    const resp = await fetch('/api/stats');
    if (!resp.ok) return;
    const data = await resp.json();
    renderLanes(data.laneShutdowns || {});
    if (data.recentScans && data.recentScans.length) {
      updateTipStrip(data.recentScans[0]);
    }
    if (data.btcPriceUsd && Number.isFinite(data.btcPriceUsd)) {
      liveBtcUsd = data.btcPriceUsd;
      const patoshiUsd = fmtUsdCompact(1116702.49 * liveBtcUsd);
      const trapsUsd = fmtUsdCompact(7100 * liveBtcUsd);
      document.getElementById('patoshi-usd-sub').textContent =
        `~${patoshiUsd} live · 22,334 rewards (+20,800 vs BenSig)`;
      document.getElementById('traps-usd-sub').textContent =
        `7,100 BTC (~${trapsUsd}) on BenSig, excluded here`;
    }
    if (data.checkout) {
      applyCheckoutConfig(data.checkout);
    }
  } catch (err) {
    console.warn('Stats load warning:', err);
  }
}

const PAYMENT_CATALOG = {
  USDC: [
    { id: 'base', label: 'Base (Recommended · <$0.01)', address: '0x81358157C731842d6d022660B3D46c89570F0636', qr: '/qr-evm.svg', warn: 'Only send USDC on the Base blockchain to this address.' },
    { id: 'solana', label: 'Solana (SPL · Fast)', address: '7G6Yr51QaGv7AtTdfsWBLVP8xMfdqZQRvnjGq8wnv479', qr: '/qr-solana.svg', warn: 'Only send USDC as an SPL token on the Solana blockchain.' },
    { id: 'arbitrum', label: 'Arbitrum One', address: '0x81358157C731842d6d022660B3D46c89570F0636', qr: '/qr-evm.svg', warn: 'Only send USDC on the Arbitrum One blockchain.' },
    { id: 'polygon', label: 'Polygon', address: '0x81358157C731842d6d022660B3D46c89570F0636', qr: '/qr-evm.svg', warn: 'Only send USDC on the Polygon blockchain.' },
    { id: 'erc20', label: 'Ethereum (ERC-20)', address: '0x81358157C731842d6d022660B3D46c89570F0636', qr: '/qr-evm.svg', warn: 'Only send USDC (ERC-20) on Ethereum mainnet.' },
    { id: 'stellar', label: 'Stellar (Memo Required)', address: 'GCXPII64QUQV7UL3N47ZTOSTGREN2ARLEWGNVLIJM7USUUKO736MYN3F', qr: '/qr-stellar.svg', memoLabel: 'REQUIRED MEMO ID (USDC STELLAR)', memo: '1588737266', warn: 'Only send USDC on Stellar AND include Memo ID 1588737266.' }
  ],
  USDT: [
    { id: 'trc20', label: 'Tron (TRC-20 · Popular)', address: 'TGaznypP1DYpJTj47PhoHKB8qJEK3tx3Af', qr: '/qr-tron.svg', warn: 'Only send USDT as a TRC-20 token on the Tron blockchain.' },
    { id: 'solana', label: 'Solana (SPL · Fast)', address: '7G6Yr51QaGv7AtTdfsWBLVP8xMfdqZQRvnjGq8wnv479', qr: '/qr-solana.svg', warn: 'Only send USDT as an SPL token on Solana.' },
    { id: 'bep20', label: 'BNB Smart Chain (BEP-20)', address: '0x81358157C731842d6d022660B3D46c89570F0636', qr: '/qr-evm.svg', warn: 'Only send USDT (BEP-20) on BNB Smart Chain (BSC).' },
    { id: 'polygon', label: 'Polygon', address: '0x81358157C731842d6d022660B3D46c89570F0636', qr: '/qr-evm.svg', warn: 'Only send USDT on the Polygon blockchain.' },
    { id: 'erc20', label: 'Ethereum (ERC-20)', address: '0x81358157C731842d6d022660B3D46c89570F0636', qr: '/qr-evm.svg', warn: 'Only send USDT (ERC-20) on Ethereum mainnet.' }
  ],
  BTC: [
    { id: 'segwit', label: 'Bitcoin SegWit (bc1q · Best)', address: 'bc1qt9qqkk2dx96ap9edlcsl5w5m2z0zrxdp77ju3z', qr: '/qr-segwit.svg', isBtc: true, warn: 'Only send Bitcoin (BTC) mainnet assets to this SegWit address.' },
    { id: 'taproot', label: 'Bitcoin Taproot (bc1p)', address: 'bc1psfqk7ntv8x2d4qd5lgxd7rh84nalyne4dr8cyydt6rs6pusqr2csejsynx', qr: '/qr-taproot.svg', isBtc: true, warn: 'Only send Bitcoin (BTC) mainnet assets to this Taproot address.' }
  ],
  PYUSD: [
    { id: 'solana', label: 'Solana (SPL · Fast)', address: '7G6Yr51QaGv7AtTdfsWBLVP8xMfdqZQRvnjGq8wnv479', qr: '/qr-solana.svg', warn: 'Only send PYUSD as an SPL token on Solana.' },
    { id: 'erc20', label: 'Ethereum (ERC-20)', address: '0x81358157C731842d6d022660B3D46c89570F0636', qr: '/qr-evm.svg', warn: 'Only send PYUSD (ERC-20) on Ethereum mainnet.' },
    { id: 'stellar', label: 'Stellar (Memo Required)', address: 'GCXPII64QUQV7UL3N47ZTOSTGREN2ARLEWGNVLIJM7USUUKO736MYN3F', qr: '/qr-stellar.svg', memoLabel: 'REQUIRED MEMO ID (PYUSD STELLAR)', memo: '1097489075', warn: 'Only send PYUSD on Stellar AND include Memo ID 1097489075.' }
  ],
  RLUSD: [
    { id: 'xrpl', label: 'XRP Ledger (Tag Required)', address: 'rsHX63diJupXExCfrx5we7EnS5nrRLWiXF', qr: '/qr-xrp.svg', memoLabel: 'REQUIRED DESTINATION TAG', memo: '3247527064', warn: 'Only send RLUSD on XRP Ledger AND include Destination Tag 3247527064.' },
    { id: 'erc20', label: 'Ethereum (ERC-20)', address: '0x81358157C731842d6d022660B3D46c89570F0636', qr: '/qr-evm.svg', warn: 'Only send RLUSD (ERC-20) on Ethereum mainnet.' }
  ]
};

const payState = {
  plan: 'pro',
  usd: 29,
  asset: 'USDC',
  netIdx: 0
};

function populateNetworkSelect() {
  const sel = document.getElementById('pay-network-select');
  if (!sel) return;
  const nets = PAYMENT_CATALOG[payState.asset] || [];
  sel.innerHTML = nets.map((n, i) => `<option value="${i}">${escapeHtml(n.label)}</option>`).join('');
  sel.value = String(payState.netIdx);
}

function renderPayCheckout() {
  const nets = PAYMENT_CATALOG[payState.asset] || [];
  const rail = nets[payState.netIdx] || nets[0];
  if (!rail) return;

  const qrImg = document.getElementById('pay-qr-img');
  const badgeEl = document.getElementById('pay-network-badge');
  const amtEl = document.getElementById('pay-selected-amount');
  const addrEl = document.getElementById('pay-active-addr');
  const warnEl = document.getElementById('pay-warning-text');
  const memoBox = document.getElementById('pay-memo-box');
  const memoLabel = document.getElementById('pay-memo-label');
  const memoVal = document.getElementById('pay-memo-value');
  const walletLink = document.getElementById('open-btc-wallet-link');
  const dmLink = document.getElementById('confirm-dm-link');
  if (!qrImg || !addrEl) return;

  document.querySelectorAll('.asset-pill').forEach((btn) => {
    const active = btn.dataset.asset === payState.asset;
    btn.className = `btn btn-sm asset-pill ${active ? 'btn-primary' : 'btn-outline'}`;
    btn.setAttribute('aria-pressed', String(active));
  });

  qrImg.src = rail.qr;
  badgeEl.textContent = `${payState.asset} · ${rail.label.split(' (')[0]}`;
  addrEl.textContent = rail.address;
  warnEl.textContent = rail.warn;

  if (rail.memo) {
    memoBox.hidden = false;
    memoLabel.textContent = rail.memoLabel || 'REQUIRED MEMO / TAG';
    memoVal.textContent = rail.memo;
  } else {
    memoBox.hidden = true;
  }

  let btcAmt = null;
  if (payState.asset === 'BTC') {
    if (payState.usd > 0 && liveBtcUsd) {
      btcAmt = (payState.usd / liveBtcUsd).toFixed(5);
      amtEl.textContent = `$${payState.usd}/mo ≈ ${btcAmt} BTC`;
    } else if (payState.usd > 0) {
      amtEl.textContent = `$${payState.usd}/mo in BTC`;
    } else {
      amtEl.textContent = 'Any BTC amount';
    }
    const labelEnc = encodeURIComponent(`Satoshi Watch ${payState.plan.toUpperCase()}`);
    walletLink.href = btcAmt ? `bitcoin:${rail.address}?amount=${btcAmt}&label=${labelEnc}` : `bitcoin:${rail.address}?label=${labelEnc}`;
    walletLink.hidden = false;
  } else {
    amtEl.textContent = payState.usd > 0 ? `$${payState.usd} ${payState.asset} / mo` : `Any ${payState.asset} amount`;
    walletLink.hidden = true;
  }

  const proBtcEl = document.getElementById('plan-pro-btc');
  const sponBtcEl = document.getElementById('plan-sponsor-btc');
  if (liveBtcUsd) {
    if (proBtcEl) proBtcEl.textContent = `(≈${(29 / liveBtcUsd).toFixed(5)} BTC)`;
    if (sponBtcEl) sponBtcEl.textContent = `(≈${(199 / liveBtcUsd).toFixed(5)} BTC)`;
  }

  const txVal = document.getElementById('payment-txid-input')?.value.trim() || '';
  const dmText = `Hey @whereisakyem — I paid for Satoshi Watch (${payState.plan}) via ${payState.asset} on ${rail.label.split(' (')[0]}.${txVal ? ' Tx: ' + txVal : ''}`;
  dmLink.href = `https://x.com/messages/compose?text=${encodeURIComponent(dmText)}`;
}

function applyCheckoutConfig(checkout) {
  if (checkout.btcSegwit) PAYMENT_CATALOG.BTC[0].address = checkout.btcSegwit;
  if (checkout.btcTaproot) PAYMENT_CATALOG.BTC[1].address = checkout.btcTaproot;
  renderPayCheckout();
}

document.querySelectorAll('.plan-pill').forEach((btn) => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('.plan-pill').forEach((b) => b.setAttribute('aria-pressed', String(b === btn)));
    payState.plan = btn.dataset.plan;
    payState.usd = Number(btn.dataset.usd) || 0;
    renderPayCheckout();
  });
});

document.querySelectorAll('.asset-pill').forEach((btn) => {
  btn.addEventListener('click', () => {
    payState.asset = btn.dataset.asset;
    payState.netIdx = 0;
    populateNetworkSelect();
    renderPayCheckout();
  });
});

document.getElementById('pay-network-select')?.addEventListener('change', (e) => {
  payState.netIdx = Number(e.target.value) || 0;
  renderPayCheckout();
});

document.getElementById('copy-pay-addr-btn')?.addEventListener('click', async (e) => {
  const btn = e.currentTarget;
  const rail = PAYMENT_CATALOG[payState.asset][payState.netIdx];
  try {
    await navigator.clipboard.writeText(rail.address);
    btn.textContent = 'Copied Address ✓';
    setTimeout(() => (btn.textContent = 'Copy Address'), 2000);
  } catch {
    btn.textContent = 'Copy failed';
  }
});

document.getElementById('copy-memo-btn')?.addEventListener('click', async (e) => {
  const btn = e.currentTarget;
  const rail = PAYMENT_CATALOG[payState.asset][payState.netIdx];
  if (!rail?.memo) return;
  try {
    await navigator.clipboard.writeText(rail.memo);
    btn.textContent = 'Copied ✓';
    setTimeout(() => (btn.textContent = 'Copy Tag'), 2000);
  } catch {
    btn.textContent = 'Failed';
  }
});

document.getElementById('verify-payment-form')?.addEventListener('submit', async (e) => {
  e.preventDefault();
  const input = document.getElementById('payment-txid-input');
  const btn = document.getElementById('verify-tx-btn');
  const out = document.getElementById('verify-tx-result');
  const txid = input.value.trim();
  if (!txid || txid.length < 16) {
    out.textContent = 'Paste a valid transaction hash / txid.';
    out.className = 'small-note accent-crimson';
    return;
  }

  // Always update the X DM confirmation link with the pasted tx hash
  renderPayCheckout();

  if (payState.asset !== 'BTC') {
    out.textContent = '✓ Transaction hash attached to your confirmation DM below. Click "Confirm Activation via X DM @whereisakyem" to activate!';
    out.className = 'small-note';
    return;
  }

  if (!/^[a-f0-9]{64}$/i.test(txid)) {
    out.textContent = 'Bitcoin txids must be 64 hexadecimal characters.';
    out.className = 'small-note accent-crimson';
    return;
  }
  btn.disabled = true;
  btn.textContent = 'Checking…';
  out.textContent = 'Checking Bitcoin mainnet…';
  out.className = 'small-note muted';
  try {
    const resp = await fetch(`/api/verify-payment/${encodeURIComponent(txid)}`);
    const data = await resp.json();
    if (!resp.ok) throw new Error(data.error || 'Verification failed');
    if (data.verified) {
      const usdPart = data.usdEstimate !== null ? ` (~$${data.usdEstimate.toLocaleString('en-US')})` : '';
      const confPart = data.confirmed ? `Confirmed in block #${fmtNum(data.blockHeight)}` : 'Seen in mempool (unconfirmed)';
      out.textContent = `✓ Verified ${data.btcPaid} BTC${usdPart} · ${confPart} · Qualified: ${data.tierQualified}. Click "Confirm Activation" below!`;
      out.className = 'small-note';
      renderPayCheckout();
    } else {
      out.textContent = data.message || 'No matching payment output found in this transaction.';
      out.className = 'small-note accent-crimson';
    }
  } catch (err) {
    out.textContent = err.message;
    out.className = 'small-note accent-crimson';
  } finally {
    btn.disabled = false;
    btn.textContent = 'Verify / Attach';
  }
});

populateNetworkSelect();
renderPayCheckout();

function updateTipStrip(scan) {
  const txt = document.getElementById('live-tip-text');
  const dot = document.querySelector('#live-tip-strip .status-indicator');
  if (!scan) return;
  const isAlert = scan.status === 'alert' || scan.matchesFound > 0;
  dot.className = `status-indicator ${isAlert ? 'status-alert' : 'status-ok'}`;
  txt.textContent = isAlert
    ? `ALERT: ${scan.matchesFound} match in #${fmtNum(scan.tipHeight)}`
    : `Tip #${fmtNum(scan.tipHeight)} · 0 moves`;
}

document.getElementById('scan-tip-btn').addEventListener('click', async (e) => {
  const btn = e.currentTarget;
  const orig = btn.textContent;
  btn.disabled = true;
  btn.textContent = 'Scanning…';
  try {
    const resp = await fetch('/api/scan-tip', { method: 'POST' });
    const data = await resp.json();
    if (!resp.ok) throw new Error(data.error || 'Scan failed');
    updateTipStrip(data);
  } catch {
    document.getElementById('live-tip-text').textContent = 'Network busy · retry soon';
  } finally {
    btn.disabled = false;
    btn.textContent = orig;
  }
});

function renderLanes(laneShutdowns) {
  const grid = document.getElementById('lanes-grid');
  const order = ['S5', 'S4', 'S3', 'S2', 'S0'];
  const maxHeight = 54316;
  grid.innerHTML = order
    .map((id) => {
      const info = laneShutdowns[id];
      if (!info) return '';
      const pct = Math.min(100, Math.round((info.lastHeight / maxHeight) * 100));
      return `
        <div class="lane-card">
          <div class="lane-card-head">
            <span class="lane-id">${id}</span>
            <span class="mono small-note muted">${fmtNum(info.blocks)} blks</span>
          </div>
          <div class="lane-bar-track"><div class="lane-bar-fill" style="width:${pct}%"></div></div>
          <div class="small-note">Retired <strong>${escapeHtml(info.lastDate)}</strong></div>
          <div class="small-note muted">Last block: <button type="button" class="text-btn mono" data-inspect="${info.lastHeight}">#${fmtNum(info.lastHeight)}</button></div>
        </div>
      `;
    })
    .join('');
}

// ---------------------------------------------------------------------------
// 2. Downloadable 1200x630 Shareable X Verdict Card PNG (Canvas)
// ---------------------------------------------------------------------------
function wrapCanvasText(ctx, text, x, y, maxWidth, lineHeight, maxLines = 4) {
  const words = String(text || '').split(/\s+/);
  let line = '';
  let drawn = 0;
  for (let i = 0; i < words.length; i++) {
    const test = line ? `${line} ${words[i]}` : words[i];
    if (ctx.measureText(test).width > maxWidth && line) {
      drawn++;
      if (drawn === maxLines) {
        ctx.fillText(line.slice(0, -1) + '…', x, y);
        return y + lineHeight;
      }
      ctx.fillText(line, x, y);
      line = words[i];
      y += lineHeight;
    } else {
      line = test;
    }
  }
  if (line) {
    ctx.fillText(line, x, y);
    y += lineHeight;
  }
  return y;
}

function downloadVerdictPng(d) {
  const canvas = document.createElement('canvas');
  canvas.width = 1200;
  canvas.height = 630;
  const ctx = canvas.getContext('2d');

  // Editorial warm paper background
  ctx.fillStyle = '#f6f4ef';
  ctx.fillRect(0, 0, 1200, 630);

  // Outer forensic frame
  ctx.strokeStyle = '#121417';
  ctx.lineWidth = 3;
  ctx.strokeRect(28, 28, 1144, 574);

  // Top masthead bar
  ctx.fillStyle = '#121417';
  ctx.fillRect(60, 56, 44, 44);
  ctx.fillStyle = '#f6f4ef';
  ctx.font = '700 18px Menlo, Consolas, monospace';
  ctx.fillText('SW', 69, 85);

  ctx.fillStyle = '#121417';
  ctx.font = '700 28px Georgia, serif';
  ctx.fillText('Satoshi Watch', 118, 86);

  ctx.fillStyle = '#616770';
  ctx.font = '500 18px Menlo, Consolas, monospace';
  ctx.textAlign = 'right';
  ctx.fillText('satoshi-watch.cloud.run  ·  @whereisakyem', 1140, 84);
  ctx.textAlign = 'left';

  // Divider
  ctx.strokeStyle = '#d5d0c4';
  ctx.lineWidth = 1.5;
  ctx.beginPath();
  ctx.moveTo(60, 120);
  ctx.lineTo(1140, 120);
  ctx.stroke();

  // Verdict stamp
  const isFalse = d.severity === 'false_alarm';
  const isSatoshi = d.severity === 'satoshi';
  const stampBg = isFalse ? '#fbeae8' : isSatoshi ? '#f9ebe0' : '#ece8df';
  const stampFg = isFalse ? '#b42318' : isSatoshi ? '#9a4006' : '#3a3f47';
  const stampText = String(d.verdictLabel || 'FORENSIC VERDICT').toUpperCase();
  ctx.font = '700 18px Menlo, Consolas, monospace';
  const stampW = ctx.measureText(stampText).width + 32;
  ctx.fillStyle = stampBg;
  ctx.fillRect(60, 146, stampW, 40);
  ctx.strokeStyle = stampFg;
  ctx.lineWidth = 1.5;
  ctx.strokeRect(60, 146, stampW, 40);
  ctx.fillStyle = stampFg;
  ctx.fillText(stampText, 76, 172);

  // Title
  ctx.fillStyle = '#121417';
  ctx.font = '700 54px Georgia, serif';
  const headline = d.type === 'block' ? `Bitcoin Block #${fmtNum(d.height)}` : `Satoshi Output ${d.stripe || ''}`;
  ctx.fillText(headline, 60, 250);

  // Summary paragraph
  ctx.fillStyle = '#3a3f47';
  ctx.font = '400 23px -apple-system, BlinkMacSystemFont, sans-serif';
  wrapCanvasText(ctx, d.summary || d.reason || '', 60, 298, 1080, 34, 3);

  // Bottom forensic metrics band
  ctx.fillStyle = '#fbfaf7';
  ctx.fillRect(60, 425, 1080, 118);
  ctx.strokeStyle = '#d5d0c4';
  ctx.strokeRect(60, 425, 1080, 118);

  const cols = [
    ['ORIGINAL REWARD', `${d.btc} BTC`],
    ['LANE / BYTE 79', d.type === 'block' ? `${d.lane} · byte79=${d.byte79}` : String(d.stripe || '—')],
    [
      'EXTRANONCE CHAIN',
      d.type === 'block'
        ? `${d.neighbors?.prev ? fmtNum(d.neighbors.prev.extranonce) : '—'} → ${fmtNum(d.extranonce)} → ${d.neighbors?.next ? fmtNum(d.neighbors.next.extranonce) : '—'}`
        : 'Change Output'
    ],
    ['CENSUS STATUS', d.snapshotStatus === 'spent' ? 'Spent' : 'Unspent (Dec 2026)']
  ];
  cols.forEach(([label, val], idx) => {
    const cx = 84 + idx * 265;
    if (idx > 0) {
      ctx.strokeStyle = '#d5d0c4';
      ctx.beginPath();
      ctx.moveTo(cx - 18, 442);
      ctx.lineTo(cx - 18, 526);
      ctx.stroke();
    }
    ctx.fillStyle = '#616770';
    ctx.font = '600 13px Menlo, Consolas, monospace';
    ctx.fillText(label, cx, 458);
    ctx.fillStyle = idx === 2 && isFalse ? '#b42318' : '#121417';
    ctx.font = '700 21px Menlo, Consolas, monospace';
    ctx.fillText(val, cx, 496);
  });

  // Footer credit
  ctx.fillStyle = '#616770';
  ctx.font = '400 15px -apple-system, BlinkMacSystemFont, sans-serif';
  ctx.fillText('Mining-only Patoshi forensic verification · Data: jconorgrogan/satoshi-bitcoin-ledger (MIT)', 60, 580);

  const link = document.createElement('a');
  link.download = `satoshi-watch-block-${d.height ?? 'output'}.png`;
  link.href = canvas.toDataURL('image/png');
  link.click();
}

// ---------------------------------------------------------------------------
// 3. Instant False-Alarm & Patoshi Inspector (with ?q= Deep Linking)
// ---------------------------------------------------------------------------
let currentInspection = null;

async function inspectQuery(q, pushScroll = false, syncUrl = true) {
  const panel = document.getElementById('verdict-panel');
  const input = document.getElementById('inspect-input');
  input.value = q;

  if (syncUrl) {
    const nextUrl = new URL(window.location.href);
    nextUrl.searchParams.set('q', String(q));
    window.history.replaceState(null, '', nextUrl.toString());
  }

  document.querySelectorAll('.preset-btn').forEach((btn) => {
    btn.setAttribute('aria-current', btn.dataset.query === String(q) ? 'true' : 'false');
  });

  panel.innerHTML = '<div class="verdict-loading">Inspecting forensic ledger…</div>';
  try {
    const resp = await fetch(`/api/inspect?q=${encodeURIComponent(q)}`);
    const data = await resp.json();
    if (!resp.ok) {
      currentInspection = null;
      panel.innerHTML = `<p class="accent-crimson">${escapeHtml(data.error || 'Not found.')}</p>`;
      return;
    }
    currentInspection = data;
    renderInspection(data);
    if (plotReady) drawLanesOverlay();
    if (pushScroll) {
      panel.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    }
  } catch (err) {
    panel.innerHTML = `<p class="accent-crimson">Failed to load forensic verdict: ${escapeHtml(err.message)}</p>`;
  }
}

function renderInspection(d) {
  const panel = document.getElementById('verdict-panel');
  const stampClass = `stamp-${d.severity || 'neutral'}`;
  const isBlock = d.type === 'block';
  const title = isBlock ? `Block #${fmtNum(d.height)}` : `Output ${escapeHtml(d.stripe || '')}`;

  const prevHtml = d.neighbors?.prev
    ? `<div class="en-node"><b>${fmtNum(d.neighbors.prev.extranonce)}</b><button type="button" class="text-btn mono small-note" data-inspect="${d.neighbors.prev.height}">#${fmtNum(d.neighbors.prev.height)}</button></div>`
    : '<div class="en-node"><span class="muted small-note">None</span></div>';

  const currBad = d.severity === 'false_alarm' || d.verdictCode === 'EXTERNAL_MINER';
  const currHtml = isBlock
    ? `<div class="en-node ${currBad ? 'is-bad' : 'is-good'}"><b>${fmtNum(d.extranonce)}</b><span class="mono small-note">#${fmtNum(d.height)}</span></div>`
    : '';

  const nextHtml = d.neighbors?.next
    ? `<div class="en-node"><b>${fmtNum(d.neighbors.next.extranonce)}</b><button type="button" class="text-btn mono small-note" data-inspect="${d.neighbors.next.height}">#${fmtNum(d.neighbors.next.height)}</button></div>`
    : '<div class="en-node"><span class="muted small-note">None</span></div>';

  const txidToCheck = d.coinbaseTxid || d.txid;
  const voutToCheck = d.vout ?? 0;
  const outpointFull = `${txidToCheck}:${voutToCheck}`;

  panel.innerHTML = `
    <div class="verdict-top">
      <div class="verdict-title-row">
        <h2>${title}</h2>
        <span class="verdict-stamp ${stampClass}">${escapeHtml(d.verdictLabel)}</span>
      </div>
      <div class="verdict-actions">
        ${txidToCheck ? `<button type="button" class="btn btn-primary btn-sm" id="live-utxo-btn">Verify Live On-Chain</button>` : ''}
        <button type="button" class="btn btn-outline btn-sm" id="copy-x-btn">Copy X Verdict</button>
        <button type="button" class="btn btn-outline btn-sm" id="download-png-btn">Share Card PNG</button>
        ${isBlock ? `<button type="button" class="btn btn-outline btn-sm" id="save-watch-btn">Save to Watchlist</button>` : ''}
      </div>
    </div>

    <div class="verdict-body">
      <div>
        <p class="verdict-summary">${escapeHtml(d.summary || d.reason || '')}</p>
        ${d.originHint ? `<p class="muted small-note" style="margin-top:0.5rem">${escapeHtml(d.originHint)}</p>` : ''}
      </div>
      ${
        isBlock
          ? `<div class="en-box">
              <div class="en-box-label">extraNonce vs. Nearest Accepted Patoshi Blocks</div>
              <div class="en-chain">${prevHtml}<span class="en-arrow" aria-hidden="true">&rarr;</span>${currHtml}<span class="en-arrow" aria-hidden="true">&rarr;</span>${nextHtml}</div>
            </div>`
          : ''
      }
    </div>

    <div class="verdict-meta">
      <div class="meta-item">
        <small>Mined / Created</small>
        <code>${escapeHtml(d.utc)}</code>
      </div>
      <div class="meta-item">
        <small>Original Value</small>
        <code>${escapeHtml(d.btc)} BTC${liveBtcUsd ? ` (~${fmtUsdCompact(d.btc * liveBtcUsd)})` : ''}</code>
      </div>
      <div class="meta-item">
        <small>Lane &amp; Nonce Byte</small>
        <code>${escapeHtml(d.lane || d.stripe || '—')}${isBlock ? ` · byte79=${d.byte79}` : ''}</code>
      </div>
      <div class="meta-item">
        <small>Census Status</small>
        <strong>${escapeHtml(d.statusHuman)}</strong>
      </div>
    </div>

    <div id="live-utxo-slot"></div>

    <details class="verdict-details">
      <summary>On-Chain Identifiers &amp; Forensic Evidence</summary>
      <div class="verdict-details-grid">
        <div class="meta-item">
          <small>Address / Key Alias</small>
          <div class="copy-code-row">
            <code>${escapeHtml(d.address)}</code>
            <button type="button" class="text-btn small-note copy-inline-btn" data-copy="${escapeHtml(d.address)}">Copy</button>
          </div>
        </div>
        <div class="meta-item">
          <small>Funding Outpoint (txid:vout)</small>
          <div class="copy-code-row">
            <code class="outpoint-code">${escapeHtml(outpointFull)}</code>
            <button type="button" class="text-btn small-note copy-inline-btn" data-copy="${escapeHtml(outpointFull)}">Copy</button>
          </div>
        </div>
        ${
          d.spendAudit
            ? `<div class="meta-item">
                <small>Audited First Spend (Grade ${escapeHtml(d.spendAudit.grade)})</small>
                <code class="outpoint-code">${escapeHtml(d.spendAudit.txid)}</code>
                <p class="muted small-note">${escapeHtml(d.spendAudit.recipient)} · ${escapeHtml(d.spendAudit.spend_date)} · ${escapeHtml(d.spendAudit.vin)} inputs (${escapeHtml(d.spendAudit.co_out)} outside lanes)</p>
              </div>`
            : ''
        }
        ${
          d.bensigDiff
            ? `<div class="meta-item">
                <small>BenSig Comparison</small>
                <code>${escapeHtml(d.bensigDiff.comparison)} · rule=${escapeHtml(d.bensigDiff.rule || 'none')}</code>
              </div>`
            : ''
        }
      </div>
    </details>
  `;

  const liveBtn = document.getElementById('live-utxo-btn');
  if (liveBtn && txidToCheck) {
    liveBtn.addEventListener('click', () => runLiveUtxoCheck(txidToCheck, voutToCheck, liveBtn));
  }

  document.getElementById('copy-x-btn')?.addEventListener('click', async (e) => {
    const btn = e.currentTarget;
    try {
      await navigator.clipboard.writeText(d.xShareText || '');
      btn.textContent = 'Copied for X!';
      setTimeout(() => (btn.textContent = 'Copy X Verdict'), 2000);
    } catch {
      btn.textContent = 'Copy failed';
    }
  });

  document.getElementById('download-png-btn')?.addEventListener('click', () => downloadVerdictPng(d));
  document.getElementById('save-watch-btn')?.addEventListener('click', () => saveCurrentToWatchlist(d));
}

async function runLiveUtxoCheck(txid, vout, btn) {
  const slot = document.getElementById('live-utxo-slot');
  const orig = btn.textContent;
  btn.disabled = true;
  btn.textContent = 'Checking Bitcoin network…';
  try {
    const resp = await fetch(`/api/live-utxo/${txid}/${vout}`);
    const data = await resp.json();
    if (!resp.ok) throw new Error(data.error || 'Lookup failed');
    if (data.spent) {
      slot.innerHTML = `
        <div class="live-check-result live-spent">
          <span><strong>SPENT ON-CHAIN</strong> · Spend tx: ${escapeHtml(data.spendTxid)} ${data.spendHeight ? `(Block #${fmtNum(data.spendHeight)})` : '(Unconfirmed mempool)'}</span>
          <span>Verified ${escapeHtml(data.checkedAt.slice(0, 19))} UTC</span>
        </div>
      `;
    } else {
      slot.innerHTML = `
        <div class="live-check-result live-unspent">
          <span><strong>VERIFIED UNSPENT LIVE</strong> · Coins have not moved on Bitcoin mainnet</span>
          <span>Checked ${escapeHtml(data.checkedAt.slice(0, 19))} UTC</span>
        </div>
      `;
    }
  } catch (err) {
    slot.innerHTML = `<div class="live-check-result live-spent"><span>${escapeHtml(err.message)}</span></div>`;
  } finally {
    btn.disabled = false;
    btn.textContent = orig;
  }
}

async function saveCurrentToWatchlist(d) {
  const btn = document.getElementById('save-watch-btn');
  try {
    const user = await ensureSignedIn();
    if (!user || !db) return;
    btn.disabled = true;
    btn.textContent = 'Saving…';
    try {
      await addDoc(collection(db, 'savedWatchItems'), {
        ownerId: user.uid,
        height: Number(d.height),
        address: String(d.address || '').slice(0, 64),
        verdict: String(d.verdictCode || 'UNKNOWN').slice(0, 48),
        note: String(d.verdictLabel || '').slice(0, 240),
        createdAt: new Date().toISOString()
      });
      btn.textContent = 'Saved ✓';
    } catch (err) {
      handleFirestoreError(err, OperationType.CREATE, 'savedWatchItems');
    }
  } catch {
    btn.textContent = 'Sign in to Save';
  } finally {
    setTimeout(() => {
      if (btn) {
        btn.disabled = false;
        btn.textContent = 'Save to Watchlist';
      }
    }, 1800);
  }
}

document.getElementById('inspect-form').addEventListener('submit', (e) => {
  e.preventDefault();
  const q = document.getElementById('inspect-input').value.trim();
  if (q) inspectQuery(q);
});

document.addEventListener('click', async (e) => {
  const copyBtn = e.target.closest('.copy-inline-btn');
  if (copyBtn) {
    try {
      await navigator.clipboard.writeText(copyBtn.dataset.copy || '');
      const prev = copyBtn.textContent;
      copyBtn.textContent = 'Copied';
      setTimeout(() => (copyBtn.textContent = prev), 1500);
    } catch {
      // Ignore clipboard failure
    }
    return;
  }
  const preset = e.target.closest('.preset-btn');
  if (preset) {
    inspectQuery(preset.dataset.query);
    return;
  }
  const inspectTrigger = e.target.closest('[data-inspect]');
  if (inspectTrigger) {
    inspectQuery(inspectTrigger.dataset.inspect, true);
  }
});

// ---------------------------------------------------------------------------
// 4. Interactive 55,001-Block Mining Lanes Scatter Plot
// ---------------------------------------------------------------------------
let plotData = null;
let plotReady = false;
const plotCache = document.createElement('canvas');
const plotCanvas = document.getElementById('lanes-canvas');
let plotMap = null;

async function initLanesPlot() {
  try {
    const resp = await fetch('/api/lanes-plot');
    if (!resp.ok) return;
    plotData = await resp.json();
    plotReady = true;
    paintLanesPlot();
  } catch (err) {
    console.warn('Lanes plot load failed:', err);
  }
}

function paintLanesPlot() {
  if (!plotData || !plotCanvas) return;
  const w = plotCanvas.clientWidth;
  const h = plotCanvas.clientHeight;
  if (!w || !h) return;
  const dpr = window.devicePixelRatio || 1;
  plotCanvas.width = Math.round(w * dpr);
  plotCanvas.height = Math.round(h * dpr);
  const ctx = plotCanvas.getContext('2d');
  ctx.scale(dpr, dpr);

  const mobile = w < 600;
  const left = mobile ? 32 : 46;
  const right = w - (mobile ? 14 : 24);
  const top = 22;
  const bottom = h - 34;

  const X = (height) => left + ((right - left) * height) / 55000;
  const Y = (b79) => bottom - ((bottom - top) * b79) / 64;
  plotMap = { X, Y, left, right, top, bottom, w, h };

  // Spring 2010 shaded tail
  ctx.fillStyle = '#f9ebe0';
  ctx.fillRect(X(50878), top, X(54316) - X(50878), bottom - top);

  // Horizontal grid + Y labels
  ctx.strokeStyle = '#e2ddd2';
  ctx.lineWidth = 1;
  ctx.fillStyle = '#616770';
  ctx.font = `${mobile ? 10 : 11}px Menlo, Consolas, monospace`;
  ctx.textAlign = 'right';
  ctx.textBaseline = 'middle';
  for (let b = 0; b <= 64; b += 16) {
    const yy = Y(b);
    ctx.beginPath();
    ctx.moveTo(left, yy);
    ctx.lineTo(right, yy);
    ctx.stroke();
    ctx.fillText(String(b), left - 8, yy);
  }

  // X axis labels
  ctx.textAlign = 'center';
  const ticks = mobile ? [0, 15000, 30000, 45000, 55000] : [0, 5000, 10000, 15000, 20000, 25000, 30000, 35000, 40000, 45000, 50000, 55000];
  for (const t of ticks) {
    const xx = X(t);
    ctx.strokeStyle = '#b9b3a6';
    ctx.beginPath();
    ctx.moveTo(xx, bottom);
    ctx.lineTo(xx, bottom + 5);
    ctx.stroke();
    ctx.fillText(fmtNum(t), xx, bottom + 17);
  }

  // External miners background points
  ctx.fillStyle = 'rgba(130, 140, 150, 0.34)';
  const oth = plotData.other;
  for (let i = 0; i < oth.length; i += 2) {
    ctx.fillRect(X(oth[i]) - 0.7, Y(oth[i + 1]) - 0.7, 1.4, 1.4);
  }

  // 22,368 Patoshi blocks
  ctx.fillStyle = 'rgba(194, 89, 14, 0.78)';
  const pat = plotData.patoshi;
  const ptSize = mobile ? 1.25 : 1.75;
  for (let i = 0; i < pat.length; i += 2) {
    ctx.fillRect(X(pat[i]) - ptSize / 2, Y(pat[i + 1]) - ptSize / 2, ptSize, ptSize);
  }

  // BenSig cutoff dashed vertical line
  ctx.save();
  ctx.setLineDash([4, 3]);
  ctx.strokeStyle = '#1e2229';
  ctx.beginPath();
  ctx.moveTo(X(49973), top);
  ctx.lineTo(X(49973), bottom);
  ctx.stroke();
  ctx.restore();
  ctx.fillStyle = '#121417';
  ctx.textAlign = 'right';
  ctx.font = '600 11px -apple-system, sans-serif';
  ctx.fillText('BenSig cutoff (#49,973)', X(49973) - 6, top + 8);

  // Highlight famous false alarms (#30,178 at hdr76=53 in S5, #3,654 at hdr76=33 in S3)
  for (const [fh, fb, flabel] of [
    [30178, 53, '#30,178 (Dec 2026)'],
    [3654, 33, '#3,654 (May 2020)']
  ]) {
    const fx = X(fh);
    const fy = Y(fb);
    ctx.beginPath();
    ctx.arc(fx, fy, 4.5, 0, Math.PI * 2);
    ctx.fillStyle = '#fbfaf7';
    ctx.fill();
    ctx.lineWidth = 2;
    ctx.strokeStyle = '#b42318';
    ctx.stroke();
    ctx.fillStyle = '#b42318';
    ctx.textAlign = 'left';
    ctx.font = '600 11px Menlo, Consolas, monospace';
    ctx.fillText(flabel, fx + 8, fy - 4);
  }

  // Cache base render
  plotCache.width = plotCanvas.width;
  plotCache.height = plotCanvas.height;
  plotCache.getContext('2d').drawImage(plotCanvas, 0, 0);
  drawLanesOverlay();
}

function drawLanesOverlay() {
  if (!plotReady || !plotMap || !plotCanvas) return;
  const ctx = plotCanvas.getContext('2d');
  ctx.save();
  ctx.setTransform(1, 0, 0, 1, 0, 0);
  ctx.clearRect(0, 0, plotCanvas.width, plotCanvas.height);
  ctx.drawImage(plotCache, 0, 0);
  ctx.restore();

  if (currentInspection?.type === 'block' && currentInspection.byte76 <= 64) {
    const cx = plotMap.X(currentInspection.height);
    const cy = plotMap.Y(currentInspection.byte76);
    ctx.beginPath();
    ctx.arc(cx, cy, 5.5, 0, Math.PI * 2);
    ctx.fillStyle = '#121417';
    ctx.fill();
    ctx.lineWidth = 2;
    ctx.strokeStyle = '#fbfaf7';
    ctx.stroke();
  }
}

function findNearestPlotBlock(offsetX, offsetY) {
  if (!plotData || !plotMap) return null;
  for (const [fh, fb] of [
    [30178, 53],
    [3654, 33]
  ]) {
    if (Math.hypot(plotMap.X(fh) - offsetX, plotMap.Y(fb) - offsetY) < 12) return fh;
  }
  const pat = plotData.patoshi;
  let bestDist = 10;
  let bestH = null;
  for (let i = 0; i < pat.length; i += 2) {
    const dx = plotMap.X(pat[i]) - offsetX;
    if (Math.abs(dx) > bestDist) continue;
    const dist = Math.hypot(dx, plotMap.Y(pat[i + 1]) - offsetY);
    if (dist < bestDist) {
      bestDist = dist;
      bestH = pat[i];
    }
  }
  return bestH;
}

if (plotCanvas) {
  plotCanvas.addEventListener('pointermove', (e) => {
    if (e.pointerType !== 'mouse') return;
    const h = findNearestPlotBlock(e.offsetX, e.offsetY);
    const caption = document.getElementById('plot-hover-status');
    caption.textContent = h
      ? `Click to inspect Block #${fmtNum(h)}`
      : 'Hover or click any Patoshi block on the chart to inspect it above.';
  });
  plotCanvas.addEventListener('click', (e) => {
    const h = findNearestPlotBlock(e.offsetX, e.offsetY);
    if (h !== null) inspectQuery(String(h), true);
  });
  window.addEventListener('resize', () => {
    if (plotReady) paintLanesPlot();
  });
}

// ---------------------------------------------------------------------------
// 5. 142 False-Alarm Traps Table
// ---------------------------------------------------------------------------
let trapPage = 1;

async function loadTraps() {
  const rule = document.getElementById('trap-rule-filter').value;
  const stripe = document.getElementById('trap-lane-filter').value;
  const disputed = document.getElementById('trap-disputed-only').checked ? '1' : '';
  const q = document.getElementById('trap-search').value.trim();

  const params = new URLSearchParams({
    page: String(trapPage),
    limit: '20'
  });
  if (rule) params.set('rule', rule);
  if (stripe) params.set('stripe', stripe);
  if (disputed) params.set('disputed', disputed);
  if (q) params.set('q', q);

  const tbody = document.getElementById('traps-tbody');
  try {
    const resp = await fetch(`/api/traps?${params.toString()}`);
    const data = await resp.json();
    if (!data.items.length) {
      tbody.innerHTML = '<tr><td colspan="7" class="table-empty">No matching false-alarm traps found.</td></tr>';
    } else {
      tbody.innerHTML = data.items
        .map(
          (t) => `
          <tr>
            <th scope="row"><button type="button" class="text-btn mono" data-inspect="${t.height}">#${fmtNum(t.height)}</button></th>
            <td class="mono">${escapeHtml(String(t.utc || '').slice(0, 10))}</td>
            <td class="mono">${escapeHtml(t.stripe)}</td>
            <td class="mono">${fmtNum(t.extranonce)}</td>
            <td><span class="rule-pill">${escapeHtml(t.rule)}</span>${t.disputed_52 ? ' <span class="small-note muted">(52-disputed)</span>' : ''}</td>
            <td class="mono">${escapeHtml(t.address.slice(0, 16))}…</td>
            <td>
              <div class="row-actions">
                <button type="button" class="btn btn-outline btn-sm" data-inspect="${t.height}">Inspect</button>
                <button type="button" class="btn btn-outline btn-sm trap-live-btn" data-txid="${escapeHtml(t.txid)}">Live Check</button>
              </div>
            </td>
          </tr>
        `
        )
        .join('');
    }
    document.getElementById('traps-page-info').textContent =
      `Page ${data.page} of ${data.pages} (${data.total} traps)`;
    document.getElementById('traps-prev').disabled = data.page <= 1;
    document.getElementById('traps-next').disabled = data.page >= data.pages;
  } catch {
    tbody.innerHTML = '<tr><td colspan="7" class="table-empty">Could not load traps table.</td></tr>';
  }
}

document.getElementById('traps-tbody').addEventListener('click', async (e) => {
  const btn = e.target.closest('.trap-live-btn');
  if (!btn) return;
  const txid = btn.dataset.txid;
  btn.disabled = true;
  btn.textContent = 'Checking…';
  try {
    const resp = await fetch(`/api/live-utxo/${txid}/0`);
    const data = await resp.json();
    if (!resp.ok) throw new Error('err');
    btn.textContent = data.spent ? 'SPENT!' : 'Unspent ✓';
    if (data.spent) btn.classList.add('accent-crimson');
  } catch {
    btn.textContent = 'Retry';
    btn.disabled = false;
  }
});

for (const id of ['trap-rule-filter', 'trap-lane-filter', 'trap-disputed-only']) {
  document.getElementById(id).addEventListener('change', () => {
    trapPage = 1;
    loadTraps();
  });
}
let trapSearchTimer;
document.getElementById('trap-search').addEventListener('input', () => {
  clearTimeout(trapSearchTimer);
  trapSearchTimer = setTimeout(() => {
    trapPage = 1;
    loadTraps();
  }, 180);
});
document.getElementById('traps-prev').addEventListener('click', () => {
  if (trapPage > 1) {
    trapPage--;
    loadTraps();
  }
});
document.getElementById('traps-next').addEventListener('click', () => {
  trapPage++;
  loadTraps();
});

// ---------------------------------------------------------------------------
// 6. Tabs (ARIA + hidden="until-found" + beforematch)
// ---------------------------------------------------------------------------
const tabs = [...document.querySelectorAll('#main-tablist [role="tab"]')];
const panels = [...document.querySelectorAll('.workspace [role="tabpanel"]')];

function selectTab(targetTab, focusTab = false) {
  tabs.forEach((t, idx) => {
    const active = t === targetTab;
    t.setAttribute('aria-selected', String(active));
    t.tabIndex = active ? 0 : -1;
    const panel = panels[idx];
    if (panel) {
      if (active) panel.removeAttribute('hidden');
      else panel.setAttribute('hidden', 'until-found');
    }
  });
  if (focusTab) targetTab.focus();
  targetTab.scrollIntoView({ block: 'nearest', inline: 'nearest' });
}

tabs.forEach((t, i) => {
  t.addEventListener('click', () => selectTab(t));
  t.addEventListener('keydown', (e) => {
    if (e.key === 'ArrowRight') {
      e.preventDefault();
      selectTab(tabs[(i + 1) % tabs.length], true);
    } else if (e.key === 'ArrowLeft') {
      e.preventDefault();
      selectTab(tabs[(i - 1 + tabs.length) % tabs.length], true);
    } else if (e.key === 'Home') {
      e.preventDefault();
      selectTab(tabs[0], true);
    } else if (e.key === 'End') {
      e.preventDefault();
      selectTab(tabs[tabs.length - 1], true);
    }
  });
});

panels.forEach((panel, idx) => {
  panel.addEventListener('beforematch', () => selectTab(tabs[idx]));
});

// ---------------------------------------------------------------------------
// 7. Alert Subscriptions Form (Validate After Interaction + Firestore CRUD)
// ---------------------------------------------------------------------------
const announcer = document.createElement('div');
announcer.setAttribute('aria-live', 'polite');
announcer.className = 'visually-hidden';
document.body.append(announcer);

const linkError = (el, shown) => {
  const errorId = el.dataset.error;
  if (!errorId) return;
  const ids = (el.getAttribute('aria-describedby') || '')
    .split(/\s+/)
    .filter((id) => id && id !== errorId);
  if (shown) ids.push(errorId);
  if (ids.length) el.setAttribute('aria-describedby', ids.join(' '));
  else el.removeAttribute('aria-describedby');
};

const alertForm = document.getElementById('alert-form');
const channelSelect = document.getElementById('sub-channel');
const endpointInput = document.getElementById('sub-endpoint');
const endpointLabel = document.getElementById('sub-endpoint-label');
const endpointHint = document.getElementById('sub-endpoint-hint');

function configureEndpointInput() {
  const ch = channelSelect.value;
  if (ch === 'webhook') {
    endpointLabel.textContent = 'HTTPS Webhook URL';
    endpointHint.textContent = 'Must start with https:// (receives HMAC-SHA256 signed JSON)';
    endpointInput.type = 'url';
    endpointInput.pattern = 'https://.+';
    endpointInput.placeholder = 'https://api.yourdomain.com/satoshi-hook';
  } else if (ch === 'discord') {
    endpointLabel.textContent = 'Discord Webhook URL';
    endpointHint.textContent = 'Paste your channel webhook starting with https://discord.com/api/webhooks/';
    endpointInput.type = 'url';
    endpointInput.pattern = 'https://(discord|discordapp)\\.com/api/webhooks/.+';
    endpointInput.placeholder = 'https://discord.com/api/webhooks/...';
  } else if (ch === 'telegram') {
    endpointLabel.textContent = 'Telegram Username or Channel';
    endpointHint.textContent = 'Format: @yourhandle (5–32 letters, numbers, or underscores)';
    endpointInput.type = 'text';
    endpointInput.pattern = '^@[A-Za-z0-9_]{5,32}$';
    endpointInput.placeholder = '@whereisakyem';
  } else {
    endpointLabel.textContent = 'Email Address';
    endpointHint.textContent = 'Format: you@example.com';
    endpointInput.type = 'email';
    endpointInput.removeAttribute('pattern');
    endpointInput.placeholder = 'desk@fund.com';
  }
}

channelSelect.addEventListener('change', configureEndpointInput);
configureEndpointInput();

function syncFieldAria(el, announce = false) {
  if (!el.matches?.('input')) return;
  const supportsUserInvalid = CSS.supports('selector(:user-invalid)');
  const invalid = supportsUserInvalid
    ? el.matches(':user-invalid')
    : el.classList.contains('user-invalid-fallback');
  el.setAttribute('aria-invalid', invalid ? 'true' : 'false');
  linkError(el, invalid);
  if (invalid && announce && el.dataset.error) {
    const errEl = document.getElementById(el.dataset.error);
    if (errEl) announcer.textContent = errEl.textContent.trim();
  }
}

alertForm.querySelectorAll('input').forEach((el) => el.setAttribute('aria-invalid', 'false'));
alertForm.addEventListener('blur', (e) => syncFieldAria(e.target, true), true);
alertForm.addEventListener('input', (e) => syncFieldAria(e.target, false));

alertForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  const statusEl = document.getElementById('alert-form-status');
  statusEl.textContent = '';

  if (!alertForm.checkValidity()) {
    alertForm.querySelectorAll('input').forEach((el) => {
      if (!el.validity.valid) {
        el.classList.add('user-invalid-fallback');
        syncFieldAria(el, false);
      }
    });
    const firstBad = alertForm.querySelector(':invalid');
    firstBad?.focus();
    statusEl.textContent = 'Please fix the highlighted fields above.';
    statusEl.className = 'form-status accent-crimson';
    return;
  }

  const label = document.getElementById('sub-label').value.trim();
  const channelType = channelSelect.value;
  const tier = document.getElementById('sub-tier').value;
  const endpoint = endpointInput.value.trim();
  const watchPatoshi = document.getElementById('scope-patoshi').checked;
  const watchFalseAlarms = document.getElementById('scope-traps').checked;
  const watchChange = document.getElementById('scope-change').checked;

  if (!watchPatoshi && !watchFalseAlarms && !watchChange) {
    statusEl.textContent = 'Select at least one watchlist scope.';
    statusEl.className = 'form-status accent-crimson';
    return;
  }

  const saveBtn = document.getElementById('sub-save-btn');
  saveBtn.disabled = true;
  saveBtn.textContent = 'Saving…';

  try {
    const user = await ensureSignedIn();
    if (!user || !db) return;
    const nowIso = new Date().toISOString();
    try {
      await addDoc(collection(db, 'alertSubscriptions'), {
        ownerId: user.uid,
        label,
        channelType,
        endpoint,
        tier,
        watchPatoshi,
        watchFalseAlarms,
        watchChange,
        active: true,
        createdAt: nowIso,
        updatedAt: nowIso
      });
      alertForm.reset();
      configureEndpointInput();
      alertForm.querySelectorAll('input').forEach((el) => {
        el.classList.remove('user-invalid-fallback', 'user-valid-fallback');
        el.setAttribute('aria-invalid', 'false');
      });
      statusEl.textContent =
        tier === 'pro_request'
          ? 'Saved! Your Pro alert endpoint is queued—click "Pro Alerts & Sponsor" to activate sub-second mempool delivery.'
          : 'Alert subscription saved and active.';
      statusEl.className = 'form-status';
    } catch (err) {
      handleFirestoreError(err, OperationType.CREATE, 'alertSubscriptions');
    }
  } catch (err) {
    statusEl.textContent = err?.message || 'Sign-in required to save alert subscriptions.';
    statusEl.className = 'form-status accent-crimson';
  } finally {
    saveBtn.disabled = false;
    saveBtn.textContent = 'Save Alert Subscription';
  }
});

function renderSubscriptions(rows) {
  const countEl = document.getElementById('my-subs-count');
  const container = document.getElementById('my-subscriptions-list');
  countEl.textContent = `${rows.length} saved`;
  if (!currentUser) {
    container.innerHTML =
      '<p class="empty-state">Sign in with Google or create your first alert endpoint to view, test-ping, pause, or delete subscriptions here.</p>';
    return;
  }
  if (!rows.length) {
    container.innerHTML =
      '<p class="empty-state">No alert endpoints saved yet. Add a Webhook, Discord, Telegram, or Email destination on the left.</p>';
    return;
  }
  container.innerHTML = rows
    .map((s) => {
      const scopes = [
        s.watchPatoshi ? 'Patoshi (22,334)' : null,
        s.watchFalseAlarms ? 'False Alarms (142)' : null,
        s.watchChange ? '2009 Change' : null
      ]
        .filter(Boolean)
        .join(' · ');
      const canPing = s.channelType === 'webhook' || s.channelType === 'discord';
      return `
        <div class="saved-item" data-sub-id="${escapeHtml(s.id)}">
          <div class="saved-item-top">
            <strong>${escapeHtml(s.label)}</strong>
            <span class="verdict-stamp ${s.active ? 'stamp-satoshi' : 'stamp-neutral'}">${s.active ? 'ACTIVE' : 'PAUSED'} · ${escapeHtml(s.channelType.toUpperCase())}</span>
          </div>
          <div class="saved-item-endpoint">${escapeHtml(s.endpoint)}</div>
          <div class="small-note muted">Tier: <strong>${s.tier === 'pro_request' ? 'Pro ($29/mo)' : 'Free'}</strong> · ${escapeHtml(scopes)}</div>
          <div class="saved-item-actions">
            ${canPing ? `<button type="button" class="btn btn-outline btn-sm sub-ping-btn">Send Test Ping</button>` : ''}
            <button type="button" class="btn btn-outline btn-sm sub-toggle-btn">${s.active ? 'Pause' : 'Resume'}</button>
            <button type="button" class="btn btn-outline btn-sm sub-del-btn">Delete</button>
          </div>
          <div class="small-note muted sub-ping-status" style="margin-top:0.35rem"></div>
        </div>
      `;
    })
    .join('');
}

document.getElementById('my-subscriptions-list').addEventListener('click', async (e) => {
  const card = e.target.closest('.saved-item');
  if (!card || !currentUser || !db) return;
  const subId = card.dataset.subId;

  if (e.target.closest('.sub-del-btn')) {
    try {
      await deleteDoc(doc(db, 'alertSubscriptions', subId));
    } catch (err) {
      handleFirestoreError(err, OperationType.DELETE, `alertSubscriptions/${subId}`);
    }
    return;
  }

  if (e.target.closest('.sub-toggle-btn')) {
    const btn = e.target.closest('.sub-toggle-btn');
    const nextActive = btn.textContent.trim() === 'Resume';
    try {
      await updateDoc(doc(db, 'alertSubscriptions', subId), {
        active: nextActive,
        updatedAt: new Date().toISOString()
      });
    } catch (err) {
      handleFirestoreError(err, OperationType.UPDATE, `alertSubscriptions/${subId}`);
    }
    return;
  }

  if (e.target.closest('.sub-ping-btn')) {
    const btn = e.target.closest('.sub-ping-btn');
    const status = card.querySelector('.sub-ping-status');
    btn.disabled = true;
    status.textContent = 'Sending simulated #30,178 false-alarm ping…';
    try {
      const idToken = await currentUser.getIdToken();
      const resp = await fetch('/api/test-webhook', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${idToken}`
        },
        body: JSON.stringify({ subscriptionId: subId })
      });
      const data = await resp.json();
      status.textContent = data.message || data.error || 'Done.';
    } catch (err) {
      status.textContent = `Ping failed: ${err.message}`;
    } finally {
      btn.disabled = false;
    }
  }
});

function renderWatchlist(rows) {
  document.getElementById('saved-count').textContent = String(rows.length);
  const container = document.getElementById('saved-watchlist-container');
  if (!currentUser) {
    container.innerHTML =
      '<p class="empty-state">Sign in with Google and click “Save to Watchlist” on any block above to sync your personal forensic bookmarks.</p>';
    return;
  }
  if (!rows.length) {
    container.innerHTML =
      '<p class="empty-state">No blocks bookmarked yet. Inspect any block above and click “Save to Watchlist”.</p>';
    return;
  }
  container.innerHTML = rows
    .map(
      (w) => `
      <div class="saved-item" data-watch-id="${escapeHtml(w.id)}">
        <div class="saved-item-top">
          <strong>Block #${fmtNum(w.height)} · ${escapeHtml(w.note || w.verdict)}</strong>
          <div class="row-actions">
            <button type="button" class="btn btn-outline btn-sm" data-inspect="${w.height}">Inspect</button>
            <button type="button" class="btn btn-outline btn-sm watch-del-btn">Remove</button>
          </div>
        </div>
        <div class="saved-item-endpoint">${escapeHtml(w.address)}</div>
      </div>
    `
    )
    .join('');
}

document.getElementById('saved-watchlist-container').addEventListener('click', async (e) => {
  const delBtn = e.target.closest('.watch-del-btn');
  if (!delBtn || !db) return;
  const card = delBtn.closest('.saved-item');
  const id = card.dataset.watchId;
  try {
    await deleteDoc(doc(db, 'savedWatchItems', id));
  } catch (err) {
    handleFirestoreError(err, OperationType.DELETE, `savedWatchItems/${id}`);
  }
});

// ---------------------------------------------------------------------------
// 8. API Sample Runner & Native Dialog Progressive Enhancement Fallback
// ---------------------------------------------------------------------------
document.getElementById('try-api-btn').addEventListener('click', async () => {
  const out = document.getElementById('api-sample-output');
  out.textContent = 'Fetching /api/inspect?q=30178…';
  try {
    const resp = await fetch('/api/inspect?q=30178');
    const data = await resp.json();
    out.textContent = JSON.stringify(data, null, 2);
  } catch (err) {
    out.textContent = `Error: ${err.message}`;
  }
});

if (!('commandForElement' in HTMLButtonElement.prototype)) {
  document.querySelectorAll('[command="show-modal"]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const target = document.getElementById(btn.getAttribute('commandfor'));
      if (target && !target.open) target.showModal();
    });
  });
}

if (!('closedBy' in HTMLDialogElement.prototype)) {
  const outside = (e, dialog) => {
    const r = dialog.getBoundingClientRect();
    return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
  };
  for (const dialog of document.querySelectorAll('dialog[closedby="any"]')) {
    let pressedOutside = false;
    dialog.addEventListener('pointerdown', (e) => {
      pressedOutside = outside(e, dialog);
    });
    dialog.addEventListener('pointerup', (e) => {
      if (pressedOutside && outside(e, dialog)) dialog.close();
    });
  }
}

const proDialog = document.getElementById('pro-dialog');
proDialog.addEventListener('close', () => {
  proDialog.returnValue = '';
});

// ---------------------------------------------------------------------------
// Boot (respects ?q= deep link)
// ---------------------------------------------------------------------------
const initialQuery = new URLSearchParams(window.location.search).get('q')?.trim() || '30178';
initFirebase();
loadStats();
initLanesPlot();
inspectQuery(initialQuery, false, false);
loadTraps();
