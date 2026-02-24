const express = require("express");
const session = require("express-session");
const { createProxyMiddleware } = require("http-proxy-middleware");
const { SiweMessage } = require("siwe");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");

const PORT = parseInt(process.env.PORT || "3839", 10);
const UPSTREAM = process.env.UPSTREAM || "http://127.0.0.1:3838";
const SESSION_MAX_AGE = parseInt(process.env.SESSION_MAX_AGE || String(24 * 60 * 60 * 1000), 10);
const NONCE_TTL = parseInt(process.env.NONCE_TTL || String(5 * 60 * 1000), 10);
const APP_NAME = process.env.APP_NAME || "SIWE Gateway";

// Load allowlist (case-insensitive check at verify time)
const allowlistPath = process.env.ALLOWLIST_PATH || path.join(__dirname, "allowlist.json");
const { allowed } = JSON.parse(fs.readFileSync(allowlistPath, "utf8"));
const allowedSet = new Set(allowed.map((a) => a.toLowerCase()));

// Nonce store: map of nonce -> expiry timestamp. Single-use.
const nonces = new Map();

function generateNonce() {
  const nonce = crypto.randomBytes(16).toString("hex");
  nonces.set(nonce, Date.now() + NONCE_TTL);
  return nonce;
}

function consumeNonce(nonce) {
  const expiry = nonces.get(nonce);
  if (!expiry) return false;
  nonces.delete(nonce);
  return Date.now() < expiry;
}

// Prune expired nonces every minute
setInterval(() => {
  const now = Date.now();
  for (const [nonce, expiry] of nonces) {
    if (now >= expiry) nonces.delete(nonce);
  }
}, 60 * 1000);

const app = express();
app.set("trust proxy", 1);
app.use(express.json());

app.use(
  session({
    secret: process.env.SESSION_SECRET || crypto.randomBytes(32).toString("hex"),
    resave: false,
    saveUninitialized: false,
    cookie: {
      httpOnly: true,
      secure: true,
      sameSite: "strict",
      maxAge: SESSION_MAX_AGE,
    },
  })
);

// --- Auth API ---

app.get("/api/nonce", (_req, res) => {
  res.json({ nonce: generateNonce() });
});

app.post("/api/siwe/verify", async (req, res) => {
  try {
    const { message, signature } = req.body;
    if (!message || !signature) {
      return res.status(400).json({ error: "Missing message or signature" });
    }

    const siweMessage = new SiweMessage(message);
    const { data } = await siweMessage.verify({ signature });

    // Check nonce is valid and unused
    if (!consumeNonce(data.nonce)) {
      return res.status(401).json({ error: "Invalid or expired nonce" });
    }

    // Check allowlist (case-insensitive)
    if (!allowedSet.has(data.address.toLowerCase())) {
      return res.status(403).json({ error: "Address not in allowlist" });
    }

    // Create session
    req.session.address = data.address;
    req.session.authenticated = true;
    res.json({ ok: true, address: data.address });
  } catch (err) {
    res.status(401).json({ error: "Verification failed: " + err.message });
  }
});

app.post("/api/siwe/logout", (req, res) => {
  req.session.destroy(() => {
    res.clearCookie("connect.sid");
    res.json({ ok: true });
  });
});

// --- Login page ---

app.get("/login", (_req, res) => {
  res.setHeader("Content-Type", "text/html");
  res.send(LOGIN_HTML.replace(/\{\{APP_NAME\}\}/g, APP_NAME));
});

// --- Proxy: authenticated requests go to upstream ---

app.use((req, res, next) => {
  if (req.session && req.session.authenticated) {
    return next();
  }
  res.redirect("/login");
});

app.use(
  "/",
  createProxyMiddleware({
    target: UPSTREAM,
    changeOrigin: true,
    ws: true,
  })
);

app.listen(PORT, "127.0.0.1", () => {
  console.log(`${APP_NAME} listening on 127.0.0.1:${PORT}`);
  console.log(`Proxying authenticated requests to ${UPSTREAM}`);
  console.log(`Allowed addresses: ${allowed.join(", ")}`);
});

// --- Inline login page ---

const LOGIN_HTML = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{{APP_NAME}} - Sign In</title>
  <script src="https://cdnjs.cloudflare.com/ajax/libs/ethers/6.13.4/ethers.umd.min.js"></script>
  <style>
    * { margin: 0; padding: 0; box-sizing: border-box; }
    body {
      font-family: 'SF Mono', 'Cascadia Code', 'Fira Code', monospace;
      background: #0a0a0a; color: #e0e0e0;
      display: flex; align-items: center; justify-content: center;
      min-height: 100vh;
    }
    .container {
      max-width: 420px; width: 100%; padding: 2rem;
      border: 1px solid #222; border-radius: 8px;
      background: #111;
    }
    h1 { font-size: 1.4rem; margin-bottom: 0.5rem; color: #fff; }
    .subtitle { color: #666; font-size: 0.85rem; margin-bottom: 2rem; }
    button {
      width: 100%; padding: 0.8rem; border: 1px solid #333;
      border-radius: 6px; background: #1a1a1a; color: #e0e0e0;
      font-family: inherit; font-size: 0.95rem; cursor: pointer;
      transition: border-color 0.2s;
    }
    button:hover { border-color: #555; }
    button:disabled { opacity: 0.4; cursor: not-allowed; }
    .status {
      margin-top: 1rem; font-size: 0.85rem; color: #666;
      min-height: 1.2rem;
    }
    .status.error { color: #e55; }
    .status.success { color: #5e5; }
  </style>
</head>
<body>
  <div class="container">
    <h1>{{APP_NAME}}</h1>
    <p class="subtitle">Sign in with your wallet to continue</p>
    <button id="connect" onclick="handleSign()">Connect Wallet</button>
    <div id="status" class="status"></div>
  </div>
  <script>
    const status = document.getElementById('status');
    const btn = document.getElementById('connect');

    // EIP-6963: discover injected wallets (modern MetaMask)
    let provider = null;
    const providers = [];

    window.addEventListener('eip6963:announceProvider', (event) => {
      providers.push(event.detail);
      if (event.detail.info.rdns === 'io.metamask') {
        provider = event.detail.provider;
      } else if (!provider) {
        provider = event.detail.provider;
      }
    });
    window.dispatchEvent(new Event('eip6963:requestProvider'));

    setTimeout(() => {
      if (!provider && window.ethereum) {
        provider = window.ethereum;
      }
    }, 100);

    async function getProvider() {
      if (provider) return provider;
      await new Promise(r => setTimeout(r, 200));
      if (provider) return provider;
      if (window.ethereum) return window.ethereum;
      return null;
    }

    async function handleSign() {
      const p = await getProvider();
      if (!p) {
        status.className = 'status error';
        status.textContent = 'No wallet detected. Install MetaMask.';
        return;
      }

      btn.disabled = true;
      status.className = 'status';
      status.textContent = 'Connecting wallet...';

      try {
        const accounts = await p.request({ method: 'eth_requestAccounts' });
        const address = ethers.getAddress(accounts[0]);

        status.textContent = 'Fetching nonce...';
        const nonceRes = await fetch('/api/nonce');
        const { nonce } = await nonceRes.json();

        const domain = window.location.host;
        const origin = window.location.origin;
        const message = [
          domain + ' wants you to sign in with your Ethereum account:',
          address,
          '',
          'Sign in to ' + document.title.split(' - ')[0],
          '',
          'URI: ' + origin,
          'Version: 1',
          'Chain ID: 1',
          'Nonce: ' + nonce,
          'Issued At: ' + new Date().toISOString(),
        ].join('\\n');

        status.textContent = 'Sign the message in your wallet...';
        const signature = await p.request({
          method: 'personal_sign',
          params: [message, address],
        });

        status.textContent = 'Verifying...';
        const verifyRes = await fetch('/api/siwe/verify', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ message, signature }),
        });

        const result = await verifyRes.json();
        if (result.ok) {
          status.className = 'status success';
          status.textContent = 'Authenticated. Redirecting...';
          window.location.href = '/';
        } else {
          status.className = 'status error';
          status.textContent = result.error || 'Verification failed';
          btn.disabled = false;
        }
      } catch (err) {
        status.className = 'status error';
        status.textContent = err.message || 'Something went wrong';
        btn.disabled = false;
      }
    }
  </script>
</body>
</html>`;
