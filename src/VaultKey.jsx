import { useState, useRef, useEffect, useCallback } from "react";

/* ═══════════════════════════════════════════════════════════════════
   CRYPTO ENGINE — Strategy Pattern
   Three interchangeable cipher strategies with identical interface:
     encrypt(plaintext: string, key: string) → Uint8Array
     decrypt(bytes: Uint8Array, key: string) → string
═══════════════════════════════════════════════════════════════════ */
const _te = new TextEncoder();
const _td = new TextDecoder();

async function _pbkdf2(pw, salt, bits) {
  const raw = await crypto.subtle.importKey("raw", _te.encode(pw), "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt, iterations: 150000, hash: "SHA-256" },
    raw,
    { name: "AES-GCM", length: bits },
    false,
    ["encrypt", "decrypt"]
  );
}

const CIPHERS = {
  "XOR-32": {
    label: "XOR SHIFT-32",
    sub: "Bitwise Rotation Cipher",
    color: "#39ff14",
    glow: "rgba(57,255,20,0.35)",
    async encrypt(text, key) {
      const tb = _te.encode(text), kb = _te.encode(key || "vault");
      const out = new Uint8Array(tb.length);
      for (let i = 0; i < tb.length; i++)
        out[i] = tb[i] ^ kb[i % kb.length] ^ ((i * 7 + 13) & 0xff);
      return out;
    },
    async decrypt(bytes, key) {
      const kb = _te.encode(key || "vault");
      const out = new Uint8Array(bytes.length);
      for (let i = 0; i < bytes.length; i++)
        out[i] = bytes[i] ^ kb[i % kb.length] ^ ((i * 7 + 13) & 0xff);
      return _td.decode(out);
    },
  },
  "AES-128": {
    label: "AES-128-GCM",
    sub: "Military-Grade Encryption",
    color: "#00d4ff",
    glow: "rgba(0,212,255,0.35)",
    async encrypt(text, pw) {
      const s = crypto.getRandomValues(new Uint8Array(16));
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const k = await _pbkdf2(pw, s, 128);
      const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, k, _te.encode(text));
      const r = new Uint8Array(28 + ct.byteLength);
      r.set(s); r.set(iv, 16); r.set(new Uint8Array(ct), 28);
      return r;
    },
    async decrypt(bytes, pw) {
      const k = await _pbkdf2(pw, bytes.slice(0, 16), 128);
      const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv: bytes.slice(16, 28) }, k, bytes.slice(28));
      return _td.decode(new Uint8Array(pt));
    },
  },
  "AES-256": {
    label: "AES-256-GCM",
    sub: "NSA Suite B / FIPS 140-3",
    color: "#ff6b35",
    glow: "rgba(255,107,53,0.35)",
    async encrypt(text, pw) {
      const s = crypto.getRandomValues(new Uint8Array(16));
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const k = await _pbkdf2(pw, s, 256);
      const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, k, _te.encode(text));
      const r = new Uint8Array(28 + ct.byteLength);
      r.set(s); r.set(iv, 16); r.set(new Uint8Array(ct), 28);
      return r;
    },
    async decrypt(bytes, pw) {
      const k = await _pbkdf2(pw, bytes.slice(0, 16), 256);
      const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv: bytes.slice(16, 28) }, k, bytes.slice(28));
      return _td.decode(new Uint8Array(pt));
    },
  },
};

/* ═══════════════════════════════════════════════════════════════════
   LSB STEGANOGRAPHY ENGINE
   Modifies the Least Significant Bit of R, G, B channels.
   Format: [32-bit length header] + [payload bits]
═══════════════════════════════════════════════════════════════════ */
function toBits(bytes) {
  const b = [];
  for (const x of bytes) for (let i = 7; i >= 0; i--) b.push((x >> i) & 1);
  return b;
}

function fromBits(bits) {
  const out = new Uint8Array(Math.ceil(bits.length / 8));
  for (let i = 0; i < out.length; i++) {
    let v = 0;
    for (let j = 0; j < 8; j++) v = (v << 1) | (bits[i * 8 + j] ?? 0);
    out[i] = v;
  }
  return out;
}

function embedLSB(imgData, payload) {
  const px = new Uint8ClampedArray(imgData.data);
  const bits = toBits(payload);
  const hdr = Array.from({ length: 32 }, (_, i) => (payload.length >> (31 - i)) & 1);
  const all = [...hdr, ...bits];
  const cap = Math.floor(px.length / 4) * 3;
  if (all.length > cap)
    throw new Error(`Image too small. Need ${Math.ceil(all.length / 3).toLocaleString()} pixels minimum.`);
  let b = 0;
  for (let i = 0; i < px.length && b < all.length; i += 4) {
    if (b < all.length) px[i]     = (px[i]     & 0xfe) | all[b++]; // R LSB
    if (b < all.length) px[i + 1] = (px[i + 1] & 0xfe) | all[b++]; // G LSB
    if (b < all.length) px[i + 2] = (px[i + 2] & 0xfe) | all[b++]; // B LSB
    // Alpha channel untouched
  }
  return new ImageData(px, imgData.width, imgData.height);
}

function extractLSB(imgData) {
  const px = imgData.data;
  const bits = [];
  for (let i = 0; i < px.length; i += 4)
    bits.push(px[i] & 1, px[i + 1] & 1, px[i + 2] & 1);
  let len = 0;
  for (let i = 0; i < 32; i++) len = (len << 1) | bits[i];
  if (len <= 0 || len * 8 > bits.length - 32)
    throw new Error("No hidden payload detected. Wrong image or corrupted carrier.");
  return fromBits(bits.slice(32, 32 + len * 8));
}

/* ═══════════════════════════════════════════════════════════════════
   STYLES
═══════════════════════════════════════════════════════════════════ */
const CSS = `
@import url('https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@300;400;700&family=Orbitron:wght@700;900&display=swap');
*,*::before,*::after{box-sizing:border-box;margin:0;padding:0}
html,body,#root{height:100%}

.vk{
  min-height:100vh;
  background:#000;
  color:#00ff41;
  font-family:'JetBrains Mono','Courier New',monospace;
  position:relative;
  overflow-x:hidden;
}
.vk::before{
  content:'';
  position:fixed;inset:0;
  background:repeating-linear-gradient(0deg,transparent,transparent 3px,rgba(0,255,65,0.011) 3px,rgba(0,255,65,0.011) 4px);
  pointer-events:none;
  z-index:1;
}

/* hex rain */
.vk-hex{
  position:fixed;inset:0;
  width:100%;height:100%;
  pointer-events:none;
  z-index:0;
  opacity:0.3;
}

/* banners */
.vk-banner{
  position:relative;z-index:10;
  background:repeating-linear-gradient(90deg,#aa0000,#cc0000 8px,#aa0000 16px);
  color:#fff;
  font-size:9px;font-weight:700;letter-spacing:3px;
  text-align:center;padding:6px 12px;
}

/* header */
.vk-head{
  position:relative;z-index:10;
  text-align:center;
  padding:28px 20px 10px;
}
.vk-logo{
  font-family:'Orbitron',sans-serif;
  font-size:clamp(32px,5.5vw,56px);
  font-weight:900;
  color:#00ff41;
  text-shadow:0 0 18px rgba(0,255,65,0.85),0 0 45px rgba(0,255,65,0.4);
  letter-spacing:6px;
  animation:glitch 7s infinite;
}
.vk-slash{color:#ff1a1a;text-shadow:0 0 18px rgba(255,26,26,0.9);}
@keyframes glitch{
  0%,89%,100%{transform:translate(0);}
  90%{transform:translate(-3px,1px);text-shadow:-3px 0 #ff1a1a,3px 0 #00d4ff,0 0 18px rgba(0,255,65,0.9);}
  91%{transform:translate(3px,-1px);}
  92%{transform:translate(0);}
  93%{transform:translate(-2px,2px);text-shadow:2px 0 #ff1a1a,-2px 0 #00ff41,0 0 18px rgba(0,255,65,0.9);}
  94%{transform:translate(0);}
}
.vk-sub{font-size:9px;letter-spacing:4px;color:rgba(0,255,65,0.4);margin-top:6px;}
.vk-cls{font-size:9px;letter-spacing:2px;color:rgba(255,26,26,0.65);margin-top:3px;}

/* nav */
.vk-nav{
  position:relative;z-index:10;
  display:flex;align-items:center;gap:10px;
  padding:11px 20px;
  border-top:1px solid rgba(0,255,65,0.07);
  border-bottom:1px solid rgba(0,255,65,0.07);
  background:rgba(0,0,0,0.55);
  flex-wrap:wrap;
}
.vk-tab{
  background:none;
  border:1px solid rgba(0,255,65,0.13);
  color:rgba(0,255,65,0.32);
  font-family:'JetBrains Mono',monospace;
  font-size:10px;letter-spacing:3px;
  padding:9px 24px;cursor:pointer;
  transition:all .2s;
}
.vk-tab:hover{border-color:rgba(0,255,65,0.38);color:rgba(0,255,65,0.65);}
.vk-tab.on{
  border-color:#00ff41;color:#00ff41;
  background:rgba(0,255,65,0.055);
  box-shadow:0 0 14px rgba(0,255,65,0.18);
}
.vk-badge{
  margin-left:auto;
  font-size:9px;letter-spacing:2px;
  padding:5px 13px;
  border:1px solid currentColor;
  white-space:nowrap;
}
.vk-badge.idle{color:rgba(0,255,65,0.28);}
.vk-badge.ready{color:#00d4ff;}
.vk-badge.working{color:#ff6b35;animation:blink .45s infinite;}
.vk-badge.ok{color:#00ff41;box-shadow:0 0 8px rgba(0,255,65,0.25);}
.vk-badge.err{color:#ff1a1a;}
@keyframes blink{0%,100%{opacity:1}50%{opacity:.15}}

/* body grid */
.vk-body{
  position:relative;z-index:10;
  display:grid;grid-template-columns:1fr 1fr;
  gap:14px;padding:14px 20px;
}
@media(max-width:660px){.vk-body{grid-template-columns:1fr;}}

/* cards */
.vk-card{
  border:1px solid rgba(0,255,65,0.11);
  background:rgba(0,0,0,0.78);
  padding:16px;
}
.vk-lbl{
  font-size:8px;letter-spacing:3px;
  color:rgba(0,255,65,0.37);
  padding-bottom:8px;margin-bottom:11px;
  border-bottom:1px solid rgba(0,255,65,0.07);
}

/* dropzone */
.vk-drop{
  border:1px dashed rgba(0,255,65,0.18);
  min-height:200px;
  display:flex;align-items:center;justify-content:center;
  cursor:pointer;transition:all .2s;
  overflow:hidden;position:relative;
}
.vk-drop:hover,.vk-drop.drag{
  border-color:rgba(0,255,65,0.48);
  background:rgba(0,255,65,0.025);
}
.vk-drop.has{border-style:solid;border-color:rgba(0,255,65,0.18);}
.vk-drop-txt{text-align:center;color:rgba(0,255,65,0.27);font-size:10px;letter-spacing:2px;}
.vk-drop-ico{font-size:40px;margin-bottom:12px;opacity:.3;display:block;}
.vk-drop-dim{font-size:8px;margin-top:4px;opacity:.5;}

/* image preview */
.vk-img-wrap{width:100%;position:relative;}
.vk-img-wrap img{width:100%;display:block;filter:brightness(.9) saturate(.9);}
.vk-scanline{
  position:absolute;left:0;right:0;height:2px;
  background:linear-gradient(90deg,transparent,#00ff41 25%,#00ff41 75%,transparent);
  box-shadow:0 0 12px #00ff41,0 0 24px rgba(0,255,65,0.45);
  pointer-events:none;
}
.vk-img-meta{
  position:absolute;bottom:4px;right:4px;
  background:rgba(0,0,0,0.87);
  color:rgba(0,255,65,0.5);font-size:8px;
  padding:2px 6px;letter-spacing:1px;
}
.vk-cap-bar{
  margin-top:6px;
  font-size:8px;color:rgba(0,255,65,0.3);
  letter-spacing:1px;
  display:flex;justify-content:space-between;
}
.vk-cap-fill{
  height:2px;background:rgba(0,255,65,0.12);margin-top:4px;
}
.vk-cap-used{height:100%;background:#00ff41;transition:width .3s;}

/* download */
.vk-dl{
  display:block;margin-top:10px;
  border:1px solid rgba(0,255,65,0.32);
  background:rgba(0,255,65,0.05);
  color:#00ff41;text-align:center;
  text-decoration:none;
  font-family:'JetBrains Mono',monospace;
  font-size:10px;letter-spacing:2px;
  padding:10px;transition:all .2s;
}
.vk-dl:hover{background:rgba(0,255,65,0.1);box-shadow:0 0 16px rgba(0,255,65,0.2);}

/* cipher grid */
.vk-ciphers{display:grid;grid-template-columns:repeat(3,1fr);gap:7px;}
.vk-cip{
  background:rgba(0,0,0,0.6);
  border:1px solid rgba(255,255,255,0.07);
  color:rgba(255,255,255,0.28);
  font-family:'JetBrains Mono',monospace;
  padding:11px 5px;cursor:pointer;
  text-align:center;transition:all .2s;
}
.vk-cip:hover{border-color:var(--cc);color:var(--cc);}
.vk-cip.on{
  border-color:var(--cc);color:var(--cc);
  background:rgba(0,0,0,0.85);
  box-shadow:0 0 16px var(--cg),inset 0 0 12px var(--cg);
}
.vk-cip-id{font-size:11px;font-weight:700;letter-spacing:1px;}
.vk-cip-lbl{font-size:7px;margin-top:4px;letter-spacing:1px;}
.vk-cip-sub{font-size:7px;opacity:.5;margin-top:2px;}

/* inputs */
.vk-row{display:flex;gap:6px;}
.vk-in{
  width:100%;
  background:rgba(0,255,65,0.028);
  border:1px solid rgba(0,255,65,0.16);
  color:#00ff41;
  font-family:'JetBrains Mono',monospace;
  font-size:11px;padding:9px 12px;
  outline:none;transition:all .2s;
}
.vk-in::placeholder{color:rgba(0,255,65,0.15);}
.vk-in:focus{border-color:rgba(0,255,65,0.5);box-shadow:0 0 10px rgba(0,255,65,0.07);}
textarea.vk-in{min-height:88px;resize:vertical;}
.vk-cc{font-size:8px;color:rgba(0,255,65,0.22);text-align:right;margin-top:3px;letter-spacing:1px;}
.vk-eye{
  flex-shrink:0;width:40px;
  background:rgba(0,255,65,0.03);
  border:1px solid rgba(0,255,65,0.16);
  color:rgba(0,255,65,0.38);font-size:14px;
  cursor:pointer;transition:all .2s;font-family:inherit;
}
.vk-eye:hover{color:#00ff41;}

/* action button */
.vk-btn{
  width:100%;margin-top:16px;padding:15px;
  background:linear-gradient(135deg,rgba(0,0,0,0.96),rgba(0,0,0,0.75));
  border:1px solid var(--cc,#00ff41);
  color:var(--cc,#00ff41);
  font-family:'JetBrains Mono',monospace;
  font-size:10px;font-weight:700;letter-spacing:3px;
  cursor:pointer;transition:all .28s;
  box-shadow:0 0 14px var(--cg,rgba(0,255,65,0.22));
}
.vk-btn:hover:not(:disabled){
  box-shadow:0 0 32px var(--cg,rgba(0,255,65,0.28)),inset 0 0 18px rgba(0,0,0,0.4);
  transform:translateY(-1px);
}
.vk-btn:disabled{opacity:.5;cursor:not-allowed;}
.vk-spin{display:inline-block;animation:spin .6s linear infinite;}
@keyframes spin{to{transform:rotate(360deg)}}

/* reveal box */
.vk-reveal{
  margin-top:13px;
  border:1px solid rgba(0,255,65,0.22);
  background:rgba(0,255,65,0.018);
  padding:12px;
}
.vk-reveal-lbl{font-size:8px;letter-spacing:2px;color:rgba(0,255,65,0.32);margin-bottom:7px;}
.vk-reveal-txt{font-size:12px;line-height:1.75;color:#00ff41;word-break:break-word;white-space:pre-wrap;}
.vk-cur{animation:blink .7s infinite;}

/* terminal */
.vk-term{
  position:relative;z-index:10;
  margin:0 20px 14px;
  border:1px solid rgba(0,255,65,0.09);
  background:rgba(0,0,0,0.93);
  display:flex;flex-direction:column;
  max-height:130px;
}
.vk-term-hd{
  display:flex;justify-content:space-between;
  padding:6px 12px;
  border-bottom:1px solid rgba(0,255,65,0.07);
  background:rgba(0,255,65,0.018);
  font-size:8px;letter-spacing:2px;
  color:rgba(0,255,65,0.35);
  flex-shrink:0;
}
.vk-logs{overflow-y:auto;flex:1;padding:5px 12px;}
.vk-log{font-size:9px;line-height:1.9;}
.vk-log-t{color:rgba(0,255,65,0.22);}
.vk-log[data-k=sys] .vk-log-m{color:rgba(0,212,255,0.6);}
.vk-log[data-k=info] .vk-log-m{color:rgba(0,255,65,0.5);}
.vk-log[data-k=ok] .vk-log-m{color:#00ff41;}
.vk-log[data-k=err] .vk-log-m{color:#ff1a1a;}

/* scrollbar */
::-webkit-scrollbar{width:3px;}
::-webkit-scrollbar-track{background:transparent;}
::-webkit-scrollbar-thumb{background:rgba(0,255,65,0.25);border-radius:2px;}
`;

/* ═══════════════════════════════════════════════════════════════════
   COMPONENT
═══════════════════════════════════════════════════════════════════ */
export default function VaultKey() {
  const [mode, setMode]       = useState("encode");
  const [cid, setCid]         = useState("AES-256");
  const [pass, setPass]       = useState("");
  const [showP, setShowP]     = useState(false);
  const [msg, setMsg]         = useState("");
  const [imgSrc, setImgSrc]   = useState(null);
  const [imgData, setImgData] = useState(null);
  const [imgDim, setImgDim]   = useState({ w: 0, h: 0 });
  const [status, setStatus]   = useState("STANDBY");
  const [stk, setStk]         = useState("idle");
  const [outUrl, setOutUrl]   = useState(null);
  const [revealed, setRevealed] = useState("");
  const [scanning, setScanning] = useState(false);
  const [scanY, setScanY]     = useState(0);
  const [drag, setDrag]       = useState(false);
  const [logs, setLogs]       = useState([
    { id: 0, t: Date.now(), m: "VAULT-KEY v2.7.1 — boot sequence complete", k: "sys" },
    { id: 1, t: Date.now(), m: "Crypto engine ready. Awaiting carrier image.", k: "info" },
  ]);

  const hexRef  = useRef(null);
  const cvRef   = useRef(null);
  const fileRef = useRef(null);
  const logsRef = useRef(null);
  const animRef = useRef(null);
  const lidRef  = useRef(2);
  const revTimerRef = useRef(null);

  /* ── logger ── */
  const log = useCallback((m, k = "info") => {
    setLogs(p => [...p.slice(-40), { id: lidRef.current++, t: Date.now(), m, k }]);
  }, []);
  const st = useCallback((s, k) => { setStatus(s); setStk(k); }, []);

  /* ── auto-scroll logs ── */
  useEffect(() => {
    if (logsRef.current) logsRef.current.scrollTop = logsRef.current.scrollHeight;
  }, [logs]);

  /* ── hex rain animation ── */
  useEffect(() => {
    const c = hexRef.current;
    if (!c) return;
    const ctx = c.getContext("2d");
    const HEX = "0123456789ABCDEF";
    let drops = [];

    const fit = () => {
      c.width  = window.innerWidth;
      c.height = window.innerHeight;
      const cols = Math.ceil(c.width / 18);
      drops = Array.from({ length: cols }, (_, i) => drops[i] ?? Math.random() * 50);
    };
    fit();
    window.addEventListener("resize", fit);

    const frame = () => {
      ctx.fillStyle = "rgba(0,0,0,0.052)";
      ctx.fillRect(0, 0, c.width, c.height);
      ctx.font = "13px 'Courier New'";
      drops.forEach((y, i) => {
        const ch = HEX[Math.floor(Math.random() * 16)];
        ctx.fillStyle = `rgba(0,255,65,${(Math.random() * 0.38 + 0.06).toFixed(2)})`;
        ctx.fillText(ch, i * 18, y * 18);
        if (y * 18 > c.height && Math.random() > 0.975) drops[i] = 0;
        else drops[i] += 0.55;
      });
      animRef.current = requestAnimationFrame(frame);
    };
    frame();
    return () => {
      cancelAnimationFrame(animRef.current);
      window.removeEventListener("resize", fit);
    };
  }, []);

  /* ── load carrier image ── */
  const loadFile = useCallback((file) => {
    if (!file?.type.startsWith("image/")) { log("Invalid file type — image required", "err"); return; }
    const reader = new FileReader();
    reader.onload = e => {
      const img = new Image();
      img.onload = () => {
        const cv = cvRef.current;
        cv.width = img.width; cv.height = img.height;
        const ctx = cv.getContext("2d");
        ctx.drawImage(img, 0, 0);
        const data = ctx.getImageData(0, 0, img.width, img.height);
        setImgSrc(e.target.result);
        setImgData(data);
        setImgDim({ w: img.width, h: img.height });
        setOutUrl(null); setRevealed("");
        const cap = Math.floor((img.width * img.height * 3 - 32) / 8);
        log(`Carrier loaded: ${img.width}×${img.height} px | Payload capacity: ${cap.toLocaleString()} bytes`, "sys");
        st(`CARRIER LOCKED // ${img.width}×${img.height}`, "ready");
      };
      img.src = e.target.result;
    };
    reader.readAsDataURL(file);
  }, [log, st]);

  /* ── capacity bar calc ── */
  const capacity = imgDim.w && imgDim.h
    ? Math.floor((imgDim.w * imgDim.h * 3 - 32) / 8)
    : 0;
  const estBytes = Math.ceil(msg.length * 1.5 + 30);
  const capPct   = capacity > 0 ? Math.min(100, (estBytes / capacity) * 100) : 0;

  /* ── ENCODE ── */
  const handleEncode = async () => {
    if (!imgData)    { log("No carrier image loaded", "err"); return; }
    if (!msg.trim()) { log("No payload message entered", "err"); return; }
    if (!pass)       { log("Authentication key required", "err"); return; }
    st("ENCRYPTING PAYLOAD...", "working"); setOutUrl(null);
    log(`Initializing ${cid} cipher strategy...`, "sys");
    try {
      const cipher    = CIPHERS[cid];
      log("Applying strategy to plaintext...", "info");
      const encrypted = await cipher.encrypt(msg, pass);
      log(`Encrypted payload: ${encrypted.length} bytes`, "info");
      log("Embedding via LSB steganography (R/G/B channels)...", "info");
      const newData   = embedLSB(imgData, encrypted);
      const cv        = cvRef.current;
      cv.width = imgDim.w; cv.height = imgDim.h;
      cv.getContext("2d").putImageData(newData, 0, 0);
      cv.toBlob(blob => {
        setOutUrl(URL.createObjectURL(blob));
        log(`Carrier modified. Delta per channel: ±1 LSB (imperceptible)`, "ok");
        log(`Output ready: ${imgDim.w}×${imgDim.h} PNG — CLASSIFIED`, "sys");
        st("CONCEALMENT COMPLETE", "ok");
      }, "image/png");
    } catch (err) {
      log(`CRITICAL: ${err.message}`, "err");
      st("ENCODE FAILED", "err");
    }
  };

  /* ── REVEAL payload after scan animation ── */
  const doReveal = useCallback(async () => {
    try {
      log(`Extracting LSB payload from carrier...`, "sys");
      const raw = extractLSB(imgData);
      log(`Extracted ${raw.length} bytes`, "info");
      log(`Decrypting with ${cid} strategy...`, "info");
      const txt = await CIPHERS[cid].decrypt(raw, pass);
      log(`Decryption successful — ${txt.length} chars recovered`, "ok");
      st("PAYLOAD REVEALED", "ok");
      clearInterval(revTimerRef.current);
      let i = 0;
      const speed = Math.max(15, Math.min(55, Math.floor(2500 / txt.length)));
      revTimerRef.current = setInterval(() => {
        setRevealed(txt.slice(0, ++i));
        if (i >= txt.length) clearInterval(revTimerRef.current);
      }, speed);
    } catch (e) {
      log(`DECRYPTION FAILED: ${e.message}`, "err");
      st("WRONG KEY OR ALGORITHM", "err");
    }
  }, [imgData, cid, pass, log, st]);

  /* ── DECODE (trigger scan then reveal) ── */
  const handleDecode = useCallback(() => {
    if (!imgData) { log("No carrier image loaded", "err"); return; }
    if (!pass)    { log("Authentication key required", "err"); return; }
    st("SCANNING CARRIER...", "working");
    setRevealed(""); setScanning(true); setScanY(0);
    log("Initiating pixel-by-pixel LSB scan...", "sys");
    let p = 0;
    const id = setInterval(() => {
      p += 1.6;
      setScanY(Math.min(p, 100));
      if (p >= 100) {
        clearInterval(id);
        setScanning(false);
        doReveal();
      }
    }, 16);
  }, [imgData, pass, log, st, doReveal]);

  const C = CIPHERS[cid];

  return (
    <>
      <style dangerouslySetInnerHTML={{ __html: CSS }} />
      <div className="vk">
        <canvas ref={hexRef} className="vk-hex" />

        {/* Top classification banner */}
        <div className="vk-banner">
          ▓ TOP SECRET // SCI // SPECIAL ACCESS REQUIRED // VAULT-KEY CRYPTOGRAPHIC PROGRAM // EYES ONLY ▓
        </div>

        {/* Header */}
        <div className="vk-head">
          <div className="vk-logo">
            VAULT<span className="vk-slash">//</span>KEY
          </div>
          <div className="vk-sub">VISUAL STEGANOGRAPHY &amp; CIPHER SUITE — v2.7.1</div>
          <div className="vk-cls">TS/SCI · NOFORN · ORCON · NOCONTRACT · IMCON</div>
        </div>

        {/* Mode nav */}
        <div className="vk-nav">
          {[
            { id: "encode", label: "◉  CONCEAL PAYLOAD" },
            { id: "decode", label: "◎  REVEAL PAYLOAD" },
          ].map(({ id, label }) => (
            <button
              key={id}
              className={`vk-tab${mode === id ? " on" : ""}`}
              onClick={() => {
                setMode(id);
                setOutUrl(null);
                setRevealed("");
                log(`Mode switched: ${id.toUpperCase()}`, "sys");
              }}
            >
              {label}
            </button>
          ))}
          <div className={`vk-badge ${stk}`}>{status}</div>
        </div>

        {/* Main panels */}
        <div className="vk-body">

          {/* LEFT — Carrier image */}
          <div className="vk-card">
            <div className="vk-lbl">CARRIER MEDIUM // STEGANOGRAPHIC VESSEL</div>
            <div
              className={`vk-drop${imgSrc ? " has" : ""}${drag ? " drag" : ""}`}
              onClick={() => fileRef.current.click()}
              onDragOver={e => { e.preventDefault(); setDrag(true); }}
              onDragLeave={() => setDrag(false)}
              onDrop={e => { e.preventDefault(); setDrag(false); loadFile(e.dataTransfer.files[0]); }}
            >
              {imgSrc ? (
                <div className="vk-img-wrap">
                  <img src={imgSrc} alt="carrier" />
                  {scanning && (
                    <div className="vk-scanline" style={{ top: `${scanY}%`, transition: "top 16ms linear" }} />
                  )}
                  <div className="vk-img-meta">{imgDim.w} × {imgDim.h} PX</div>
                </div>
              ) : (
                <div className="vk-drop-txt">
                  <span className="vk-drop-ico">⬚</span>
                  DROP CARRIER IMAGE HERE
                  <div className="vk-drop-dim">PNG / JPG / WEBP / BMP</div>
                </div>
              )}
            </div>

            {imgSrc && mode === "encode" && (
              <div style={{ marginTop: 8 }}>
                <div className="vk-cap-bar">
                  <span>CAPACITY USED</span>
                  <span>{Math.min(100, Math.round(capPct))}%</span>
                </div>
                <div className="vk-cap-fill">
                  <div className="vk-cap-used" style={{ width: `${capPct}%`, background: capPct > 90 ? "#ff1a1a" : "#00ff41" }} />
                </div>
                <div className="vk-cap-bar" style={{ marginTop: 4 }}>
                  <span>MAX: {capacity.toLocaleString()} B</span>
                  <span>EST: ~{estBytes} B</span>
                </div>
              </div>
            )}

            <input
              ref={fileRef}
              type="file"
              accept="image/*"
              style={{ display: "none" }}
              onChange={e => loadFile(e.target.files[0])}
            />

            {outUrl && mode === "encode" && (
              <a className="vk-dl" href={outUrl} download="vault_payload.png">
                ↓  EXTRACT CLASSIFIED IMAGE
              </a>
            )}
          </div>

          {/* RIGHT — Controls */}
          <div className="vk-card">
            <div className="vk-lbl">CIPHER STRATEGY // SELECT ENCRYPTION STRENGTH</div>
            <div className="vk-ciphers">
              {Object.entries(CIPHERS).map(([id, c]) => (
                <button
                  key={id}
                  className={`vk-cip${cid === id ? " on" : ""}`}
                  style={{ "--cc": c.color, "--cg": c.glow }}
                  onClick={() => { setCid(id); log(`Strategy selected: ${c.label}`, "sys"); }}
                >
                  <div className="vk-cip-id">{id}</div>
                  <div className="vk-cip-lbl">{c.label}</div>
                  <div className="vk-cip-sub">{c.sub}</div>
                </button>
              ))}
            </div>

            <div className="vk-lbl" style={{ marginTop: 18 }}>AUTHENTICATION KEY</div>
            <div className="vk-row">
              <input
                className="vk-in"
                type={showP ? "text" : "password"}
                placeholder="ENTER PASSPHRASE..."
                value={pass}
                onChange={e => setPass(e.target.value)}
              />
              <button className="vk-eye" onClick={() => setShowP(v => !v)}>
                {showP ? "●" : "○"}
              </button>
            </div>

            {mode === "encode" && (
              <>
                <div className="vk-lbl" style={{ marginTop: 18 }}>SECRET PAYLOAD // MESSAGE TO CONCEAL</div>
                <textarea
                  className="vk-in"
                  placeholder="ENTER CLASSIFIED TRANSMISSION..."
                  value={msg}
                  onChange={e => setMsg(e.target.value)}
                />
                <div className="vk-cc">{msg.length} CHARS &nbsp;·&nbsp; ~{estBytes} BYTES ENCODED</div>
              </>
            )}

            <button
              className="vk-btn"
              style={{ "--cc": C.color, "--cg": C.glow }}
              onClick={mode === "encode" ? handleEncode : handleDecode}
              disabled={stk === "working"}
            >
              {stk === "working" ? (
                <><span className="vk-spin">⟳</span>&nbsp; PROCESSING...</>
              ) : mode === "encode" ? (
                "◉  INITIATE CONCEALMENT PROTOCOL"
              ) : (
                "◎  INITIATE REVEAL SEQUENCE"
              )}
            </button>

            {revealed && (
              <div className="vk-reveal">
                <div className="vk-reveal-lbl">⬛ DECRYPTED PAYLOAD // EYES ONLY</div>
                <div className="vk-reveal-txt">
                  {revealed}<span className="vk-cur">█</span>
                </div>
              </div>
            )}
          </div>
        </div>

        {/* Secure terminal log */}
        <div className="vk-term">
          <div className="vk-term-hd">
            <span>◉ VAULT-KEY SECURE TERMINAL</span>
            <span>SESSION {Math.floor(Date.now() / 1000).toString(16).toUpperCase()}</span>
          </div>
          <div className="vk-logs" ref={logsRef}>
            {logs.map(l => (
              <div key={l.id} className="vk-log" data-k={l.k}>
                <span className="vk-log-t">[{new Date(l.t).toISOString().slice(11, 19)}]&nbsp;</span>
                <span className="vk-log-m">{l.m}</span>
              </div>
            ))}
          </div>
        </div>

        {/* Bottom classification banner */}
        <div className="vk-banner">
          UNAUTHORIZED ACCESS PROHIBITED · 18 U.S.C. § 1030 · ALL SESSIONS MONITORED AND LOGGED · VAULT-KEY ENCRYPTION SYSTEM
        </div>

        {/* Hidden working canvas */}
        <canvas ref={cvRef} style={{ display: "none" }} />
      </div>
    </>
  );
}