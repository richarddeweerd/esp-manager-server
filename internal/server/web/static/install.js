// The install page: flashes a factory image onto a board over Web Serial with esptool-js, then
// reports the result: to the audit log on the admin page, as a count of successful installs on the
// public one, which sends nothing about the board. Everything comes from this server; the page's
// Content-Security-Policy allows nothing else.
import { ESPLoader, Transport } from "/static/esptool-js/bundle.js";

const $ = (id) => document.getElementById(id);
const root = $("install");
const d = root.dataset;
const MB = 1 << 20;

if (!("serial" in navigator)) {
  $("install-unsupported").hidden = false;
} else {
  $("install-ready").hidden = false;
}

const button = $("install-start");
const progress = $("install-progress");
const statusLine = $("install-status");
const log = $("install-log");

function say(text, kind) {
  statusLine.textContent = text;
  statusLine.className = kind || "";
}

const terminal = {
  clean() { log.textContent = ""; },
  writeLine(s) { log.textContent += s + "\n"; },
  write(s) { log.textContent += s; },
};

let image = null;

// loadImage fetches the factory image once and checks it against its size and SHA-256.
async function loadImage() {
  if (image) return image;
  const res = await fetch(d.factoryUrl, { credentials: "same-origin", cache: "no-store" });
  if (!res.ok) throw new Error(`Fetching the factory image failed (HTTP ${res.status}).`);
  const bytes = new Uint8Array(await res.arrayBuffer());
  const digest = toHex(new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)));
  if (bytes.length !== Number(d.factorySize) || digest !== d.factorySha256) {
    throw new Error("The factory image the server sent doesn't match its SHA-256.");
  }
  image = bytes;
  return bytes;
}

function toHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

// flashBytes turns esptool-js's flash size ("4MB", "256KB") into bytes, or 0.
function flashBytes(size) {
  const m = /^(\d+)(KB|MB)/.exec(size || "");
  return m ? Number(m[1]) * (m[2] === "MB" ? MB : 1024) : 0;
}

// report records the attempt; a failure to do so is shown, not thrown. The public page counts only
// successful installs and sends nothing else.
async function report(result, chip, mac, error) {
  if (d.public && result !== "ok") return;
  const body = d.public ? new URLSearchParams() : new URLSearchParams({
    csrf: $("install-csrf").value, result, chip, mac,
    error: error.replace(/[\u0000-\u001f\u007f]/g, " ").slice(0, 300),
  });
  try {
    const res = await fetch(d.reportUrl, { method: "POST", body, credentials: "same-origin" });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
  } catch (e) {
    if (!d.public) terminal.writeLine(`Recording this in the audit log failed: ${e.message}`);
  }
}

button.addEventListener("click", async () => {
  button.disabled = true;
  progress.hidden = true;
  let transport = null;
  let chip = "";
  let mac = "";
  try {
    say("Choose the board's serial port.");
    const port = await navigator.serial.requestPort();
    transport = new Transport(port, false);
    const loader = new ESPLoader({ transport, baudrate: 921600, romBaudrate: 115200, terminal });
    say("Connecting to the board…");
    await loader.main();
    chip = loader.chip.CHIP_NAME;
    if (loader.chip.IMAGE_CHIP_ID !== Number(d.chipId)) {
      throw new Error(`This board is an ${chip}; the factory image is for an ${d.chip}.`);
    }
    mac = await loader.chip.readMac(loader);
    const flash = await loader.detectFlashSize();
    if (flashBytes(flash) && flashBytes(flash) < Number(d.flashSize)) {
      throw new Error(`This board has ${flash} of flash; the factory image is built for ${Number(d.flashSize) / MB} MB.`);
    }
    say("Fetching the factory image…");
    const data = await loadImage();
    const erase = $("install-erase").checked;
    say(erase ? "Erasing the flash, then writing…" : "Writing…");
    progress.value = 0;
    progress.hidden = false;
    await loader.writeFlash({
      fileArray: [{ data, address: 0 }],
      flashMode: "keep", flashFreq: "keep", flashSize: "keep",
      eraseAll: erase, compress: true,
      reportProgress: (_, written, total) => { progress.value = total ? written / total : 0; },
      // esptool-js has the board check what it wrote against this.
      calculateMD5Hash: md5Hex,
    });
    say("Restarting the board…");
    await loader.after("hard_reset");
    await report("ok", chip, mac, "");
    const name = "esp-" + mac.replace(/:/g, "").slice(-6).toLowerCase();
    say(d.public
      ? "Installed. The board restarts and opens its own Wi-Fi network: join it from a phone to set the device up."
      : `Installed. The board restarts and opens its Provisioning Portal: join its Wi-Fi network from a phone (${name} with the default name prefix) to set it up.`, "ok");
  } catch (e) {
    if (e && e.name === "NotFoundError") {
      say("No port was chosen.");
    } else {
      const message = (e && e.message) || String(e);
      say(`Installing failed: ${message}`, "bad");
      await report("failed", chip, mac, message);
    }
  } finally {
    if (transport) {
      try { await transport.disconnect(); } catch (_) { /* the board may have gone with its reset */ }
    }
    button.disabled = false;
  }
});

// md5Hex is MD5 (RFC 1321) of bytes, in hex: what esptool-js compares with the board's own MD5 of
// the flash it wrote.
export function md5Hex(bytes) {
  const K = new Uint32Array(64);
  for (let i = 0; i < 64; i++) K[i] = Math.floor(Math.abs(Math.sin(i + 1)) * 2 ** 32) >>> 0;
  const S = [7, 12, 17, 22, 5, 9, 14, 20, 4, 11, 16, 23, 6, 10, 15, 21];
  const len = bytes.length;
  const padded = new Uint8Array((((len + 8) >> 6) << 6) + 64);
  padded.set(bytes);
  padded[len] = 0x80;
  const view = new DataView(padded.buffer);
  view.setUint32(padded.length - 8, (len * 8) >>> 0, true);
  view.setUint32(padded.length - 4, Math.floor((len * 8) / 2 ** 32), true);
  let a0 = 0x67452301, b0 = 0xefcdab89, c0 = 0x98badcfe, d0 = 0x10325476;
  const M = new Uint32Array(16);
  for (let off = 0; off < padded.length; off += 64) {
    for (let i = 0; i < 16; i++) M[i] = view.getUint32(off + 4 * i, true);
    let A = a0, B = b0, C = c0, D = d0;
    for (let i = 0; i < 64; i++) {
      let F, g;
      if (i < 16) { F = (B & C) | (~B & D); g = i; }
      else if (i < 32) { F = (D & B) | (~D & C); g = (5 * i + 1) % 16; }
      else if (i < 48) { F = B ^ C ^ D; g = (3 * i + 5) % 16; }
      else { F = C ^ (B | ~D); g = (7 * i) % 16; }
      F = (F + A + K[i] + M[g]) >>> 0;
      A = D; D = C; C = B;
      const s = S[(i >> 4) * 4 + (i & 3)];
      B = (B + ((F << s) | (F >>> (32 - s)))) >>> 0;
    }
    a0 = (a0 + A) >>> 0; b0 = (b0 + B) >>> 0; c0 = (c0 + C) >>> 0; d0 = (d0 + D) >>> 0;
  }
  return [a0, b0, c0, d0]
    .map((w) => [0, 8, 16, 24].map((sh) => ((w >>> sh) & 0xff).toString(16).padStart(2, "0")).join(""))
    .join("");
}
