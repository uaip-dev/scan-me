import http from "node:http";
import https from "node:https";
import zlib from "node:zlib";
import net from "node:net";
import dns from "node:dns";
import { ALLOW_PRIVATE, isPrivateIp } from "./validate.js";

const BODY_CAP = 200 * 1024; // 200 KB

// SSRF guard applied at CONNECT time, so it covers the initial request AND every
// redirect hop, and defeats DNS rebinding: we resolve once, reject if any address
// is private/reserved, and connect to the address we validated (Node connects to
// exactly the address this callback returns — it does not re-resolve). IP-literal
// hosts skip DNS entirely, so those are checked separately in `visit()`.
function guardedLookup(hostname, options, callback) {
  const cb = typeof options === "function" ? options : callback;
  const opts = typeof options === "object" && options ? options : {};
  const wantAll = opts.all === true; // Node's http agent asks for all: true
  dns.lookup(hostname, { ...opts, all: true }, (err, addresses) => {
    if (err) return cb(err);
    const list = Array.isArray(addresses) ? addresses : [addresses];
    if (!ALLOW_PRIVATE) {
      // Block if ANY resolved address is private (defeats split-horizon tricks).
      for (const a of list) {
        if (isPrivateIp(a.address)) {
          return cb(new Error("Host resolves to a private or reserved IP. Scan blocked."));
        }
      }
    }
    if (wantAll) return cb(null, list); // preserve the array contract Node expects
    const chosen = list[0];
    cb(null, chosen.address, chosen.family);
  });
}

// Fetch a page with Node's core http/https so we can still scan sites with a broken,
// expired, or self-signed certificate (rejectUnauthorized: false) — a bad cert is a
// finding, not a reason to refuse the scan. TLS trust status is recorded, not enforced.
// Follows redirects and transparently decompresses gzip/deflate/brotli bodies.
export function fetchPage(startUrl, { timeoutMs = 15000, maxRedirects = 5 } = {}) {
  return new Promise((resolve, reject) => {
    let redirects = 0;
    let tlsAuthorized = null;
    let tlsError = null;

    const visit = (urlStr) => {
      let u;
      try {
        u = new URL(urlStr);
      } catch {
        return reject(new Error("Invalid redirect target."));
      }
      // A redirect must stay http(s) and must not point at a raw private/reserved
      // IP (those bypass DNS, so the guardedLookup below never sees them).
      if (u.protocol !== "http:" && u.protocol !== "https:") {
        return reject(new Error("Refusing to follow non-http(s) redirect."));
      }
      // Strip IPv6 brackets so "[::1]" is recognised as an IP literal (those skip
      // DNS, so guardedLookup never sees them).
      const hostLiteral = u.hostname.replace(/^\[|\]$/g, "");
      if (!ALLOW_PRIVATE && net.isIP(hostLiteral) && isPrivateIp(hostLiteral)) {
        return reject(new Error("Refusing to fetch a private / reserved IP address."));
      }
      const isHttps = u.protocol === "https:";
      const mod = isHttps ? https : http;
      const opts = {
        method: "GET",
        headers: {
          "User-Agent": "ScanMe/1.0 (passive security scanner)",
          Accept: "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
          "Accept-Encoding": "gzip, deflate, br",
        },
        rejectUnauthorized: false, // scan anyway; the TLS module reports cert validity
        servername: u.hostname,
        lookup: guardedLookup, // SSRF guard at connect time (initial + every redirect)
      };

      const req = mod.request(u, opts, (res) => {
        // Capture TLS trust from the (first) https socket without enforcing it.
        if (isHttps && res.socket && tlsAuthorized === null) {
          tlsAuthorized = res.socket.authorized === true;
          tlsError = res.socket.authorizationError ? String(res.socket.authorizationError) : null;
        }

        const status = res.statusCode || 0;
        const loc = res.headers.location;
        if (status >= 300 && status < 400 && loc && redirects < maxRedirects) {
          redirects++;
          res.resume(); // drain before following
          return visit(new URL(loc, u).toString());
        }

        const headers = {};
        for (const [k, v] of Object.entries(res.headers)) {
          headers[k.toLowerCase()] = Array.isArray(v) ? v.join(", ") : v;
        }
        const setCookie = res.headers["set-cookie"] || [];
        const ct = headers["content-type"] || "";
        const wantBody = /text\/html|text\/|application\/(json|xml)/i.test(ct);

        const finish = (body) =>
          resolve({
            finalUrl: u.toString(),
            status,
            headers,
            setCookie: Array.isArray(setCookie) ? setCookie : [setCookie],
            body: body || "",
            tlsAuthorized,
            tlsError,
          });

        if (!wantBody) {
          res.resume();
          res.on("end", () => finish(""));
          return;
        }

        // Decompress by content-encoding.
        const enc = (headers["content-encoding"] || "").toLowerCase();
        let stream = res;
        if (enc.includes("br")) stream = res.pipe(zlib.createBrotliDecompress());
        else if (enc.includes("gzip")) stream = res.pipe(zlib.createGunzip());
        else if (enc.includes("deflate")) stream = res.pipe(zlib.createInflate());

        const chunks = [];
        let size = 0;
        let done = false;
        const settle = () => {
          if (done) return;
          done = true;
          finish(Buffer.concat(chunks).toString("utf8"));
        };
        stream.on("data", (c) => {
          if (size >= BODY_CAP) return;
          size += c.length;
          chunks.push(size <= BODY_CAP ? c : c.subarray(0, c.length - (size - BODY_CAP)));
          if (size >= BODY_CAP) {
            res.destroy();
            settle();
          }
        });
        stream.on("end", settle);
        stream.on("error", settle); // decompression aborted by our cap — keep what we have
      });

      req.setTimeout(timeoutMs, () => req.destroy(new Error("Request timed out.")));
      req.on("error", (err) => reject(new Error(err.message || "Request failed.")));
      req.end();
    };

    visit(startUrl);
  });
}
