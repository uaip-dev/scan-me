import dns from "node:dns/promises";
import net from "node:net";

// Opt-in for local testing: scan localhost / private / reserved targets.
// Enabled with `ALLOW_PRIVATE=1` or the `--allow-private` CLI flag.
export const ALLOW_PRIVATE =
  /^(1|true|yes)$/i.test(process.env.ALLOW_PRIVATE || "") ||
  process.argv.includes("--allow-private");

// Normalize user input into a URL object; default to https.
export function normalizeUrl(input) {
  let s = String(input).trim();
  if (!/^https?:\/\//i.test(s)) s = "https://" + s;
  let u;
  try {
    u = new URL(s);
  } catch {
    throw new Error("Invalid URL.");
  }
  if (u.protocol !== "http:" && u.protocol !== "https:") {
    throw new Error("Only http and https are supported.");
  }
  return u;
}

export function isPrivateIp(ip) {
  if (net.isIPv4(ip)) {
    const p = ip.split(".").map(Number);
    if (p[0] === 10) return true;
    if (p[0] === 127) return true;
    if (p[0] === 169 && p[1] === 254) return true; // link-local
    if (p[0] === 172 && p[1] >= 16 && p[1] <= 31) return true;
    if (p[0] === 192 && p[1] === 168) return true;
    if (p[0] === 0) return true;
    return false;
  }
  if (net.isIPv6(ip)) {
    const low = ip.toLowerCase();
    if (low === "::1") return true;
    if (low.startsWith("fc") || low.startsWith("fd")) return true; // unique local
    if (low.startsWith("fe80")) return true; // link-local
    return false;
  }
  return false;
}

// SSRF guard: reject localhost / private / reserved targets.
export async function assertPublicHost(hostname) {
  if (ALLOW_PRIVATE) return; // local-testing override — SSRF guard disabled
  const h = hostname.toLowerCase();
  if (h === "localhost" || h.endsWith(".localhost") || h.endsWith(".local")) {
    throw new Error("Refusing to scan localhost / internal hostnames.");
  }
  if (net.isIP(h) && isPrivateIp(h)) {
    throw new Error("Refusing to scan private / reserved IP addresses.");
  }
  let addrs;
  try {
    addrs = await dns.lookup(h, { all: true });
  } catch {
    throw new Error("Could not resolve host.");
  }
  for (const a of addrs) {
    if (isPrivateIp(a.address)) {
      throw new Error("Host resolves to a private / reserved IP. Scan blocked.");
    }
  }
}
