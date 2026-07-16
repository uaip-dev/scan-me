// Companion integration: live metadata for our sibling project @uaip/locator
// (https://github.com/uaip-dev/uaip-locator), pulled from the npm registry so the
// "next step" card always shows the current published version. Cached in-memory.

const NPM = "https://www.npmjs.com/package/@uaip/locator";
const REPO = "https://github.com/uaip-dev/uaip-locator";
const REGISTRY = "https://registry.npmjs.org/@uaip/locator";
const TTL = 6 * 60 * 60 * 1000; // 6 hours

let cache = null;

export async function getUaipMeta() {
  if (cache && Date.now() - cache.at < TTL) return cache.data;

  const fallback = { name: "@uaip/locator", version: null, description: "", keywords: [], npm: NPM, repo: REPO, available: false };
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), 8000);
  try {
    const res = await fetch(REGISTRY, { signal: ctrl.signal });
    if (!res.ok) throw new Error(`registry HTTP ${res.status}`);
    const j = await res.json();
    const latest = j["dist-tags"] && j["dist-tags"].latest;
    const v = (latest && j.versions && j.versions[latest]) || {};
    const data = {
      name: j.name || "@uaip/locator",
      version: latest || null,
      description: v.description || j.description || "",
      keywords: v.keywords || j.keywords || [],
      npm: NPM,
      repo: REPO,
      available: true,
    };
    cache = { at: Date.now(), data };
    return data;
  } catch (e) {
    // Cache the failure briefly so a flaky registry doesn't slow every request.
    cache = { at: Date.now() - TTL + 60 * 1000, data: { ...fallback, error: e.message } };
    return cache.data;
  } finally {
    clearTimeout(t);
  }
}
