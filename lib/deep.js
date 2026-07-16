// Deep render via the sibling project @uaip/locator (a real-browser crawler built on
// Playwright). Optional and opt-in: it only runs when a scan requests it, and degrades
// gracefully if @uaip/locator (or its Chromium) isn't installed.
//
// We use uaip purely to READ the rendered page — its interactive surface and page-type
// classification — NOT to generate a test suite. Because it executes JavaScript, it sees
// content that a passive fetch can't (single-page apps, JS-injected forms, etc.).
//
// Enable per scan (checkbox / `deep: true`) after installing:
//   npm i @uaip/locator && npx playwright install chromium

const INSTALL_HINT =
  "@uaip/locator is not installed. Enable deep render with: npm i @uaip/locator && npx playwright install chromium";

// input type -> human label, for the security-relevant surface summary.
const SECURITY_INPUT_TYPES = {
  password: "Password field",
  file: "File upload",
  email: "Email input",
  search: "Search box",
  tel: "Phone input",
  hidden: "Hidden field (e.g. CSRF token)",
};

export async function deepRender(url, { navigationTimeoutMs = 30000, idleMs = 800 } = {}) {
  let mod;
  try {
    mod = await import("@uaip/locator");
  } catch {
    return { available: false, reason: INSTALL_HINT };
  }
  if (typeof mod.crawlPage !== "function") {
    return { available: false, reason: "@uaip/locator is installed but does not expose crawlPage()." };
  }

  let result;
  try {
    result = await mod.crawlPage({
      url,
      navigationTimeoutMs,
      idleMs,
      userAgent: "ScanMe/1.0 (passive security scanner; deep render)",
    });
  } catch (e) {
    // Most commonly: Chromium not downloaded yet, or navigation timeout.
    return { available: false, reason: `Render failed: ${(e && e.message) || e}` };
  }

  return summarize(url, result);
}

function summarize(url, result) {
  const page = (result.pages && result.pages[0]) || {};
  const els = Array.isArray(page.elements) ? page.elements : [];

  const is = (e, ...roles) => roles.includes(e.role) || roles.includes(e.tag);
  const forms = els.filter((e) => is(e, "form")).length;
  const buttons = els.filter((e) => is(e, "button")).length;
  const links = els.filter((e) => is(e, "link", "a")).length;

  // Security-relevant inputs by type (+ role-detected search boxes).
  const secCounts = {};
  for (const e of els) {
    const t = (e.attrs && e.attrs.type ? e.attrs.type : "").toLowerCase();
    if (SECURITY_INPUT_TYPES[t]) secCounts[t] = (secCounts[t] || 0) + 1;
    else if (e.role === "searchbox") secCounts.search = (secCounts.search || 0) + 1;
  }
  const securityInputs = Object.entries(secCounts).map(([type, count]) => ({
    type,
    label: SECURITY_INPUT_TYPES[type] || type,
    count,
  }));

  // Page-type classification from uaip's deterministic rule layer.
  const labelsRaw = (result.pageLabels && (result.pageLabels[page.url] || result.pageLabels[url])) || [];
  const pageLabels = labelsRaw.map((l) => ({
    label: l.label,
    category: l.category,
    confidence: l.confidence,
  }));

  return {
    available: true,
    title: page.title || null,
    renderedUrl: page.url || url,
    elementCount: els.length,
    interactableCount: els.filter((e) => e.interactable).length,
    forms,
    buttons,
    links,
    securityInputs,
    hasLoginForm: (secCounts.password || 0) > 0,
    pageLabels,
    durationMs: result.durationMs || null,
    source: "@uaip/locator",
  };
}
