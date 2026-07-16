// Passive tech fingerprinting from headers, cookies, and HTML body.
// Returns:
//   disclosures  - headers/tags that leak stack/version info (security concern)
//   technologies - everything detected: name, version, category, cve
//   products     - subset worth CVE correlation (has a version and cve:true)

const DISCLOSURE_HEADERS = [
  "server",
  "x-powered-by",
  "x-aspnet-version",
  "x-aspnetmvc-version",
  "x-generator",
  "x-drupal-cache",
  "x-drupal-dynamic-cache",
  "x-varnish",
  "x-runtime",
  "x-turbo-charged-by",
];

const HEADER_RULES = [
  { header: "cf-ray", name: "Cloudflare", category: "CDN/WAF", cve: false },
  { header: "cf-cache-status", name: "Cloudflare", category: "CDN/WAF", cve: false },
  { header: "x-amz-cf-id", name: "Amazon CloudFront", category: "CDN", cve: false },
  { header: "x-amz-request-id", name: "Amazon S3 / AWS", category: "Hosting", cve: false },
  { header: "x-served-by", name: "Fastly / Varnish", category: "CDN", cve: false },
  { header: "x-fastly-request-id", name: "Fastly", category: "CDN", cve: false },
  { header: "x-vercel-id", name: "Vercel", category: "Hosting", cve: false },
  { header: "x-nextjs-cache", name: "Next.js", category: "Framework", cve: true },
  { header: "x-nf-request-id", name: "Netlify", category: "Hosting", cve: false },
  { header: "x-github-request-id", name: "GitHub Pages", category: "Hosting", cve: false },
  { header: "x-shopify-stage", name: "Shopify", category: "E-commerce", cve: false },
  { header: "x-shopid", name: "Shopify", category: "E-commerce", cve: false },
  { header: "x-wix-request-id", name: "Wix", category: "Website Builder", cve: false },
  { header: "x-drupal-cache", name: "Drupal", category: "CMS", cve: true },
  { header: "x-drupal-dynamic-cache", name: "Drupal", category: "CMS", cve: true },
  { header: "x-generator", name: null, category: "CMS", cve: true },
  { header: "x-sucuri-id", name: "Sucuri WAF", category: "CDN/WAF", cve: false },
  { header: "x-akamai-transformed", name: "Akamai", category: "CDN", cve: false },
  { header: "x-cache", name: "Varnish/Cache", category: "CDN", cve: false, valueMatch: /varnish/i },
  { header: "x-litespeed-cache", name: "LiteSpeed", category: "Server", cve: true },
];

const COOKIE_RULES = [
  { re: /PHPSESSID/i, name: "PHP", category: "Language", cve: false },
  { re: /JSESSIONID/i, name: "Java (Servlet)", category: "Language", cve: false },
  { re: /ASP\.NET_SessionId|\.ASPXAUTH/i, name: "ASP.NET", category: "Framework", cve: true },
  { re: /laravel_session|XSRF-TOKEN/i, name: "Laravel", category: "Framework", cve: true },
  { re: /ci_session/i, name: "CodeIgniter", category: "Framework", cve: true },
  { re: /_shopify|shopify_/i, name: "Shopify", category: "E-commerce", cve: false },
  { re: /wordpress_|wp-settings/i, name: "WordPress", category: "CMS", cve: true },
  { re: /wp_woocommerce_session/i, name: "WooCommerce", category: "E-commerce", cve: true },
  { re: /frontend=|adminhtml/i, name: "Magento", category: "E-commerce", cve: true },
  { re: /connect\.sid/i, name: "Express", category: "Framework", cve: true },
  { re: /_rails_session|_session_id/i, name: "Ruby on Rails", category: "Framework", cve: true },
  { re: /django|csrftoken/i, name: "Django", category: "Framework", cve: false },
];

const BODY_RULES = [
  { re: /content=["']WordPress\s*([\d.]+)?/i, name: "WordPress", category: "CMS", cve: true },
  { re: /wp-content|wp-includes|wp-json/i, name: "WordPress", category: "CMS", cve: true },
  { re: /content=["']Joomla!?\s*-?\s*([\d.]+)?/i, name: "Joomla", category: "CMS", cve: true },
  { re: /Drupal\.settings|drupal\.js|sites\/all\/(modules|themes)/i, name: "Drupal", category: "CMS", cve: true },
  { re: /content=["']Drupal\s*([\d.]+)?/i, name: "Drupal", category: "CMS", cve: true },
  { re: /\/media\/jui\/|com_content/i, name: "Joomla", category: "CMS", cve: true },
  { re: /Mage\.Cookies|\/mage\/|Magento_/i, name: "Magento", category: "E-commerce", cve: true },
  { re: /cdn\.shopify\.com|Shopify\.theme/i, name: "Shopify", category: "E-commerce", cve: false },
  { re: /static\.wixstatic\.com|X-Wix/i, name: "Wix", category: "Website Builder", cve: false },
  { re: /squarespace\.com|static1\.squarespace/i, name: "Squarespace", category: "Website Builder", cve: false },
  { re: /__NEXT_DATA__|\/_next\//i, name: "Next.js", category: "Framework", cve: true },
  { re: /window\.__NUXT__|\/_nuxt\//i, name: "Nuxt.js", category: "Framework", cve: true },
  { re: /data-reactroot|react(?:-dom)?(?:\.production)?(?:\.min)?\.js/i, name: "React", category: "JS Library", cve: false },
  { re: /ng-version=["']([\d.]+)["']/i, name: "Angular", category: "JS Framework", cve: true },
  { re: /vue(?:\.min)?\.js|data-v-[0-9a-f]{8}/i, name: "Vue.js", category: "JS Framework", cve: false },
  { re: /gatsby|__gatsby/i, name: "Gatsby", category: "Framework", cve: false },
  { re: /jquery[.-]?([\d.]+)?(?:\.min)?\.js/i, name: "jQuery", category: "JS Library", cve: true },
  { re: /bootstrap[.-]?([\d.]+)?(?:\.min)?\.(?:css|js)/i, name: "Bootstrap", category: "CSS Framework", cve: true },
  { re: /googletagmanager\.com|gtag\(/i, name: "Google Tag Manager", category: "Analytics", cve: false },
  { re: /google-analytics\.com/i, name: "Google Analytics", category: "Analytics", cve: false },
  { re: /cloudflareinsights\.com/i, name: "Cloudflare", category: "CDN/WAF", cve: false },
  { re: /hotjar/i, name: "Hotjar", category: "Analytics", cve: false },
];

function parseProductVersion(token) {
  const results = [];
  const re = /([A-Za-z][A-Za-z0-9_.+-]*?)\/(\d+(?:\.\d+)*)/g;
  let m;
  while ((m = re.exec(token)) !== null) results.push({ product: m[1], version: m[2] });
  return results;
}

export function fingerprint(headers, body, setCookie = "") {
  const disclosures = [];
  const techs = [];

  const add = (name, version, category, cve) => {
    if (!name) return;
    techs.push({ name, version: version || null, category: category || "Other", cve: !!cve });
  };

  for (const key of DISCLOSURE_HEADERS) {
    const val = headers[key];
    if (!val) continue;
    disclosures.push({ header: key, value: val });
    for (const pv of parseProductVersion(val)) add(pv.product, pv.version, "Server/Stack", true);
    if (key === "x-powered-by" && !/\//.test(val)) add(val.trim(), null, "Framework", true);
    if (key === "server" && !/\//.test(val)) add(val.trim(), null, "Server", false);
  }

  for (const rule of HEADER_RULES) {
    const val = headers[rule.header];
    if (val === undefined) continue;
    if (rule.valueMatch && !rule.valueMatch.test(val)) continue;
    let name = rule.name;
    let version = null;
    if (!name && val) {
      const gm = /([A-Za-z][A-Za-z0-9 ]*?)\s*([\d.]+)?/.exec(val);
      name = gm ? gm[1].trim() : val;
      version = gm && gm[2] ? gm[2] : null;
    }
    add(name, version, rule.category, rule.cve);
  }

  const cookieStr = Array.isArray(setCookie) ? setCookie.join("; ") : String(setCookie || "");
  const cookieAll = cookieStr + "; " + (headers["set-cookie"] || "");
  for (const rule of COOKIE_RULES) {
    if (rule.re.test(cookieAll)) add(rule.name, null, rule.category, rule.cve);
  }

  const b = body || "";
  for (const rule of BODY_RULES) {
    const m = rule.re.exec(b);
    if (m) {
      disclosures.push({ header: "body:signature", value: rule.name + (m[1] ? " " + m[1] : "") });
      add(rule.name, m[1] || null, rule.category, rule.cve);
    }
  }
  const metaGen = /<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)["']/i.exec(b);
  if (metaGen) {
    disclosures.push({ header: "meta:generator", value: metaGen[1] });
    for (const pv of parseProductVersion(metaGen[1])) add(pv.product, pv.version, "CMS", true);
  }

  const map = new Map();
  for (const t of techs) {
    const key = t.name.toLowerCase();
    const prev = map.get(key);
    if (!prev || (!prev.version && t.version)) map.set(key, t);
  }
  const technologies = [...map.values()];

  const seenD = new Set();
  const uniqueDisc = disclosures.filter((d) => {
    const k = d.header + "=" + d.value;
    if (seenD.has(k)) return false;
    seenD.add(k);
    return true;
  });

  const products = technologies
    .filter((t) => t.cve && t.version)
    .map((t) => ({ product: t.name, version: t.version }));

  return { disclosures: uniqueDisc, technologies, products };
}
