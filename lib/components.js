// Deep, still-passive component enumeration from the already-fetched HTML.
// No extra requests are made — we only parse the page body we already have.
//
//   jsLibraries  - client-side JS/CSS libraries + versions from <script>/<link> tags
//   wordpress    - WordPress core, plugins, themes + versions (when WordPress is present)
//   products     - versioned components to feed into CVE correlation
//                  each item: { product (display), keyword (CVE search), version, group }

// Known client-side libraries. `key` is matched against asset URLs (first match wins,
// so more specific slugs are listed before their prefixes). `kw` is the NVD keyword used
// as a fallback; `retire` is the retire.js component key (or keys) for precise, version-
// range CVE matching — libraries with a `retire` key skip the noisier NVD keyword search.
const JS_LIBS = [
  { key: "jquery-migrate", name: "jQuery Migrate", kw: "jquery migrate", retire: "jquery-migrate" },
  { key: "jquery-ui", name: "jQuery UI", kw: "jquery ui", retire: "jquery-ui" },
  { key: "jquery", name: "jQuery", kw: "jquery", retire: "jquery" },
  { key: "bootstrap", name: "Bootstrap", kw: "bootstrap", retire: "bootstrap" },
  { key: "angular", name: "AngularJS", kw: "angularjs", retire: "angularjs" },
  { key: "react-dom", name: "React DOM", kw: "react", retire: "react-dom" },
  { key: "react", name: "React", kw: "react", retire: "react" },
  { key: "vue", name: "Vue.js", kw: "vue", retire: "vue" },
  { key: "lodash", name: "Lodash", kw: "lodash", retire: "lodash" },
  { key: "underscore", name: "Underscore.js", kw: "underscore", retire: "underscore.js" },
  { key: "moment", name: "Moment.js", kw: "moment", retire: "moment.js" },
  { key: "axios", name: "Axios", kw: "axios", retire: "axios" },
  { key: "d3", name: "D3.js", kw: "d3", retire: "d3" },
  { key: "three", name: "Three.js", kw: "three.js", retire: "threejs" },
  { key: "swiper", name: "Swiper", kw: "swiper", retire: "swiper" },
  { key: "slick", name: "Slick Carousel", kw: "slick carousel" },
  { key: "select2", name: "Select2", kw: "select2", retire: "select2" },
  { key: "datatables", name: "DataTables", kw: "datatables", retire: "jquery.datatables" },
  { key: "dompurify", name: "DOMPurify", kw: "dompurify", retire: "DOMPurify" },
  { key: "tinymce", name: "TinyMCE", kw: "tinymce", retire: "tinyMCE" },
  { key: "ckeditor", name: "CKEditor", kw: "ckeditor", retire: ["ckeditor", "ckeditor5"] },
  { key: "gsap", name: "GSAP", kw: "gsap greensock" },
  { key: "popper", name: "Popper.js", kw: "popper.js" },
  { key: "chart", name: "Chart.js", kw: "chart.js", retire: "chart.js" },
  { key: "handlebars", name: "Handlebars", kw: "handlebars", retire: "handlebars" },
  { key: "backbone", name: "Backbone.js", kw: "backbone", retire: "backbone.js" },
  { key: "knockout", name: "Knockout", kw: "knockout", retire: "knockout" },
  { key: "modernizr", name: "Modernizr", kw: "modernizr" },
  { key: "video", name: "Video.js", kw: "video.js", retire: "video.js" },
  { key: "highcharts", name: "Highcharts", kw: "highcharts", retire: "highcharts" },
  { key: "highlight", name: "highlight.js", kw: "highlight.js", retire: "highlightjs" },
  { key: "quill", name: "Quill", kw: "quill", retire: "quill" },
  { key: "mootools", name: "MooTools", kw: "mootools", retire: "mootools" },
];

function esc(s) {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

// Pull a version out of an asset URL for a given library key.
function versionFor(url, key) {
  const u = url.toLowerCase();
  const k = esc(key);
  // e.g. jquery-3.6.0, vue@2.6.14, /jquery/3.6.0/, bootstrap.v5.1.3
  const tight = new RegExp(k + "[-_.@/]v?(\\d+(?:\\.\\d+){1,3})");
  const tm = tight.exec(u);
  if (tm) return tm[1];
  // versioned query param: ...jquery.min.js?ver=3.6.0
  const vm = /[?&]ver=(\d+(?:\.\d+){1,3})/.exec(u);
  if (vm) return vm[1];
  return null;
}

function titleCase(slug) {
  return slug
    .replace(/[-_]+/g, " ")
    .replace(/\b\w/g, (c) => c.toUpperCase())
    .trim();
}

// Extract <script src> / <link href> asset URLs from the body.
function assetUrls(body) {
  const urls = [];
  const re = /<(?:script|link)\b[^>]*?\b(?:src|href)=["']([^"']+)["']/gi;
  let m;
  while ((m = re.exec(body)) !== null) urls.push(m[1]);
  return urls;
}

function detectJsLibraries(body) {
  const found = new Map(); // name -> { name, version, url }
  for (const url of assetUrls(body)) {
    const lower = url.toLowerCase();
    for (const lib of JS_LIBS) {
      // word-ish boundary so "d3" doesn't match "id3", "react" not "preact"
      const boundary = new RegExp("(?:^|[/_.@-])" + esc(lib.key) + "(?:[/_.@-]|\\d|\\.min|\\.js|\\.css|$)");
      if (!boundary.test(lower)) continue;
      const version = versionFor(url, lib.key);
      const prev = found.get(lib.name);
      if (!prev || (version && !prev.version)) {
        found.set(lib.name, { name: lib.name, version, url, kw: lib.kw, retire: lib.retire || null });
      }
      break; // first (most specific) library wins for this URL
    }
  }
  return [...found.values()];
}

function detectWordpress(body) {
  if (!/wp-content|wp-includes|wp-json/i.test(body)) return null;

  const plugins = new Map(); // slug -> version|null
  const themes = new Map();

  const assetRe = /wp-content\/(plugins|themes)\/([a-z0-9][a-z0-9._-]*)\/[^"'\s>)]*/gi;
  let m;
  while ((m = assetRe.exec(body)) !== null) {
    const kind = m[1].toLowerCase();
    const slug = m[2].toLowerCase();
    const vm = /[?&]ver=(\d+(?:\.\d+){0,3})/.exec(m[0]);
    const version = vm ? vm[1] : null;
    const target = kind === "plugins" ? plugins : themes;
    if (!target.has(slug) || (version && !target.get(slug))) target.set(slug, version);
  }

  // Core version: prefer the generator meta tag. Fall back only to wp-emoji-release /
  // wp-embed, whose ?ver= reliably equals the core version (unlike bundled libraries,
  // which carry their own version and would otherwise be misreported as core).
  let core = null;
  const gen = /<meta[^>]+name=["']generator["'][^>]+content=["']WordPress\s*([\d.]+)?/i.exec(body);
  if (gen && gen[1]) core = gen[1];
  if (!core) {
    const inc = /wp-(?:emoji-release|embed)(?:\.min)?\.js\?[^"'\s>]*\bver=(\d+(?:\.\d+){1,3})/i.exec(body);
    if (inc) core = inc[1];
  }

  const toList = (map) =>
    [...map.entries()]
      .map(([slug, version]) => ({ slug, name: titleCase(slug), version }))
      .sort((a, b) => a.slug.localeCompare(b.slug));

  return { core, plugins: toList(plugins), themes: toList(themes) };
}

export function extractComponents(body) {
  const b = body || "";
  const jsLibraries = detectJsLibraries(b);
  const wordpress = detectWordpress(b);

  const products = [];

  for (const lib of jsLibraries) {
    if (!lib.version) continue;
    // Libraries covered by retire.js are matched precisely there; only fall back to the
    // noisier NVD keyword search for libraries retire.js doesn't track.
    if (lib.retire) continue;
    products.push({
      product: `${lib.name} (JS library)`,
      keyword: lib.kw,
      version: lib.version,
      group: "js",
    });
  }

  if (wordpress) {
    if (wordpress.core) {
      products.push({ product: "WordPress core", keyword: "wordpress", version: wordpress.core, group: "wp" });
    }
    for (const p of wordpress.plugins) {
      if (!p.version) continue;
      products.push({
        product: `${p.name} (WP plugin)`,
        keyword: `${p.slug.replace(/-/g, " ")} wordpress plugin`,
        version: p.version,
        group: "wp",
      });
    }
    for (const t of wordpress.themes) {
      if (!t.version) continue;
      products.push({
        product: `${t.name} (WP theme)`,
        keyword: `${t.slug.replace(/-/g, " ")} wordpress theme`,
        version: t.version,
        group: "wp",
      });
    }
  }

  return { jsLibraries, wordpress, products };
}
