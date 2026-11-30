import { existsSync, mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { LEARNING_PATHS } from "../src/data/learningPaths";
import { MODULES } from "../src/data/modules";
import { SITE_ORIGIN } from "../src/lib/site";
import { buildRoutes, getRouteTitle } from "../src/seo/routes";
import { prerender, renderPage } from "./prerender.mjs";

const root = resolve(import.meta.dirname, "..");
const read = (...p) => readFileSync(resolve(root, ...p), "utf8");
const routes = buildRoutes();
const paths = routes.map((r) => r.path);
const TEMPLATE = read("index.html");
const esc = (t) => t.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");

describe("route list", () => {
  it("has every static page, every module and every path exactly once", () => {
    expect(new Set(paths).size).toBe(paths.length);
    for (const p of ["/", "/modules", "/paths", "/ctf", "/scam-survival", "/cascading-failure", "/privacy", "/challenge"]) {
      expect(paths).toContain(p);
    }
    for (const m of MODULES) expect(paths).toContain(`/modules/${m.id}`);
    for (const lp of LEARNING_PATHS) expect(paths).toContain(`/paths/${lp.id}`);
    expect(paths).toHaveLength(8 + MODULES.length + LEARNING_PATHS.length);
  });

  it("includes the OWASP and vulnerability lesson modules", () => {
    for (const id of ["owasp-intro", "sql-injection", "xss-basics", "csrf-attacks", "ssrf-attacks"]) {
      expect(paths).toContain(`/modules/${id}`);
    }
  });

  it("skips auth-only, user-specific and token routes", () => {
    for (const p of ["/profile", "/reviews", "/leaderboard", "/reset-password"]) {
      expect(paths).not.toContain(p);
    }
    expect(paths.some((p) => p.split("/").length > 3)).toBe(false);
  });

  it("every path lists only modules that exist", () => {
    const ids = new Set(MODULES.map((m) => m.id));
    for (const lp of LEARNING_PATHS) for (const id of lp.modules) expect(ids.has(id), `${lp.id}:${id}`).toBe(true);
  });
});

describe("per-route metadata", () => {
  it("gives each route a unique title, description and heading", () => {
    for (const key of ["title", "description", "heading"]) {
      const values = routes.map((r) => r[key]);
      const dupes = values.filter((v, i) => values.indexOf(v) !== i);
      expect(dupes, key).toEqual([]);
    }
  });

  it("serves the same title at runtime as in the prerendered page", () => {
    for (const r of routes) expect(getRouteTitle(r.path)).toBe(r.title);
    expect(getRouteTitle("/profile")).toBeUndefined();
  });

  it.each(routes.map((r) => [r.path, r]))("%s has real text and no em or en dashes", (_p, r) => {
    expect(r.title.length).toBeLessThanOrEqual(70);
    expect(r.description.length).toBeGreaterThan(60);
    expect(r.description.length).toBeLessThanOrEqual(320);
    expect(r.body.join(" ").length).toBeGreaterThan(100);
    for (const text of [r.title, r.description, r.heading, ...r.body]) {
      expect(text).not.toMatch(/[–—]/);
      expect(text).not.toMatch(/\{[a-zA-Z]+\}/);
    }
  });

  it("makes no certification or outcome claims", () => {
    const all = routes.map((r) => `${r.title} ${r.description} ${r.body.join(" ")}`).join(" ");
    expect(all).not.toMatch(/certif|guarantee|job-ready|get hired|accredit/i);
  });
});

describe("renderPage", () => {
  const r = routes.find((x) => x.path === "/modules/xss-basics");
  const html = renderPage(TEMPLATE, r);

  it("sets title, description, canonical, Open Graph and Twitter tags", () => {
    expect(html).toContain(`<title>${esc(r.title)}</title>`);
    expect(html).toContain(`<meta name="description" content="${esc(r.description)}" />`);
    expect(html).toContain(`<link rel="canonical" href="${SITE_ORIGIN}/modules/xss-basics" />`);
    expect(html).toContain(`<meta property="og:url" content="${SITE_ORIGIN}/modules/xss-basics" />`);
    expect(html).toContain(`<meta property="og:title" content="${esc(r.title)}" />`);
    expect(html).toContain(`<meta property="og:description" content="${esc(r.description)}" />`);
    expect(html).toContain(`<meta property="twitter:url" content="${SITE_ORIGIN}/modules/xss-basics" />`);
    expect(html).toContain(`<meta property="twitter:title" content="${esc(r.title)}" />`);
    expect(html).toContain(`<meta property="twitter:description" content="${esc(r.description)}" />`);
  });

  it("puts a heading and body text inside #root and keeps the boot script", () => {
    expect(html).toMatch(/<div id="root"><main data-prerendered><h1>[^<]+<\/h1><p>/);
    expect(html).toContain('<script type="module" src="/src/main.tsx"></script>');
  });

  it("has exactly one title and one canonical", () => {
    expect(html.match(/<title>/g)).toHaveLength(1);
    expect(html.match(/rel="canonical"/g)).toHaveLength(1);
  });

  it("throws if the template lacks an expected tag", () => {
    expect(() => renderPage("<html></html>", r)).toThrow();
  });
});

describe("prerender output", () => {
  it("writes a distinct index.html per route", () => {
    const out = mkdtempSync(join(tmpdir(), "prerender-"));
    prerender({ distDir: out, template: TEMPLATE, routes });
    const titles = routes.map((r) => {
      const file = readFileSync(join(out, r.path === "/" ? "" : r.path, "index.html"), "utf8");
      expect(file).toContain(`<title>${esc(r.title)}</title>`);
      return r.title;
    });
    expect(new Set(titles).size).toBe(routes.length);
  });
});

describe("crawler files and routing", () => {
  it("sitemap lists every route and robots.txt points to it", () => {
    const xml = read("public/sitemap.xml");
    const locs = [...xml.matchAll(/<loc>([^<]+)<\/loc>/g)].map((m) => m[1]);
    expect(locs.sort()).toEqual(routes.map((r) => (r.path === "/" ? `${SITE_ORIGIN}/` : `${SITE_ORIGIN}${r.path}`)).sort());
    expect(read("public/robots.txt")).toContain(`Sitemap: ${SITE_ORIGIN}/sitemap.xml`);
  });

  it("vercel.json rewrites every prerendered route to its own index.html", () => {
    const { rewrites } = JSON.parse(read("vercel.json"));
    // First matching rewrite wins on Vercel, so resolve in order.
    const resolveDest = (p) => {
      for (const { source, destination } of rewrites) {
        const m = source.match(/^(\/[^:]*)\/:(\w+)\(([^)]+)\)$/);
        if (m) {
          const [, prefix, name, alts] = m;
          const seg = p.slice(prefix.length + 1);
          if (p.startsWith(`${prefix}/`) && alts.split("|").includes(seg)) return destination.replace(`:${name}`, seg);
        } else if (source === p) return destination;
      }
      return undefined;
    };
    for (const p of paths) expect(resolveDest(p), p).toBe(p === "/" ? "/index.html" : `${p}/index.html`);
    // Every explicit id in vercel.json is a real route (no stale ids).
    const listed = rewrites.flatMap((r) => {
      const m = r.source.match(/^(\/[^:]*)\/:\w+\(([^)]+)\)$/);
      return m ? m[2].split("|").map((v) => `${m[1]}/${v}`) : [];
    });
    expect(listed.sort()).toEqual(paths.filter((p) => p.split("/").length === 3).sort());
  });

  it("keeps the security headers and CSP", () => {
    const { headers } = JSON.parse(read("vercel.json"));
    const keys = headers[0].headers.map((h) => h.key);
    expect(keys).toContain("Content-Security-Policy");
    expect(keys).toContain("X-Frame-Options");
  });
});

// Runs against the real build output when dist/ exists (after `pnpm build`).
const dist = resolve(root, "dist");
describe.skipIf(!existsSync(join(dist, "modules", "xss-basics", "index.html")))("built dist/", () => {
  it("has a distinct title, canonical and body text for every route", () => {
    const titles = new Set();
    for (const r of routes) {
      const file = join(dist, r.path === "/" ? "" : r.path, "index.html");
      expect(existsSync(file), r.path).toBe(true);
      const html = readFileSync(file, "utf8");
      expect(html).toContain(`<title>${esc(r.title)}</title>`);
      expect(html).toContain(`rel="canonical" href="${SITE_ORIGIN}${r.path === "/" ? "/" : r.path}"`);
      expect(html).toContain("<h1>");
      expect(html).toMatch(/src="\/assets\/[^"]+\.js"/);
      titles.add(r.title);
    }
    expect(titles.size).toBe(routes.length);
  });
});
