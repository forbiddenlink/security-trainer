// Post-build prerender step. Vite emits one SPA shell (dist/index.html). This
// script writes a copy per public route (dist/<route>/index.html) with
// route-specific head tags and plain heading and body text inside #root.
// The app boots from the same module script; React's createRoot replaces the
// static text on load, so behaviour after JS runs is unchanged.
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const SITE_ORIGIN = "https://security-trainer.vercel.app";

// Load the route list through Vite so TypeScript and JSON imports resolve.
async function loadRoutes() {
  const { createServer } = await import("vite");
  const server = await createServer({
    root: resolve(here, ".."),
    appType: "custom",
    server: { middlewareMode: true },
    logLevel: "error",
    configFile: resolve(here, "../vite.config.ts"),
  });
  try {
    const mod = await server.ssrLoadModule("/src/seo/routes.ts");
    return mod.buildRoutes();
  } finally {
    await server.close();
  }
}

const esc = (s) =>
  s
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");

function must(html, re, replacement, what) {
  if (!re.test(html)) throw new Error(`prerender: template is missing ${what}`);
  return html.replace(re, () => replacement);
}

function setMeta(html, attr, key, value) {
  const re = new RegExp(`<meta\\s+${attr}="${key}"\\s+content="[^"]*"\\s*/?>`);
  return must(html, re, `<meta ${attr}="${key}" content="${esc(value)}" />`, `<meta ${attr}="${key}">`);
}

export function renderPage(template, route) {
  const url = route.path === "/" ? `${SITE_ORIGIN}/` : `${SITE_ORIGIN}${route.path}`;
  let html = template;
  html = must(html, /<title>[\s\S]*?<\/title>/, `<title>${esc(route.title)}</title>`, "<title>");
  html = setMeta(html, "name", "description", route.description);
  html = must(html, /<link\s+rel="canonical"\s+href="[^"]*"\s*\/?>/, `<link rel="canonical" href="${url}" />`, "canonical link");
  html = setMeta(html, "property", "og:url", url);
  html = setMeta(html, "property", "og:title", route.title);
  html = setMeta(html, "property", "og:description", route.description);
  html = setMeta(html, "property", "twitter:url", url);
  html = setMeta(html, "property", "twitter:title", route.title);
  html = setMeta(html, "property", "twitter:description", route.description);

  const nav = route.links.map((l) => `<li><a href="${l.href}">${esc(l.label)}</a></li>`).join("");
  const body =
    `<main data-prerendered><h1>${esc(route.heading)}</h1>` +
    route.body.map((p) => `<p>${esc(p)}</p>`).join("") +
    `<nav aria-label="Related pages"><ul>${nav}</ul></nav></main>`;
  return must(html, /<div id="root"><\/div>/, `<div id="root">${body}</div>`, '<div id="root"></div>');
}

export function prerender({ distDir, template, routes }) {
  for (const route of routes) {
    const dir = route.path === "/" ? distDir : join(distDir, route.path);
    mkdirSync(dir, { recursive: true });
    writeFileSync(join(dir, "index.html"), renderPage(template, route));
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const distDir = resolve(here, "../dist");
  const template = readFileSync(join(distDir, "index.html"), "utf8");
  const routes = await loadRoutes();
  prerender({ distDir, template, routes });
  console.log(`prerendered ${routes.length} routes`);
}
