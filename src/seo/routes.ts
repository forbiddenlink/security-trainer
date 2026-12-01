import { LEARNING_PATHS } from "../data/learningPaths";
import { MODULES } from "../data/modules";
import content from "./routeContent.json";

/**
 * Single source of truth for the public, indexable routes. Used by the
 * build-time prerender script (scripts/prerender.mjs) and by MainLayout, so
 * the title served to crawlers matches the title set after the app boots.
 *
 * Static pages carry hand-written copy in routeContent.json. Module and path
 * pages are generated from the same data the app renders, so the text always
 * describes what the page teaches.
 *
 * Not included on purpose: /profile, /reviews, /leaderboard (user-specific or
 * live data), /reset-password (token link) and per-lesson URLs.
 */

export interface PrerenderLink {
  href: string;
  label: string;
}

export interface PrerenderRoute {
  path: string;
  title: string;
  heading: string;
  description: string;
  body: string[];
  links: PrerenderLink[];
}

const SUFFIX = "Security Trainer";

// Copy must not contain em or en dashes.
const clean = (s: string) => s.replace(/\s*[\u2013\u2014]\s*/g, ", ").trim();

const plural = (n: number, one: string, many = `${one}s`) =>
  `${n} ${n === 1 ? one : many}`;

const fill = (s: string) =>
  s.replaceAll("{moduleCount}", String(MODULES.length));

const HUB_LINKS: PrerenderLink[] = [
  { href: "/", label: "Home" },
  { href: "/modules", label: "All modules" },
  { href: "/paths", label: "Learning paths" },
  { href: "/ctf", label: "CTF challenges" },
  { href: "/challenge", label: "Final exam" },
  { href: "/scam-survival", label: "Scam survival" },
  { href: "/cascading-failure", label: "Cascading failure drill" },
  { href: "/privacy", label: "Privacy and terms" },
];

const moduleLinks = (ids: string[]): PrerenderLink[] =>
  ids.flatMap((id) => {
    const m = MODULES.find((x) => x.id === id);
    return m ? [{ href: `/modules/${m.id}`, label: clean(m.title) }] : [];
  });

function staticRoutes(): PrerenderRoute[] {
  return content.routes.map((r) => ({
    path: r.path,
    title: fill(r.title),
    heading: fill(r.heading),
    description: fill(r.description),
    body: r.body.map(fill),
    links:
      r.path === "/modules"
        ? moduleLinks(MODULES.map((m) => m.id))
        : r.path === "/paths"
          ? LEARNING_PATHS.map((p) => ({
              href: `/paths/${p.id}`,
              label: clean(p.title),
            }))
          : HUB_LINKS.filter((l) => l.href !== r.path),
  }));
}

function moduleRoutes(): PrerenderRoute[] {
  return MODULES.map((m) => {
    const count = (type: string) =>
      m.lessons.filter((l) => l.type === type).length;
    const mix = [
      count("theory") && plural(count("theory"), "theory lesson"),
      count("quiz") && plural(count("quiz"), "knowledge check"),
      count("lab") && plural(count("lab"), "code lab"),
    ].filter(Boolean);
    const inPaths = LEARNING_PATHS.filter((p) => p.modules.includes(m.id));
    return {
      path: `/modules/${m.id}`,
      title: `${clean(m.title)} | ${SUFFIX}`,
      heading: clean(m.title),
      description: clean(
        `${m.description} ${m.difficulty} module with ${plural(m.lessons.length, "lesson")}.`,
      ),
      body: [
        clean(m.description),
        `This ${m.difficulty.toLowerCase()} module has ${plural(m.lessons.length, "lesson")}: ${m.lessons.map((l) => clean(l.title)).join(", ")}.`,
        `It includes ${mix.join(", ")}, and awards ${m.xpReward} XP in the app.`,
      ],
      links: [
        { href: "/modules", label: "All modules" },
        ...inPaths.map((p) => ({
          href: `/paths/${p.id}`,
          label: `${clean(p.title)} learning path`,
        })),
      ],
    };
  });
}

function pathRoutes(): PrerenderRoute[] {
  return LEARNING_PATHS.map((p) => {
    const mods = p.modules.flatMap((id) => {
      const m = MODULES.find((x) => x.id === id);
      return m ? [m] : [];
    });
    return {
      path: `/paths/${p.id}`,
      title: `${clean(p.title)} Learning Path | ${SUFFIX}`,
      heading: `${clean(p.title)} learning path`,
      description: clean(
        `${p.description} ${p.difficulty} track of ${plural(mods.length, "module")}.`,
      ),
      body: [
        clean(p.description),
        `This ${p.difficulty.toLowerCase()} track has ${plural(mods.length, "module")}, in order: ${mods.map((m) => clean(m.title)).join(", ")}.`,
        `Finishing every module in the track earns ${p.certificateXp} bonus XP in the app.`,
      ],
      links: [
        ...moduleLinks(p.modules),
        { href: "/paths", label: "All learning paths" },
      ],
    };
  });
}

export function buildRoutes(): PrerenderRoute[] {
  return [...staticRoutes(), ...moduleRoutes(), ...pathRoutes()];
}

let titleIndex: Map<string, string> | undefined;

/** Title for an exact prerendered path, or undefined for any other route. */
export function getRouteTitle(pathname: string): string | undefined {
  titleIndex ??= new Map(buildRoutes().map((r) => [r.path, r.title]));
  return titleIndex.get(pathname.length > 1 ? pathname.replace(/\/$/, "") : pathname);
}

