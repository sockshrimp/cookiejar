// Draws the CookieJar icons from SVG: a glass jar of cookies with a closed
// lid. Writes src/icons/*.svg and the PNG sizes the browsers need.
//   npm i --no-save puppeteer-core
//   CHROME_PATH=/path/to/chrome node scripts/make-icons.mjs
//
// Two drawings: a detailed one (48 px and up: store, extensions page,
// popup) and a bolder one with fewer parts for the 16/32 px toolbar button.
// The "paused" toolbar icon is greyed out with its lid lifted off the jar.
import { writeFileSync } from "node:fs";
import puppeteer from "puppeteer-core";

const C = {
  ink: "#3D2414",      // outlines (dark chocolate)
  lidTop: "#9A6238", lidBottom: "#5E3519",
  glassA: "#FFFFFF", glassB: "#DCEEF2",
  dough: "#E3A257", doughDark: "#C27C35", chip: "#5A3218",
  lock: "#2E8B57",
};
const GREY = {
  ink: "#4B4F57", lidTop: "#A2A7B0", lidBottom: "#6E737C",
  glassA: "#FFFFFF", glassB: "#E3E6EA",
  dough: "#C3C7CD", doughDark: "#A4A9B1", chip: "#6E737C", lock: "#8A8F98",
};

const cookie = (cx, cy, r, c, chips = true) => `
  <circle cx="${cx}" cy="${cy}" r="${r}" fill="url(#dough)" stroke="${c.ink}" stroke-width="${r > 10 ? 3 : 2.4}"/>
  ${chips ? [[-0.4, -0.35], [0.35, -0.2], [-0.1, 0.35], [0.45, 0.4]].map(([dx, dy], i) =>
    `<circle cx="${(cx + dx * r).toFixed(1)}" cy="${(cy + dy * r).toFixed(1)}" r="${(r * (i % 2 ? 0.13 : 0.16)).toFixed(1)}" fill="${c.chip}"/>`).join("") : ""}`;

const defs = (c) => `<defs>
  <linearGradient id="glass" x1="0" x2="1" y1="0" y2="0.3">
    <stop offset="0" stop-color="${c.glassA}"/><stop offset="1" stop-color="${c.glassB}"/></linearGradient>
  <linearGradient id="lid" x1="0" x2="0" y1="0" y2="1">
    <stop offset="0" stop-color="${c.lidTop}"/><stop offset="1" stop-color="${c.lidBottom}"/></linearGradient>
  <radialGradient id="dough" cx="0.38" cy="0.35" r="0.75">
    <stop offset="0" stop-color="${c.dough}"/><stop offset="1" stop-color="${c.doughDark}"/></radialGradient>
</defs>`;

// Jar body shape: neck under the lid, round shoulders, flat base.
const BODY = "M38 36 H90 V44 C104 48 110 58 110 72 V100 C110 112 102 118 90 118 H38 C26 118 18 112 18 100 V72 C18 58 24 48 38 44 Z";

/** Detailed jar, 128x128. */
export function jarFull({ paused = false, badge = true } = {}) {
  const c = paused ? GREY : C;
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 128 128">${defs(c)}
  <clipPath id="inside"><path d="${BODY}"/></clipPath>
  <path d="${BODY}" fill="url(#glass)"/>
  <g clip-path="url(#inside)">
    ${cookie(42, 104, 17, c)}${cookie(84, 106, 17, c)}${cookie(63, 84, 17, c)}${cookie(98, 82, 13, c)}${cookie(30, 80, 12, c)}
  </g>
  <path d="M30 62 C31 55 35 51 40 49" fill="none" stroke="#fff" stroke-width="5" stroke-linecap="round" opacity=".95"/>
  <path d="${BODY}" fill="none" stroke="${c.ink}" stroke-width="5" stroke-linejoin="round"/>
  <g transform="${paused ? "translate(0 -4) rotate(-13 28 38)" : ""}">
    <rect x="28" y="14" width="72" height="24" rx="8" fill="url(#lid)" stroke="${c.ink}" stroke-width="5"/>
    <path d="M36 23 H74" stroke="#fff" stroke-opacity=".35" stroke-width="4" stroke-linecap="round"/>
  </g>
  ${badge ? `<g transform="translate(100 100)">
    <circle r="20" fill="${c.lock}" stroke="#fff" stroke-width="5"/>
    ${paused
      ? `<rect x="-8" y="-9" width="5.5" height="18" rx="2" fill="#fff"/><rect x="2.5" y="-9" width="5.5" height="18" rx="2" fill="#fff"/>`
      : `<path d="M-6.5 -2 V-6 A6.5 6.5 0 0 1 6.5 -6 V-2" fill="none" stroke="#fff" stroke-width="3.6"/>
         <rect x="-10" y="-3" width="20" height="15" rx="3.5" fill="#fff"/>
         <circle cy="3.5" r="2.4" fill="${c.lock}"/>`}
  </g>` : ""}
</svg>`;
}

/** Simplified jar for 16 and 32 px: thick lines, one big cookie. */
export function jarSmall({ paused = false } = {}) {
  const c = paused ? GREY : C;
  const body = "M9 12 H23 V14 C27 15 29 18 29 22 V26 C29 29 27 31 24 31 H8 C5 31 3 29 3 26 V22 C3 18 5 15 9 14 Z";
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32">${defs(c)}
  <path d="${body}" fill="url(#glass)" stroke="${c.ink}" stroke-width="2" stroke-linejoin="round"/>
  <circle cx="16" cy="23" r="5.6" fill="url(#dough)" stroke="${c.ink}" stroke-width="1.4"/>
  <circle cx="14" cy="21.6" r="1.1" fill="${c.chip}"/><circle cx="18.2" cy="22.6" r="1" fill="${c.chip}"/><circle cx="15.4" cy="25.4" r="1" fill="${c.chip}"/>
  <g transform="${paused ? "translate(0 -1) rotate(-15 6 11)" : ""}">
    <rect x="6" y="3.5" width="20" height="8" rx="2.6" fill="url(#lid)" stroke="${c.ink}" stroke-width="2"/>
  </g>
</svg>`;
}

const files = {
  "jar.svg": jarFull(),
  "jar-plain.svg": jarFull({ badge: false }),
  "jar-paused.svg": jarFull({ paused: true }),
  "jar-small.svg": jarSmall(),
  "jar-small-paused.svg": jarSmall({ paused: true }),
};
for (const [name, svg] of Object.entries(files)) writeFileSync(`src/icons/${name}`, svg);

const pngs = [
  ["icon16.png", "jar-small.svg", 16], ["icon32.png", "jar-small.svg", 32],
  ["icon48.png", "jar.svg", 48], ["icon128.png", "jar.svg", 128],
  ["paused16.png", "jar-small-paused.svg", 16], ["paused32.png", "jar-small-paused.svg", 32],
];
const browser = await puppeteer.launch({
  executablePath: process.env.CHROME_PATH, headless: true, args: ["--no-sandbox"],
});
try {
  const page = await browser.newPage();
  for (const [out, src, size] of pngs) {
    await page.setViewport({ width: size, height: size, deviceScaleFactor: 1 });
    await page.setContent(`<style>html,body{margin:0;background:transparent}</style>
      <img src="data:image/svg+xml;base64,${Buffer.from(files[src]).toString("base64")}" width="${size}" height="${size}" style="display:block">`);
    await page.screenshot({ path: `src/icons/${out}`, omitBackground: true });
  }
} finally {
  await browser.close();
}
console.log("icons written to src/icons/");
