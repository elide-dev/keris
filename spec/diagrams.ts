// Renders diagrams/*.mmd (Mermaid) to SVG files beside their sources, so the
// spec can inline them with <pre class=include-raw>. No browser involved.
//
//   cd spec && elide run diagrams.ts   (or: mise run spec:diagrams)
//
// The first `%% ` comment line of a diagram becomes its accessible label.
// Colors are left as CSS variables (--diagram-*), which theme.include
// maps onto the specification palette in light and dark mode.
//
// Flowcharts and state diagrams may mark nodes with the semantic classes
// below (`A[Label]:::ok`); their definitions are appended here so every
// diagram draws them the same way.
//
// Pass diagram names to render a subset: elide run diagrams.ts mtls-binding

import { readdir, readFile, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import { renderMermaidSVG } from 'beautiful-mermaid'

const dir = 'diagrams'

// name -> meaning. Keep in step with the --d-* variables in theme.include.
const classes: Record<string, string> = {
  ok: 'verified, pinned, or accepted',
  no: 'rejected or revoked',
  sig: 'signed token or signing key',
  priv: 'hardware-held or encrypted',
  ext: 'external party or classical-only channel',
  opt: 'optional',
}
const classDefs = Object.keys(classes)
  .map((c) => `  classDef ${c} fill:var(--d-${c}),stroke:var(--d-${c}-line)`)
  .join('\n')

const escapeAttr = (s: string) =>
  s.replace(/&/g, '&amp;').replace(/"/g, '&quot;').replace(/</g, '&lt;')

function render(source: string, namespace: string): string {
  const label = source.match(/^%%\s*(.+)$/m)?.[1]?.trim()

  // The renderer reads the diagram type from the first line, so comments
  // must not reach it.
  const body = source.split('\n').filter((line) => !/^\s*%%/.test(line)).join('\n').trim()
  const styled = /^(flowchart|graph|stateDiagram)/.test(body)
  let svg = renderMermaidSVG(styled ? `${body}\n${classDefs}\n` : `${body}\n`, {
    bg: 'var(--diagram-bg)',
    fg: 'var(--diagram-fg)',
    line: 'var(--diagram-line)',
    accent: 'var(--diagram-accent)',
    muted: 'var(--diagram-muted)',
    surface: 'var(--diagram-surface)',
    border: 'var(--diagram-border)',
    transparent: true,
  })

  // The renderer pulls a web font and names it on every <text>; use the
  // spec's own font instead, and fetch nothing at view time.
  svg = svg
    .replace(/^\s*@import url\([^)]*\);\n/m, '')
    .replace(/text \{ font-family:[^}]*\}/, 'svg text { font-family: inherit; }')

  if (svg.includes('@import') || svg.includes('fonts.googleapis.com')) {
    throw new Error('renderer output changed: web font import was not removed')
  }

  // Each figure is inlined into one HTML document. Scope renderer IDs and
  // their references so markers in different diagrams cannot collide.
  const ids = new Map(
    [...svg.matchAll(/\bid="([^"]+)"/g)].map((match) => [match[1], `${namespace}-${match[1]}`]),
  )
  svg = svg
    .replace(/\bid="([^"]+)"/g, (_, id) => `id="${ids.get(id)}"`)
    .replace(/url\(#([^)]+)\)/g, (ref, id) => ids.has(id) ? `url(#${ids.get(id)})` : ref)
    .replace(/\b(href|xlink:href)="#([^"]+)"/g, (ref, attr, id) =>
      ids.has(id) ? `${attr}="#${ids.get(id)}"` : ref)

  const a11y = label ? ` role="img" aria-label="${escapeAttr(label)}"` : ''
  return svg.replace(/^<svg /, `<svg${a11y} `).trimEnd() + '\n'
}

const only = new Set(process.argv.slice(2).map((a) => a.replace(/^.*\//, '').replace(/\.mmd$/, '')))
const sources = (await readdir(dir))
  .filter((f) => f.endsWith('.mmd') && (only.size === 0 || only.has(f.slice(0, -4))))
  .sort()
let failed = false

for (const file of sources) {
  const out = file.replace(/\.mmd$/, '.svg')
  try {
    await writeFile(join(dir, out), render(await readFile(join(dir, file), 'utf8'), file.slice(0, -4)))
    console.log(`${dir}/${file} -> ${out}`)
  } catch (err) {
    failed = true
    console.error(`${dir}/${file}: ${err instanceof Error ? err.message : err}`)
  }
}

if (failed) process.exit(1)
