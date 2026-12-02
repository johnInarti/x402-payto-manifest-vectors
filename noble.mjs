// Loads @noble/post-quantum (ML-DSA-65) and @noble/curves (Ed25519) from wherever they are installed.
// Set NOBLE_NODE_MODULES to a node_modules directory that contains @noble/post-quantum; otherwise each
// ancestor directory's frontend/node_modules is tried (this also finds the main checkout from a worktree).
import { existsSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

function candidates() {
  const c = [];
  if (process.env.NOBLE_NODE_MODULES) c.push(process.env.NOBLE_NODE_MODULES);
  let d = dirname(fileURLToPath(import.meta.url));
  for (;;) {
    c.push(join(d, 'frontend/node_modules'), join(d, 'node_modules'));
    const up = dirname(d);
    if (up === d) break;
    d = up;
  }
  return c;
}
const nm = candidates().find((d) => existsSync(join(d, '@noble/post-quantum/ml-dsa.js')));
if (!nm) throw new Error('@noble/post-quantum not found: set NOBLE_NODE_MODULES');
const pq = join(nm, '@noble/post-quantum');
const nested = join(pq, 'node_modules/@noble/curves/ed25519.js');
const curvesPath = existsSync(nested) ? nested : join(nm, '@noble/curves/ed25519.js');

export const { ml_dsa65 } = await import(pathToFileURL(join(pq, 'ml-dsa.js')).href);
export const { ed25519 } = await import(pathToFileURL(curvesPath).href);
export const nobleLocation = { pq, curves: curvesPath };
