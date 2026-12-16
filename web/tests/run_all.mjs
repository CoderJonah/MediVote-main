// Runs every *.test.mjs file in this directory.
//
// `node --test web/tests/` hands the directory to Node as a module path (seen
// with Node 22.23: it does not search a directory argument for test files);
// the package.json next to this file points it here.  The explicit form
// `node --test web/tests/*.test.mjs` runs the same files, one process each.

import { readdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const files = readdirSync(here).filter((name) => name.endsWith('.test.mjs')).sort();
if (files.length === 0) throw new Error('no test files found');
for (const name of files) await import(pathToFileURL(join(here, name)).href);
