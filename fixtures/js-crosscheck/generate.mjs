// One-shot generator for outputs.json: runs the JS implementation's own
// canonicalize() and hash() from @did-btcr2/common over every case in
// inputs.json and records the canonical string and SHA-256 hash of each.
//
// Usage: node generate.mjs <path to a did-btcr2-js checkout>
//
// The checkout must be at EXPECTED_COMMIT with a clean tracked tree, installed
// (json-canonicalize at EXPECTED_JSON_CANONICALIZE) and with @did-btcr2/common
// built at that commit (no dist file older than it). Node 20.12 or later; Node
// built-ins only; this script has no dependencies of its own.

import { execFileSync } from 'node:child_process';
import { existsSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const EXPECTED_COMMIT = 'c123573af6029f747004b0a3af2bb5a45e65232c';
const EXPECTED_JSON_CANONICALIZE = '1.2.0';

function refuse(message) {
  console.error(`generate.mjs: ${message}`);
  process.exit(1);
}

if (process.argv.length < 3) {
  console.error('usage: node generate.mjs <path to a did-btcr2-js checkout>');
  process.exit(2);
}
const jsRoot = resolve(process.argv[2]);

const commit = execFileSync('git', ['-C', jsRoot, 'rev-parse', 'HEAD'], { encoding: 'utf8' }).trim();
const dirty = execFileSync('git', ['-C', jsRoot, 'status', '--porcelain', '--untracked-files=no'], {
  encoding: 'utf8',
}).trim();
if (commit !== EXPECTED_COMMIT || dirty !== '') {
  refuse(
    `expected ${jsRoot} at ${EXPECTED_COMMIT} with a clean tracked tree; ` +
      `found HEAD ${commit}, tracked changes: ${dirty === '' ? 'none' : JSON.stringify(dirty)}`,
  );
}

const version = JSON.parse(
  readFileSync(join(jsRoot, 'packages/common/node_modules/json-canonicalize/package.json'), 'utf8'),
).version;
if (version !== EXPECTED_JSON_CANONICALIZE) {
  refuse(`expected json-canonicalize ${EXPECTED_JSON_CANONICALIZE}, found ${version}`);
}

// Freshness: refuse a dist build older than the pinned commit. This is a
// timestamp heuristic: a build made later from another commit passes it.
const commitMs =
  Number(
    execFileSync('git', ['-C', jsRoot, 'log', '-1', '--format=%ct', EXPECTED_COMMIT], {
      encoding: 'utf8',
    }).trim(),
  ) * 1000;
const dist = join(jsRoot, 'packages/common/dist');
if (!existsSync(dist)) {
  refuse(`${dist} does not exist; build @did-btcr2/common at ${EXPECTED_COMMIT}`);
}
// A recursive walk returns entries from every subdirectory, and entry.name is
// only the base name, so each path is built from entry.parentPath. Directories
// are skipped: their mtime moves when their entries change, which says nothing
// about the build.
const files = readdirSync(dist, { recursive: true, withFileTypes: true }).filter((entry) => {
  if (typeof entry.parentPath !== 'string') {
    refuse(`the dist freshness check needs Node 20.12 or later (Dirent.parentPath); found ${process.version}`);
  }
  return entry.isFile();
});
// With no file, the stale filter below would be empty and the check would pass.
if (files.length === 0) {
  refuse(`${dist} holds no file; build @did-btcr2/common at ${EXPECTED_COMMIT}`);
}
const stale = files
  .map((entry) => join(entry.parentPath, entry.name))
  .filter((path) => statSync(path).mtimeMs < commitMs);
if (stale.length > 0) {
  refuse(
    `packages/common/dist has ${stale.length} file(s) older than the pinned commit (first: ${stale[0]}); ` +
      `rebuild it at ${EXPECTED_COMMIT}. This is a timestamp heuristic: a build from another commit made later passes it.`,
  );
}

const common = await import(pathToFileURL(join(jsRoot, 'packages/common/dist/esm/index.js')).href);
if (typeof common.canonicalize !== 'function' || typeof common.hash !== 'function') {
  refuse('@did-btcr2/common does not export canonicalize() and hash(); is it built?');
}

const here = dirname(fileURLToPath(import.meta.url));
// JSON.parse reads the text the way the JS implementation does: integers
// above 2^53 round here, which is part of what the comparison checks.
const inputs = JSON.parse(readFileSync(join(here, 'inputs.json'), 'utf8'));

const cases = inputs.cases.map((c) => {
  const value = c.file === undefined ? c.json : JSON.parse(readFileSync(join(here, c.file), 'utf8'));
  const canonical = common.canonicalize(value);
  const sha256_hex = Buffer.from(common.hash(canonical)).toString('hex');
  console.log(`${c.name}: ${sha256_hex}`);
  return { name: c.name, canonical, sha256_hex };
});

const outputPath = join(here, 'outputs.json');
writeFileSync(
  outputPath,
  JSON.stringify(
    {
      generator: 'fixtures/js-crosscheck/generate.mjs',
      js_repository: 'https://github.com/dcdpr/did-btcr2-js',
      js_commit: commit,
      js_package: '@did-btcr2/common',
      json_canonicalize_version: version,
      node_version: process.version,
      cases,
    },
    null,
    2,
  ) + '\n',
);
console.log(`wrote ${outputPath}`);
