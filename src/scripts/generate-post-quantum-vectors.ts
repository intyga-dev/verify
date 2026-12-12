// Regenerate ONLY the `postQuantum` section of verifier-parity-vectors.json (ADR 032) and merge it
// into the committed file, leaving every other section byte-identical (the full generator rotates
// every key). ML-DSA signing is randomized, so a rerun changes this section's bytes: regenerate only
// on a deliberate change to the section, and commit the result as fixed fixtures.
// Run: node --import tsx src/scripts/generate-post-quantum-vectors.ts
import { readFileSync, writeFileSync } from "node:fs"
import { fileURLToPath } from "node:url"
import { buildPostQuantumVectors } from "./post-quantum-vectors.js"

const path = fileURLToPath(
  new URL("../../../mcp-schemas/vectors/verifier-parity-vectors.json", import.meta.url),
)
const current = JSON.parse(readFileSync(path, "utf8")) as Record<string, unknown>
writeFileSync(path, `${JSON.stringify({ ...current, postQuantum: buildPostQuantumVectors() }, null, 2)}\n`)
console.log(`postQuantum section written to ${path}`)
