// Removes the build output directories given as arguments, relative to the
// package root, so that a build never ships a file its sources no longer have.
import { rmSync } from "node:fs";
import { fileURLToPath } from "node:url";

const root = new URL("..", import.meta.url);
for (const name of process.argv.slice(2)) {
  if (!/^[.a-z-]+$/.test(name) || name === "." || name === "..") {
    throw new Error(`refusing to clean ${JSON.stringify(name)}`);
  }
  rmSync(fileURLToPath(new URL(name, root)), { recursive: true, force: true });
}
