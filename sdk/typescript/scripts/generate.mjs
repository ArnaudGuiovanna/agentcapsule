// Generates src/generated/openapi.ts from the repository's OpenAPI contract
// with the pinned openapi-typescript. With --check, it writes nothing and
// fails when the committed file differs from a fresh generation.
import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import openapiTS, { astToString, COMMENT_HEADER } from "openapi-typescript";

const contract = new URL("../../../openapi/openapi.yaml", import.meta.url);
const target = new URL("../src/generated/openapi.ts", import.meta.url);
const check = process.argv.includes("--check");

const generated = COMMENT_HEADER + astToString(await openapiTS(contract, { silent: true }));

if (check) {
  let committed = "";
  try {
    committed = readFileSync(target, "utf8");
  } catch {
    // A missing file is stale too.
  }
  if (committed !== generated) {
    console.error("src/generated/openapi.ts is stale: run `npm run generate` and commit the result.");
    process.exit(1);
  }
  console.log("src/generated/openapi.ts matches openapi/openapi.yaml.");
} else {
  writeFileSync(target, generated, "utf8");
  console.log(`wrote ${fileURLToPath(target).split("/").slice(-3).join("/")}`);
}
