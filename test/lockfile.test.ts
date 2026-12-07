import { afterEach, describe, expect, it } from "bun:test";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  parseBunLock,
  parsePackageLock,
  parseRequirementsTxt,
  parseUvLock,
  resolveSkillDependencies,
  stripJsonc,
} from "../src/lockfile";

const tempDirs: string[] = [];
function makeTmp(): string {
  const dir = mkdtempSync(join(tmpdir(), "skillreach-lock-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) rmSync(dir, { recursive: true, force: true });
  }
});

describe("lockfile parsers", () => {
  it("strips JSONC comments and trailing commas without corrupting string literals containing ,} or ,]", () => {
    const raw = `{
      // comment
      "note": "literal ,} and ,] stay intact",
      "url": "https://example.com//path",
      "arr": [1, 2,],
    }`;
    const parsed = JSON.parse(stripJsonc(raw)) as { note: string; url: string; arr: number[] };
    expect(parsed.note).toBe("literal ,} and ,] stay intact");
    expect(parsed.url).toBe("https://example.com//path");
    expect(parsed.arr).toEqual([1, 2]);
  });

  it("parses bun.lock JSONC with comments, URLs, scoped packages, and trailing commas", () => {
    const bunLock = `{
      // bun lockfile comment
      "lockfileVersion": 1,
      "packages": {
        "lodash": ["lodash@4.17.20", "https://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz", {}, "sha512-abc"],
        "@scope/pkg": ["@scope/pkg@1.2.3", "", {}, "sha512-def"],
      },
    }`;
    const deps = parseBunLock(bunLock, "bun.lock");
    expect(deps).toEqual([
      { ecosystem: "npm", name: "lodash", version: "4.17.20", sourceFile: "bun.lock" },
      { ecosystem: "npm", name: "@scope/pkg", version: "1.2.3", sourceFile: "bun.lock" },
    ]);
  });

  it("parses package-lock.json v3 packages map and v1 nested dependencies", () => {
    const pkgLockV3 = JSON.stringify({
      lockfileVersion: 3,
      packages: {
        "": { name: "root", version: "1.0.0" },
        "node_modules/minimist": { version: "1.2.5" },
        "node_modules/@types/node": { version: "22.0.0" },
      },
    });
    expect(parsePackageLock(pkgLockV3, "package-lock.json")).toEqual([
      { ecosystem: "npm", name: "minimist", version: "1.2.5", sourceFile: "package-lock.json" },
      { ecosystem: "npm", name: "@types/node", version: "22.0.0", sourceFile: "package-lock.json" },
    ]);

    const pkgLockV1 = JSON.stringify({
      lockfileVersion: 1,
      dependencies: {
        express: {
          version: "4.18.2",
          dependencies: {
            qs: { version: "6.11.0" },
          },
        },
      },
    });
    expect(parsePackageLock(pkgLockV1, "package-lock.json")).toEqual([
      { ecosystem: "npm", name: "express", version: "4.18.2", sourceFile: "package-lock.json" },
      { ecosystem: "npm", name: "qs", version: "6.11.0", sourceFile: "package-lock.json" },
    ]);
  });

  it("parses uv.lock [[package]] blocks without leaking sub-table fields", () => {
    const uvLock = `
version = 1

[[package]]
name = "Jinja2"
version = "3.1.2"
[[package.dependencies]]
name = "MarkupSafe"
version = "9.9.9"

[[package]]
name = 'urllib3'
version = '1.26.18'
`;
    expect(parseUvLock(uvLock, "uv.lock")).toEqual([
      { ecosystem: "PyPI", name: "Jinja2", version: "3.1.2", sourceFile: "uv.lock" },
      { ecosystem: "PyPI", name: "urllib3", version: "1.26.18", sourceFile: "uv.lock" },
    ]);
  });

  it("parses exact and hash-pinned requirements.txt entries and counts unpinned entries", () => {
    const req = [
      "# comment",
      "requests[security]==2.31.0 ; python_version >= '3.10' \\",
      "  --hash=sha256:deadbeef",
      "pyyaml>=6.0",
      "flask",
    ].join("\n");
    const parsed = parseRequirementsTxt(req, "requirements.txt");
    expect(parsed.deps).toEqual([
      { ecosystem: "PyPI", name: "requests", version: "2.31.0", sourceFile: "requirements.txt" },
    ]);
    expect(parsed.unpinnedLines).toEqual(["pyyaml>=6.0", "flask"]);
  });

  it("scopes lockfile coverage per directory and rejects corrupt lockfiles", () => {
    const dir = makeTmp();
    mkdirSync(join(dir, "sub-a"), { recursive: true });
    mkdirSync(join(dir, "sub-b"), { recursive: true });
    writeFileSync(join(dir, "sub-a", "bun.lock"), "{ NOT VALID JSON");
    writeFileSync(
      join(dir, "sub-a", "package.json"),
      JSON.stringify({ dependencies: { lodash: "^4.17.20" } }),
    );
    writeFileSync(
      join(dir, "sub-b", "package.json"),
      JSON.stringify({ dependencies: { minimist: "^1.2.0" } }),
    );

    const res = resolveSkillDependencies(
      dir,
      ["sub-a/package.json", "sub-b/package.json"],
      ["sub-a/bun.lock"],
    );
    expect(res.deps).toEqual([]);
    expect(res.unknownReasons).toHaveLength(2);
  });
});
