import { execSync } from "node:child_process";

function buildCmd(input: string): string {
  return `echo ${input}`;
}

const target = process.argv[2] ?? "";
execSync(buildCmd(target));
