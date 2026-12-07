import { execSync } from "node:child_process";

const input = process.argv[2] ?? "";
execSync(`echo ${input}`);
