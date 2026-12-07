import { execFileSync } from "node:child_process";

const branch = process.argv[2] ?? "main";
execFileSync("git", ["status", "--branch", branch]);
