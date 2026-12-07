const modName = process.argv[2] ?? "./default.ts";
export async function run() {
  return await import(modName);
}
