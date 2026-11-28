// Reads GATEHOUSE_* settings and still honours their old AGENT_VAULT_* names.
// A set new name wins, even when empty; an old-only name is logged once.
const NEW_PREFIX = "GATEHOUSE_";
const OLD_PREFIX = "AGENT_VAULT_";
const warned = new Set<string>();

/** Value of `name` (a GATEHOUSE_ name), falling back to its AGENT_VAULT_ twin; falls back only when the new name is unset. */
export function getEnv(name: string): string | undefined {
  const value = process.env[name];
  if (value !== undefined) return value;
  if (!name.startsWith(NEW_PREFIX)) return undefined;
  const oldName = OLD_PREFIX + name.slice(NEW_PREFIX.length);
  const old = process.env[oldName];
  if (old === undefined) return undefined;
  if (!warned.has(oldName)) {
    warned.add(oldName);
    console.warn(`${oldName} is the old name of ${name}; it still works, but set ${name}.`);
  }
  return old;
}
