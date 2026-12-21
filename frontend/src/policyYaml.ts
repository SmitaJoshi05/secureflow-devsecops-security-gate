import type { Rules } from './security';

export function policyYaml(rules: Rules): string {
  return `warn_at: ${rules.warn_at}\nblock_at: ${rules.block_at}\nmax_age_hours: ${rules.max_age_hours}\nrequire_container: ${rules.require_container}\nrequire_sbom: ${rules.require_sbom ?? false}`;
}

// Deliberately limited to the five flat scalar policy keys, not general YAML.
export function parsePolicyYaml(source: string): Rules {
  const rows = new Map<string, string>();
  const defaults = [
    'warn_at',
    'block_at',
    'max_age_hours',
    'require_container',
    'require_sbom',
  ];
  for (const line of source.split(/\r?\n/)) {
    if (!line.trim() || line.trimStart().startsWith('#')) continue;
    const m = /^([a-z_]+):\s*(\d+|true|false)\s*(?:#.*)?$/.exec(line);
    if (!m || !defaults.includes(m[1]) || rows.has(m[1]))
      throw new Error(
        'Use unique, supported flat keys with integer or true/false values.',
      );
    rows.set(m[1], m[2]);
  }
  const integer = (key: string, min: number, max: number) => {
    const v = rows.get(key);
    if (!v || !/^\d+$/.test(v) || Number(v) < min || Number(v) > max)
      throw new Error(`${key} must be an integer from ${min} to ${max}.`);
    return Number(v);
  };
  const bool = (key: string) => {
    const v = rows.get(key) ?? 'false';
    if (!['true', 'false'].includes(v))
      throw new Error(`${key} must be true or false.`);
    return v === 'true';
  };
  const warn_at = integer('warn_at', 0, 99);
  const block_at = integer('block_at', 1, 100);
  if (warn_at >= block_at)
    throw new Error('Block threshold must exceed warning threshold.');
  return {
    warn_at,
    block_at,
    max_age_hours: integer('max_age_hours', 1, 168),
    require_container: bool('require_container'),
    require_sbom: bool('require_sbom'),
  };
}
