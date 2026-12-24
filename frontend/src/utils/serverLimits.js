/**
 * The limits form of a managed server (#49). Pure functions, no React dependency.
 */

/** What a server gets when nobody changed it. Mirror of DEFAULTS in src/orchestrator/limits.py (checked by the test). */
export const DEFAULT_LIMITS = { memory_mb: 2048, cpus: 1, pids: 512 }

/** Mirror of ServerLimits in src/api/schemas.py (checked by the test) */
export const LIMIT_RANGES = { memory_mb: [64, 1048576], cpus: [0.1, 1024], pids: [32, 1000000] }

export function limitsForm(limits) {
  return Object.fromEntries(Object.keys(DEFAULT_LIMITS).map((k) => [k, String(limits[k])]))
}

/** { body } when the form can be sent, else { invalid: [field, ...] } */
export function limitsBody(form) {
  const body = {}
  const invalid = []
  for (const [field, [min, max]] of Object.entries(LIMIT_RANGES)) {
    const text = form[field].trim()
    const shape = field === 'cpus' ? /^\d+(\.\d+)?$/ : /^\d+$/
    const n = Number(text)
    if (shape.test(text) && n >= min && n <= max) body[field] = n
    else invalid.push(field)
  }
  return invalid.length ? { invalid } : { body }
}
