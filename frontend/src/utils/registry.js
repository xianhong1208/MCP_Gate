/**
 * From an entry of the MCP registry to a custom server definition (#46). Pure functions, no React dependency.
 */

/** What one argument may contain. Mirror of _SAFE_TOKEN_RE in src/marketplace/argv_policy.py (checked by the test). */
export const SAFE_VALUE = /^[A-Za-z0-9_.:=/@,+-]+$/

/** "io.github.owner/some-server" -> "some-server", cut to what a server name may be */
export function suggestedName(entry) {
  return entry.name.split('/').pop().slice(0, 64)
}

export function registryForm(entry) {
  return {
    name: suggestedName(entry),
    arguments: entry.arguments.map((a) => a.value ?? a.default ?? ''),
    env: Object.fromEntries(entry.env.map((e) => [e.name, e.default ?? ''])),
  }
}

/** The command line this form makes; an optional argument left empty is not in it, a required one shows as <flag> */
export function registryArgs(entry, form) {
  const args = [...entry.args]
  entry.arguments.forEach((a, i) => {
    const value = form.arguments[i].trim()
    if (!value && !a.required) return
    if (a.flag) args.push(a.flag)
    args.push(value || '<?>')
  })
  return args
}

/** Problems that stop a deploy: { name, arguments: Set<index>, env: Set<name> } */
export function registryProblems(entry, form) {
  const args = new Set()
  entry.arguments.forEach((a, i) => {
    const value = form.arguments[i].trim()
    if (value ? !SAFE_VALUE.test(value) : a.required) args.add(i)
  })
  return {
    name: !form.name.trim(),
    arguments: args,
    env: new Set(entry.env.filter((e) => e.required && !form.env[e.name].trim()).map((e) => e.name)),
  }
}

export function canDeploy(problems) {
  return !problems.name && !problems.arguments.size && !problems.env.size
}

/** Bodies for POST /api/byo-mcp and its /deploy */
export function registryRequests(entry, form) {
  return {
    definition: {
      name: form.name.trim(),
      command: entry.command,
      args: registryArgs(entry, form),
      container_port: 8000,
      env_schema: entry.env.map((e) => ({ name: e.name, secret: e.secret, required: e.required, help: e.help })),
      description: entry.description || null,
    },
    deploy: {
      env_vars: Object.fromEntries(Object.entries(form.env).filter(([, v]) => v.trim())),
      auto_start: true,
    },
  }
}

/** Whether a custom server already runs this package */
export function isAdded(entry, definitions) {
  return definitions.some(({ pinned: p }) => p?.package_type === entry.package_type && p.package_name === entry.package_name)
}
