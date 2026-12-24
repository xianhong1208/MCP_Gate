/**
 * What a custom server's card says about its version (#47). Pure functions, no React dependency.
 */

/**
 * 'pinned'   it has a fixed version
 * 'unpinned' it could have one: every start takes the newest release
 * 'blocked'  it cannot have one; definition.pin_blocked says why
 */
export function versionState(definition) {
  if (definition.pinned) return 'pinned'
  return definition.pin_blocked ? 'blocked' : 'unpinned'
}

/** The page of one version on npm or PyPI: where to read what changed. null for a package type we do not know. */
export function versionUrl(version) {
  const name = version.package_name.split('/').map(encodeURIComponent).join('/').replace(/^%40/, '@')
  const v = encodeURIComponent(version.version)
  if (version.package_type === 'npm') return `https://www.npmjs.com/package/${name}/v/${v}`
  if (version.package_type === 'pypi') return `https://pypi.org/project/${name}/${v}/`
  return null
}
