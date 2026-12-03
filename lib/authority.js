/**
 * Host and Origin arithmetic for the entry listener.
 *
 * The entry listener is reached directly by a browser, so it cannot rely on
 * the Harness's `connection` fence: that fence only protects the Harness's own
 * listener. These helpers turn "the address this listener bound" plus the
 * optional public names into a small exact-match set.
 *
 * Everything here is pure: no sockets, no configuration, no logging.
 */

/** @param {string} hostname - a bare or bracketed hostname. */
function bareHostname(hostname) {
  return hostname.replace(/^\[/u, '').replace(/\]$/u, '').toLowerCase().replace(/\.+$/u, '')
}

/** @param {string} hostname - a bare hostname, IPv4 address or IPv6 address. */
function formatHostname(hostname) {
  const bare = bareHostname(hostname)
  return bare.includes(':') ? `[${bare}]` : bare
}

/** @param {string} hostname @param {string} port */
function formatAuthority(hostname, port) {
  const host = formatHostname(hostname)
  return port === '' ? host : `${host}:${port}`
}

/**
 * Parse one `host[:port]` authority without accepting userinfo, paths,
 * queries, fragments, lists or whitespace.
 *
 * `new URL()` is used for hostname validation and IPv6 spelling; the port is
 * read from the raw text so an explicit `:80` is not silently dropped.
 *
 * @param {unknown} raw
 * @returns {{hostname: string, port: string, authority: string} | undefined}
 */
export function parseAuthority(raw) {
  if (typeof raw !== 'string') return undefined
  const value = raw.trim()
  if (value === '' || /[,\s]/u.test(value)) return undefined

  let url
  try {
    url = new URL(`http://${value}`)
  } catch {
    return undefined
  }
  if (url.username !== '' || url.password !== '') return undefined
  if (url.pathname !== '/' || url.search !== '' || url.hash !== '') return undefined

  const match = /^\[([^\]]+)\](?::(\d+))?$/u.exec(value) ?? /^([^:/]+)(?::(\d+))?$/u.exec(value)
  if (match === null) return undefined
  const hostname = bareHostname(url.hostname)
  if (hostname === '' || (hostname.includes(':') && !value.startsWith('['))) return undefined

  const port = match[2] ?? ''
  if (port !== '') {
    const number = Number(port)
    if (!Number.isInteger(number) || number < 1 || number > 65_535) return undefined
    return {
      hostname: formatHostname(hostname),
      port: String(number),
      authority: formatAuthority(hostname, String(number)),
    }
  }
  return { hostname: formatHostname(hostname), port, authority: formatAuthority(hostname, port) }
}

/** @param {string} host */
function isLoopbackHost(host) {
  const bare = bareHostname(host)
  return bare === 'localhost' || bare === '::1' || bare.startsWith('127.')
}

/** Drop a default port so `URL().host` and the allow set spell it the same way. */
function canonicalPort(port, protocol) {
  const fallback = protocol === 'https:' ? '443' : '80'
  return port === fallback ? '' : port
}

/**
 * Build the exact Host authorities this listener answers to.
 *
 * @param {{host: string, port: number | string, publicHosts?: string[], protocol?: string}} input
 * @returns {Set<string>}
 */
export function buildAllowedHosts({ host, port, publicHosts = [], protocol = 'http:' }) {
  const allowed = new Set()
  const boundPort = String(port)
  const add = (hostname, candidatePort) => {
    const authority = formatAuthority(hostname, canonicalPort(candidatePort, protocol))
    if (authority !== '') allowed.add(authority)
  }

  if (typeof host === 'string' && host !== '') {
    add(host, boundPort)
    if (isLoopbackHost(host)) {
      // A loopback bind is reachable as localhost, 127.0.0.1 and ::1 depending
      // on how the client resolved it.
      add('localhost', boundPort)
      add('127.0.0.1', boundPort)
      add('::1', boundPort)
    }
  }

  for (const entry of Array.isArray(publicHosts) ? publicHosts : []) {
    const parsed = parseAuthority(entry)
    if (parsed === undefined) continue
    if (parsed.port === '') {
      // A public name without a port is also useful behind a reverse proxy
      // listening on the scheme's default port (Host/Origin carry no port).
      add(parsed.hostname, boundPort)
      add(parsed.hostname, '')
    } else {
      add(parsed.hostname, parsed.port)
    }
  }
  return allowed
}

/**
 * Match a Host header against the allow set, treating an explicit default port
 * (`example.com:80` on HTTP) the same as its omission.
 *
 * @param {string | undefined} host
 * @param {Set<string>} allowedHosts
 * @param {string} [protocol]
 */
export function isAllowedHost(host, allowedHosts, protocol = 'http:') {
  const parsed = parseAuthority(host)
  if (parsed === undefined) return false
  const defaultPort = protocol === 'https:' ? '443' : '80'
  const authority = parsed.port === defaultPort ? parsed.hostname : parsed.authority
  return allowedHosts.has(authority)
}

/**
 * An absent Origin means a non-browser client (curl, tests); a present Origin
 * must name this listener exactly. `Origin: null` is never accepted.
 *
 * @param {string | undefined} origin
 * @param {Set<string>} allowedHosts
 * @param {string} [protocol]
 */
export function isAllowedOrigin(origin, allowedHosts, protocol = 'http:') {
  if (origin === undefined || origin === '') return true
  if (origin === 'null') return false
  let url
  try {
    url = new URL(origin)
  } catch {
    return false
  }
  if (url.protocol !== protocol) return false
  if (url.username !== '' || url.password !== '') return false
  if (url.pathname !== '/' || url.search !== '' || url.hash !== '') return false
  return allowedHosts.has(url.host)
}
