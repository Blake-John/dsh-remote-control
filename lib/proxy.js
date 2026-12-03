/**
 * The HTTP half of the reverse proxy: rewrite the few headers the Harness
 * trust fence inspects, attach the credential this process holds on the
 * phone's behalf, and stream both directions. Document and boot-combo bodies
 * are the only ones buffered, because they are the only ones rewritten.
 */

import http from 'node:http'
import https from 'node:https'
import { Transform } from 'node:stream'

/** Headers that describe one hop and must not be forwarded. */
const HOP_BY_HOP = new Set([
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
])

/**
 * Request headers for the upstream hop.
 * @param {Record<string, string | string[] | undefined>} incoming - client headers.
 * @param {{authority: string, origin: string}} target - upstream authority and origin.
 * @param {string} cookie - the held Harness credential.
 * @param {string} [url] - the client request target, used to keep combo
 * scripts uncompressed for the module filter.
 * @returns {Record<string, string | string[]>}
 */
export function rewriteRequestHeaders(incoming, target, cookie, url = '') {
  const out = {}
  for (const [name, value] of Object.entries(incoming)) {
    const key = name.toLowerCase()
    if (value === undefined) continue
    if (HOP_BY_HOP.has(key)) continue
    if (key === 'cookie' || key === 'host' || key === 'origin' || key === 'referer') continue
    out[key] = value
  }
  // The Harness fence admits loopback and compares an attached Origin against
  // the Host it sees, so both must speak the upstream authority.
  out.host = target.authority
  out.cookie = cookie
  // Documents and combo scripts must reach the filters as plain text. Asking
  // the Harness for identity encoding costs one uncompressed body, but keeps
  // the rewriting below independent of gzip/br availability.
  const accept = typeof incoming.accept === 'string' ? incoming.accept : ''
  if (incoming['sec-fetch-dest'] === 'document' || /text\/html/iu.test(accept) || url.startsWith('/plugins/??')) {
    out['accept-encoding'] = 'identity'
  }
  if (typeof incoming.origin === 'string') out.origin = target.origin.replace(/\/$/u, '')
  if (typeof incoming.referer === 'string') {
    try {
      const referer = new URL(incoming.referer)
      out.referer = `${target.origin.replace(/\/$/u, '')}${referer.pathname}${referer.search}`
    } catch {
      // A malformed Referer carries no useful path; drop it.
    }
  }
  return out
}

const BOOT_ASSIGNMENT = /<script>(?:globalThis|window)\["__DSH_BOOT__"\] = (\{[\s\S]*?\})<\/script>/u

/** Escape a string for use inside a regular expression. */
function escapeRegExp(value) {
  return value.replace(/[.*+?^${}()|[\]\\]/gu, '\\$&')
}

/** Escape a URL the way the index-injection renderer does. */
function escapeAttribute(value) {
  return value
    .replaceAll('&', '&amp;')
    .replaceAll('"', '&quot;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
}

/**
 * Remove selected client packages from the boot graph before the shell reads
 * it. The Harness composes one graph for every Peer; the remote entry is the
 * only place that needs a narrower set, so it rewrites the served HTML instead
 * of changing the Host-wide graph.
 *
 * A removed package is also removed from every batch descriptor and from the
 * `inject`/`external` edges of the rows that remain. A batch left with no
 * entries gets its preload/script tag removed too, so an omitted package that
 * happened to be alone in a batch is not downloaded at all.
 *
 * @param {string} html - served index.html.
 * @param {readonly string[]} omittedIds - client package ids to omit.
 * @returns {string} rewritten HTML, or the original when nothing matched.
 */
export function filterBootGraph(html, omittedIds) {
  const omitted = new Set(omittedIds)
  if (omitted.size === 0) return html
  const match = BOOT_ASSIGNMENT.exec(html)
  if (match === null) return html
  let graph
  try {
    graph = JSON.parse(match[1])
  } catch {
    return html
  }
  if (graph === null || typeof graph !== 'object' || !Array.isArray(graph.entries)) return html
  const present = graph.entries.some(entry => omitted.has(entry?.id))
  if (!present) return html

  graph.entries = graph.entries.filter(entry => !omitted.has(entry?.id))
  for (const entry of graph.entries) {
    if (Array.isArray(entry.inject)) entry.inject = entry.inject.filter(id => !omitted.has(id))
    if (Array.isArray(entry.external)) entry.external = entry.external.filter(id => !omitted.has(id))
  }
  const droppedBatches = []
  if (Array.isArray(graph.batches)) {
    for (const batch of graph.batches) {
      if (!Array.isArray(batch.entries)) continue
      batch.entries = batch.entries.filter(id => !omitted.has(id))
    }
    graph.batches = graph.batches.filter((batch) => {
      if (Array.isArray(batch.entries) && batch.entries.length > 0) return true
      droppedBatches.push(batch.url)
      return false
    })
  }

  const serialized = JSON.stringify(graph).replaceAll('<', '\\u003c')
  let out = `${html.slice(0, match.index)}<script>globalThis["__DSH_BOOT__"] = ${serialized}</script>${html.slice(match.index + match[0].length)}`
  for (const url of droppedBatches) {
    if (typeof url !== 'string') continue
    const attribute = escapeRegExp(escapeAttribute(url))
    out = out.replace(new RegExp(`<script src="${attribute}"></script>`, 'gu'), '')
    out = out.replace(new RegExp(`<link rel="preload" as="script" href="${attribute}">`, 'gu'), '')
  }
  return out
}

/**
 * Remove selected package registrations from a concatenated client combo.
 * `buildComboScript` joins one bundle per package with `;\n`, and every bundle
 * starts with `window.__ModuleLoader__.load({... id: '<package>' ...})`.
 * Splitting at those markers preserves every other byte and drops the omitted
 * registration together with its embedded assets.
 *
 * @param {string} source - concatenated client combo script.
 * @param {readonly string[]} omittedIds - client package ids to omit.
 * @returns {string} the combo without those registrations, or the original.
 */
export function filterComboScript(source, omittedIds) {
  const omitted = new Set(omittedIds)
  if (omitted.size === 0) return source
  const registration = /window\.__ModuleLoader__\.load\(\{\s*id:\s*(['"`])([^'"`\r\n]+)\1/gu
  const starts = []
  let match
  while ((match = registration.exec(source)) !== null) starts.push({ at: match.index, id: match[2] })
  if (starts.length === 0 || !starts.some(item => omitted.has(item.id))) return source

  let out = starts[0].at > 0 ? source.slice(0, starts[0].at) : ''
  for (let index = 0; index < starts.length; index += 1) {
    if (omitted.has(starts[index].id)) continue
    out += source.slice(starts[index].at, starts[index + 1]?.at ?? source.length)
  }
  return out
}

/** Whether a response is an HTML document worth filtering. */
function isHtml(headers) {
  const value = headers['content-type']
  const type = Array.isArray(value) ? value[0] : value
  return typeof type === 'string' && /^text\/html\b/iu.test(type)
}

/** Whether a response is a JavaScript combo worth filtering. */
function isJavaScript(headers) {
  const value = headers['content-type']
  const type = Array.isArray(value) ? value[0] : value
  return typeof type === 'string' && /^text\/javascript\b/iu.test(type)
}

/**
 * Buffer a body, apply one filter once, then flush. Oversized or unexpectedly
 * streamed bodies pass through unchanged after the cap so the proxy never
 * buffers without a bound.
 */
class BodyTransform extends Transform {
  constructor(filter, limit) {
    super()
    this.filter = filter
    this.limit = limit
    this.chunks = []
    this.size = 0
    this.passthrough = false
  }

  _transform(chunk, encoding, callback) {
    if (this.passthrough) {
      this.push(chunk)
      callback()
      return
    }
    this.size += chunk.length
    if (this.size > this.limit) {
      this.passthrough = true
      for (const buffered of this.chunks) this.push(buffered)
      this.chunks = []
      this.push(chunk)
      callback()
      return
    }
    this.chunks.push(chunk)
    callback()
  }

  _flush(callback) {
    if (!this.passthrough) {
      const body = Buffer.concat(this.chunks).toString('utf8')
      let filtered = body
      try {
        filtered = this.filter(body)
      } catch {
        // Filtering is best-effort; a malformed document must still load.
      }
      this.push(filtered)
    }
    callback()
  }
}

/**
 * Response headers for the client, with the credential and hop headers removed
 * and any absolute `Location` brought back to the client's authority.
 * @param {http.IncomingHttpHeaders} incoming - upstream headers.
 * @param {string | undefined} clientAuthority - the Host the phone used.
 * @param {{authority: string}} target - upstream authority.
 * @returns {Record<string, string | string[]>}
 */
export function rewriteResponseHeaders(incoming, clientAuthority, target) {
  const out = {}
  for (const [name, value] of Object.entries(incoming)) {
    const key = name.toLowerCase()
    if (value === undefined) continue
    if (HOP_BY_HOP.has(key)) continue
    // The phone must never hold the Harness credential; keeping it out is what
    // makes per-device revocation real.
    if (key === 'set-cookie') continue
    if (key === 'location' && typeof value === 'string' && clientAuthority !== undefined) {
      out.location = value.replace(target.authority, clientAuthority)
      continue
    }
    out[key] = value
  }
  return out
}

/**
 * Stream one client request to the Harness listener and its answer back.
 */
export class Proxy {
  /**
   * @param {{ facts: () => {protocol: string, hostname: string, port: number, authority: string, origin: string}, credential: object, logger: object, timeoutMs?: number }} options - dependencies.
   */
  constructor({ facts, credential, logger, timeoutMs = 0, omitClientPlugins = [] }) {
    this.facts = facts
    this.credential = credential
    this.logger = logger
    this.timeoutMs = timeoutMs
    this.omitClientPlugins = omitClientPlugins
    this.htmlLimit = 2 * 1024 * 1024
    this.scriptLimit = 32 * 1024 * 1024
  }

  /**
   * Answer one request.
   * @param {import('node:http').IncomingMessage} request - client request.
   * @param {import('node:http').ServerResponse} response - client response.
   */
  async handle(request, response) {
    let cookie
    try {
      cookie = await this.credential.ensure()
    } catch (error) {
      this.fail(response, 502, 'The Harness credential is unavailable.', error)
      return
    }
    this.forward(request, response, cookie, true)
  }

  /** Perform the upstream hop, optionally retrying once with a fresh credential. */
  forward(request, response, cookie, mayRetry) {
    let target
    try {
      target = this.facts()
    } catch (error) {
      this.fail(response, 502, 'The Harness listener address is not usable.', error)
      return
    }
    const transport = target.protocol === 'https:' ? https : http
    const clientAuthority = typeof request.headers.host === 'string' ? request.headers.host : undefined
    const headers = rewriteRequestHeaders(request.headers, target, cookie, request.url ?? '')

    const upstreamRequest = transport.request({
      protocol: target.protocol,
      hostname: target.hostname,
      port: target.port,
      method: request.method ?? 'GET',
      path: request.url ?? '/',
      headers,
      ...target.protocol === 'https:' ? { rejectUnauthorized: false, servername: undefined } : {},
    }, (upstreamResponse) => {
      // A stored credential can be invalidated by a listener restart; re-acquire
      // once, but only for a bodyless request we can replay.
      if (upstreamResponse.statusCode === 401 && mayRetry && (request.method === 'GET' || request.method === 'HEAD')) {
        upstreamResponse.resume()
        this.credential.refresh(cookie).then((ok) => {
          if (!ok) {
            this.fail(response, 502, 'The Harness rejected the stored credential.')
            return
          }
          this.forward(request, response, this.credential.cookie, false)
        }).catch(() => this.fail(response, 502, 'The Harness rejected the stored credential.'))
        return
      }

      const encoded = upstreamResponse.headers['content-encoding']
      const plain = encoded === undefined || encoded === 'identity'
      const filterHtml = plain && this.omitClientPlugins.length > 0 && isHtml(upstreamResponse.headers)
      const filterScript = plain
        && this.omitClientPlugins.length > 0
        && isJavaScript(upstreamResponse.headers)
        && /\/plugins\/\?\?/u.test(request.url ?? '')
        && this.omitClientPlugins.some(id => (request.url ?? '').includes(id))
      const declaredLength = Number(upstreamResponse.headers['content-length'])
      const limit = filterHtml ? this.htmlLimit : this.scriptLimit
      const applyFilter = (filterHtml || filterScript)
        && (!Number.isFinite(declaredLength) || declaredLength <= limit)
      const headers = rewriteResponseHeaders(upstreamResponse.headers, clientAuthority, target)
      if (applyFilter) {
        // The filtered body has a different length and entity tag.
        delete headers['content-length']
        delete headers.etag
        delete headers['content-md5']
      }
      try {
        response.writeHead(upstreamResponse.statusCode ?? 502, headers)
        response.flushHeaders?.()
      } catch {
        upstreamResponse.destroy()
        return
      }
      if (applyFilter) {
        const transform = new BodyTransform(
          body => filterHtml
            ? filterBootGraph(body, this.omitClientPlugins)
            : filterComboScript(body, this.omitClientPlugins),
          limit,
        )
        upstreamResponse.pipe(transform).pipe(response)
        transform.on('error', () => response.destroy())
      } else {
        upstreamResponse.pipe(response)
      }
      upstreamResponse.on('error', () => response.destroy())
    })

    if (this.timeoutMs > 0) {
      upstreamRequest.setTimeout(this.timeoutMs, () => upstreamRequest.destroy(new Error('upstream timed out')))
    }
    upstreamRequest.on('error', (error) => this.fail(response, 502, 'The Harness did not answer.', error))
    request.on('aborted', () => upstreamRequest.destroy())
    response.on('close', () => {
      if (!response.writableEnded) upstreamRequest.destroy()
    })
    request.pipe(upstreamRequest)
  }

  /** Answer a request the proxy could not complete. */
  fail(response, status, message, error) {
    if (response.headersSent) {
      response.destroy()
      return
    }
    if (error !== undefined) {
      this.logger.warn(`dsh-remote-control: proxy failure: ${error instanceof Error ? error.message : String(error)}`)
    }
    response.writeHead(status, { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' })
    response.end(`${message}\n`)
  }
}
