import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import { buildAllowedHosts, isAllowedHost, isAllowedOrigin, parseAuthority } from '../lib/authority.js'

describe('authority parsing', () => {
  it('canonicalizes case, trailing dots and IPv6 spelling', () => {
    assert.deepEqual(parseAuthority('Example.COM.:3080'), {
      hostname: 'example.com',
      port: '3080',
      authority: 'example.com:3080',
    })
    assert.deepEqual(parseAuthority('[::1]:3080'), {
      hostname: '[::1]',
      port: '3080',
      authority: '[::1]:3080',
    })
    assert.equal(parseAuthority('localhost').authority, 'localhost')
  })

  it('rejects userinfo, paths, lists, whitespace and malformed ports', () => {
    for (const value of [
      undefined,
      '',
      'user@host',
      'host/path',
      'host?query',
      'host#fragment',
      'a,b',
      'host name',
      'example.com:',
      'example.com:0',
      'example.com:65536',
      '[fe80::1%eth0]',
    ]) {
      assert.equal(parseAuthority(value), undefined, String(value))
    }
  })
})

describe('allowed hosts', () => {
  it('adds loopback aliases only for a loopback bind', () => {
    const loopback = buildAllowedHosts({ host: '127.0.0.1', port: 3080 })
    assert.ok(loopback.has('127.0.0.1:3080'))
    assert.ok(loopback.has('localhost:3080'))
    assert.ok(loopback.has('[::1]:3080'))

    const lan = buildAllowedHosts({ host: '192.168.1.5', port: 3080 })
    assert.ok(lan.has('192.168.1.5:3080'))
    assert.ok(!lan.has('localhost:3080'))
  })

  it('adds public names, appending the listener port when omitted', () => {
    const allowed = buildAllowedHosts({
      host: '192.168.1.5',
      port: 3080,
      publicHosts: ['phone.example.ts.net', 'nas.example:8443'],
    })
    assert.ok(allowed.has('phone.example.ts.net:3080'))
    assert.ok(allowed.has('phone.example.ts.net'), 'a reverse proxy on the default port forwards a bare Host')
    assert.ok(allowed.has('nas.example:8443'))
    assert.ok(!allowed.has('evil.example:3080'))
  })

  it('treats an explicit default port as omitted', () => {
    const allowed = buildAllowedHosts({ host: '127.0.0.1', port: 80 })
    assert.equal(isAllowedHost('127.0.0.1:80', allowed), true)
    assert.equal(isAllowedHost('127.0.0.1:080', allowed), true)
    assert.equal(isAllowedHost('127.0.0.1', allowed), true)
    assert.equal(isAllowedHost('127.0.0.1:81', allowed), false)
  })

  it('matches Origin exactly', () => {
    const allowed = buildAllowedHosts({ host: '127.0.0.1', port: 3080 })
    assert.equal(isAllowedOrigin('http://127.0.0.1:3080', allowed), true)
    assert.equal(isAllowedOrigin('http://127.0.0.1:3080/path', allowed), false)
    assert.equal(isAllowedOrigin('http://localhost:3080', allowed), true)
    assert.equal(isAllowedOrigin('http://evil.example:3080', allowed), false)
    assert.equal(isAllowedOrigin('http://127.0.0.1:3081', allowed), false)
    assert.equal(isAllowedOrigin('https://127.0.0.1:3080', allowed), false)
    assert.equal(isAllowedOrigin('null', allowed), false)
    assert.equal(isAllowedOrigin(undefined, allowed), true)
  })
})
