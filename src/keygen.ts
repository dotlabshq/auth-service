/**
 * Print a fresh EC P-256 key pair.
 *
 *   pnpm --filter @dotlabshq/auth-service keygen                     the realm's signing key
 *   pnpm --filter @dotlabshq/auth-service keygen service <client id>  a service's key (method B, ADR 0013)
 *
 * Writes to stdout and never to a file: a private key that lands on disk gets
 * committed, backed up and copied. Paste the value straight into the secret
 * store. The base64 form is there because environment variables, Kubernetes
 * Secrets and CI variables all mangle the newlines a PEM needs.
 */
import { exportPKCS8, exportSPKI, generateKeyPair } from 'jose'
import { loadSigningKey } from '@baseworks/auth/identity'

const { privateKey, publicKey } = await generateKeyPair('ES256', { extractable: true })
const pkcs8 = await exportPKCS8(privateKey)
const spki = await exportSPKI(publicKey)
const { kid } = await loadSigningKey(pkcs8)

const b64 = (s: string) => Buffer.from(s).toString('base64')

const [mode, clientId] = process.argv.slice(2)

if (mode === 'service') {
  if (!clientId || !/^[A-Za-z0-9._-]+$/.test(clientId)) {
    console.error('usage: keygen service <client id>   (letters, digits, . _ -)')
    process.exit(2)
  }
  console.log(`# key id (derived, RFC 7638 thumbprint): ${kid}`)
  console.log('#')
  console.log(`# the service ${clientId} — keep secret; with its client id variable as today:`)
  console.log(`SERVICE_PRIVATE_KEY=${b64(pkcs8)}`)
  console.log('#')
  console.log('# auth-service — public, an entry of AUTH_SERVICE_KEYS (entries separated by ;).')
  console.log('# While replacing a key, list the old and the new one: <client id>=<old>,<new>')
  console.log(`AUTH_SERVICE_KEYS=${clientId}=${b64(spki)}`)
} else if (mode === undefined) {
  console.log(`# key id (derived, RFC 7638 thumbprint): ${kid}`)
  console.log('#')
  console.log('# auth-service — keep secret, set once:')
  console.log(`AUTH_SIGNING_KEY=${b64(pkcs8)}`)
  console.log('#')
  console.log('# public half — publish as a retired key during the NEXT rotation:')
  console.log(`AUTH_RETIRED_PUBLIC_KEYS=${b64(spki)}`)
  console.log('#')
  console.log('# Verifiers need no key material: they read /.well-known/jwks.json.')
} else {
  console.error('usage: keygen | keygen service <client id>')
  process.exit(2)
}
