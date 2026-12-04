/**
 * Which service may ask `/service-token` for which audience.
 *
 *   AUTH_SERVICE_AUDIENCES=integrations-vault=mail-imap-worker,mail-smtp-worker;other=billing
 *
 * `<audience>=<client id>,…`, audiences separated by `;` or a newline. An
 * audience not listed here cannot be asked for, and a listed one only by the
 * clients named for it. Unset: no audience can be asked for.
 *
 * A malformed list stops the service at boot (`createApp`): a typo that
 * silently dropped an entry, or widened one, would be found in production.
 */
export function serviceAudiences(env: NodeJS.ProcessEnv = process.env): Map<string, Set<string>> {
  const out = new Map<string, Set<string>>()
  const bad = (why: string) => new Error(`AUTH_SERVICE_AUDIENCES: ${why}; expected <audience>=<client id>,…[;<audience>=…]`)
  for (const entry of (env['AUTH_SERVICE_AUDIENCES'] ?? '').split(/[;\n]/).map((s) => s.trim()).filter(Boolean)) {
    const [audience, ids, ...rest] = entry.split('=').map((s) => s.trim())
    if (!audience || ids === undefined || rest.length || /[\s,]/.test(audience)) throw bad('an entry is not <audience>=<client ids>')
    if (out.has(audience)) throw bad(`${audience} appears twice`)
    const clients = ids.split(',').map((s) => s.trim()).filter(Boolean)
    if (!clients.length || clients.some((id) => /\s/.test(id))) throw bad(`${audience} needs a comma-separated list of client ids`)
    out.set(audience, new Set(clients))
  }
  return out
}
