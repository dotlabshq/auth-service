/**
 * Single use for client assertions: a `jti` seen once is refused until the
 * assertion it came in has expired.
 *
 * In memory, per process. With more than one auth instance behind a balancer
 * each keeps its own list, so an assertion captured in transit could still be
 * used once at each other instance within its lifetime (at most 70 seconds at
 * `/service-token`); a restart forgets the list. What a replay obtains is a
 * token for the service that signed the assertion, nothing wider. A shared
 * store (the KV auth already binds) would close that; it is not done here
 * because `/service-token` must answer before anything else is up.
 */

const seen = new Map<string, number>()

/** Forget entries that have expired; cheap enough to run on every insert past a few hundred. */
function sweep(now: number): void {
  for (const [k, until] of seen) if (until <= now) seen.delete(k)
}

/**
 * True the first time `key` is offered before `until_ms`; false while it is
 * still remembered.
 */
export function firstUse(key: string, until_ms: number, now: number = Date.now()): boolean {
  const known = seen.get(key)
  if (known !== undefined && known > now) return false
  if (seen.size > 256) sweep(now)
  seen.set(key, until_ms)
  return true
}

/** Tests start each case with an empty list. */
export function resetReplay(): void {
  seen.clear()
}
