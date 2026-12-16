/**
 * Self-test for the token unwrap, runnable without DSH:
 *   node selftest.mjs
 * It reads the local DevEco Code store and prints metadata only — never the token.
 */
import { readExpiry, readDevecoToken, resolveConfig, findDevecoRoot, findMagpieBin } from './index.js'

const { devecoRoot, magpieBin, providerId } = resolveConfig()
console.log('devecoRoot :', devecoRoot)
console.log('magpieBin  :', magpieBin)
console.log('providerId :', providerId)

// Probe results decide whether a fresh install works before anyone reads the
// token, so report them first, and say plainly when neither route found one.
const probedRoot = findDevecoRoot('')
const probedBin = findMagpieBin('')
console.log('\nprobe — DEVECO_HOME:', process.env.DEVECO_HOME ?? '(unset)')
console.log('probe — devecoRoot :', probedRoot)
console.log('probe — magpieBin  :', probedBin)
console.log('probe — override   :', process.env.DEVECO_HOME ? 'DEVECO_HOME wins over the probe' : 'none')

try {
  const { token, expiresAt, source } = await readDevecoToken(devecoRoot)
  const now = Date.now()
  console.log('source     :', source)
  console.log('length     :', token.length)
  console.log('tail       :', `…${token.slice(-4)}`)
  console.log('expiresAt  :', expiresAt === undefined ? 'unknown' : new Date(expiresAt).toISOString())
  if (expiresAt !== undefined) {
    const minutes = Math.round((expiresAt - now) / 60_000)
    console.log('minutesLeft:', minutes, minutes < 5 ? '(stale — run the deveco CLI)' : '')
  }
  console.log('\nOK: token unwrapped')
} catch (error) {
  console.error('\nFAIL:', error?.message ?? error)
  const fallback = await readExpiry(devecoRoot)
  if (fallback !== undefined) console.error('expiry from auth.json:', new Date(fallback).toISOString())
  process.exitCode = 1
}
