import { describe, it, expect } from 'vitest'
import { missingWebhookVerificationRule } from '../../src/rules/missing-webhook-verification.js'
import { makeFile, makeProject } from '../helpers.js'

const project = makeProject()

describe('missing-webhook-verification rule', () => {
  it('detects webhook route without verification', () => {
    const file = makeFile(`export async function POST(req) {
  const body = await req.json()
  await processEvent(body)
  return Response.json({ ok: true })
}`, { relativePath: 'app/api/webhook/route.ts' })
    const findings = missingWebhookVerificationRule.check(file, project)
    expect(findings).toHaveLength(1)
    expect(findings[0].severity).toBe('critical')
  })

  it('allows webhook with constructEvent (Stripe)', () => {
    const file = makeFile(`export async function POST(req) {
  const event = stripe.webhooks.constructEvent(body, sig, secret)
  await processEvent(event)
}`, { relativePath: 'app/api/webhook/route.ts' })
    const findings = missingWebhookVerificationRule.check(file, project)
    expect(findings).toHaveLength(0)
  })

  // Each provider's own documented handler
  it.each([
    ['Clerk', "import { verifyWebhook } from '@clerk/nextjs/webhooks'", 'const event = await verifyWebhook(req)'],
    ['OpenAI', '', 'const event = await client.webhooks.unwrap(await req.text(), req.headers)'],
    ['Paddle', '', 'const event = await paddle.webhooks.unmarshal(body, secret, signature)'],
    ['Polar', "import { validateEvent } from '@polar-sh/sdk/webhooks'", 'const event = validateEvent(body, headers, secret)'],
  ])('allows a webhook that %s verifies', (_, imports, verify) => {
    const file = makeFile(`${imports}\nexport async function POST(req) {\n  ${verify}\n  await processEvent(event)\n}`, { relativePath: 'app/api/webhooks/route.ts' })
    expect(missingWebhookVerificationRule.check(file, project)).toEqual([])
  })

  it('allows a route in QStash\'s wrapper', () => {
    const file = makeFile("import { verifySignatureAppRouter } from '@upstash/qstash/nextjs'\nexport const POST = verifySignatureAppRouter(async (req) => { await run(await req.json()) })", { relativePath: 'app/api/webhooks/qstash/route.ts' })
    expect(missingWebhookVerificationRule.check(file, project)).toEqual([])
  })

  it('allows webhook with svix verification', () => {
    const file = makeFile(`export async function POST(req) {
  const svix = new Webhook(secret)
  const event = svix.verify(body, headers)
}`, { relativePath: 'app/api/webhook/route.ts' })
    const findings = missingWebhookVerificationRule.check(file, project)
    expect(findings).toHaveLength(0)
  })

  it('allows webhook with HMAC verification', () => {
    const file = makeFile(`export async function POST(req) {
  const hmac = crypto.createHmac('sha256', secret)
  if (!crypto.timingSafeEqual(expected, actual)) throw new Error()
}`, { relativePath: 'app/api/webhook/route.ts' })
    const findings = missingWebhookVerificationRule.check(file, project)
    expect(findings).toHaveLength(0)
  })

  it('ignores non-webhook routes', () => {
    const file = makeFile(`export async function POST(req) {
  const body = await req.json()
}`, { relativePath: 'app/api/users/route.ts' })
    const findings = missingWebhookVerificationRule.check(file, project)
    expect(findings).toHaveLength(0)
  })

  it('ignores non-API routes', () => {
    const file = makeFile(`export async function POST(req) {}`, { relativePath: 'lib/webhook.ts' })
    const findings = missingWebhookVerificationRule.check(file, project)
    expect(findings).toHaveLength(0)
  })

  it("leaves a library's handler, and a route for the user's own webhook settings", () => {
    const count = (code: string) => missingWebhookVerificationRule.check(makeFile(code, { relativePath: 'app/api/webhooks/route.ts' }), makeProject()).length
    expect(count("import { createNextWebhookHandler } from '@pay/sdk'\nexport const POST = createNextWebhookHandler({ secret, handlers })")).toBe(0)
    expect(count('export async function POST(req) { const session = await auth(); if (!session) return deny(); await db.hook.create({ data: await req.json() }) }')).toBe(0)
    expect(count('export async function POST(req) { const event = await req.json(); await handle(event) }')).toBe(1)
  })

  it("isn't cleared by a comment that says to verify it", () => {
    const code = '// TODO: verify the stripe-signature header\nexport async function POST(req) { const event = await req.json(); await handle(event) }'
    expect(missingWebhookVerificationRule.check(makeFile(code, { relativePath: 'app/api/webhooks/stripe/route.ts' }), makeProject())).toHaveLength(1)
  })

  it('reads the webhooks of an Express, Hono or Fastify app', () => {
    const check = (route: string) => missingWebhookVerificationRule.check(makeFile(`import express from 'express'\nconst app = express()\n${route}`, { relativePath: 'src/server.ts' }), makeProject()).map(f => [f.line, f.severity])
    expect(check("app.post('/api/webhooks/stripe', async (req, res) => { await handle(req.body); res.end() })")).toEqual([[3, 'critical']])
    expect(check("app.post('/webhook', express.raw(), (req, res) => { const event = stripe.webhooks.constructEvent(req.body, sig, secret) })")).toEqual([])
    expect(check("app.post('/webhook', webhooks.stripe)")).toEqual([])
    expect(check("app.post('/orders', async (req, res) => { await db.orders.insert(req.body) })")).toEqual([])
  })
})
