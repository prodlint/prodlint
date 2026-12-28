import type { Rule, Finding, FileContext, ProjectContext, Severity } from '../types.js'
import type { Node, Program } from '@babel/types'
import { blankOut, isApiRoute, isLineSuppressed, isScriptFile, isTestFile } from '../utils/patterns.js'
import { blankNodes, unwrapExpression } from '../utils/ast.js'
import { asksOf } from '../utils/auth-calls.js'
import type { Answer } from '../utils/auth-calls.js'
import { DEVELOPMENT_ONLY, mayServe, serverRoutesOf } from '../utils/server-routes.js'
import { calledName, readValues } from '../utils/values.js'

const WEBHOOK_PATH = /webhook/i

const VERIFICATION_PATTERNS = [
  /constructEvent\s*\(/,           // Stripe
  /webhooks\.verify\s*\(/,         // Clerk, GitHub
  /verify\s*\(/,                   // Generic
  /verifySignature\w{0,20}\s*\(/,   // Generic, QStash's verifySignatureAppRouter
  /\bverifyWebhook\w{0,20}\s*\(/,   // Clerk
  /webhooks\.un(?:wrap|marshal)\s*\(/, // OpenAI, Mux, Dodo, Paddle
  /\bvalidateEvent\s*\(/,          // Polar
  /validateWebhook\s*\(/,          // Generic
  /svix.*verify/i,                 // Svix (used by Clerk, Resend)
  /crypto\.timingSafeEqual\s*\(/,  // Manual HMAC comparison
  /hmac/i,                         // HMAC verification
  /x-hub-signature/i,              // GitHub webhooks
  /stripe-signature/i,             // Stripe signature header
  /svix-signature/i,               // Svix signature header
  /webhook-secret/i,
]

const MORE_PATTERNS = { patterns: VERIFICATION_PATTERNS, followed: true }
// Middleware that checks it, by its name: line.middleware(config), twilio.webhook(), verifyShopifyWebhook
const VERIFIES = /verif|signature|webhook|hmac|validat|\.middleware\s*\(/i

/** Whether a Next.js route's POST is what a package makes: export const POST = Webhooks({ webhookSecret, … }) */
function isLibraryHandler(program: Program): boolean {
  const values = readValues(program)
  return program.body.some((st) => {
    const made = st.type === 'ExportDefaultDeclaration' ? st.declaration
      : st.type === 'ExportNamedDeclaration' && st.declaration?.type === 'VariableDeclaration'
        ? st.declaration.declarations.find(d => (d.id.type === 'Identifier' && d.id.name === 'POST') ||
          (d.id.type === 'ObjectPattern' && d.id.properties.some(p => p.type === 'ObjectProperty' && p.value.type === 'Identifier' && p.value.name === 'POST')))?.init : null
    let node = made ? unwrapExpression(made) : null
    // secret ? createWebhookHandler({ secret }) : notConfigured
    if (node?.type === 'ConditionalExpression') node = [node.consequent, node.alternate].map(unwrapExpression).find(n => n.type === 'CallExpression') ?? node
    // createNextWebhookHandler({ secret })(handler)
    while (node?.type === 'CallExpression' && unwrapExpression(node.callee).type === 'CallExpression') node = unwrapExpression(node.callee)
    if (node?.type !== 'CallExpression' || !/webhook/i.test(calledName(node))) return false
    const source = values.importedAs(node.callee)?.source
    return source !== undefined && !/^(?:\.|[@~]\/|#)/.test(source)
  })
}

/** The handler of a Next.js route's POST, or the whole file where it can't be told */
function postOf(program: Program): Node {
  for (const st of program.body) {
    if (st.type === 'ExportDefaultDeclaration') return st
    if (st.type !== 'ExportNamedDeclaration') continue
    const { declaration } = st
    if (declaration?.type === 'FunctionDeclaration' && declaration.id?.name === 'POST') return declaration
    if (declaration?.type === 'VariableDeclaration' && declaration.declarations.some(d => d.id.type === 'Identifier' && d.id.name === 'POST')) return declaration
  }
  return program
}

export const missingWebhookVerificationRule: Rule = {
  id: 'missing-webhook-verification',
  name: 'Missing Webhook Verification',
  description: 'Detects webhook endpoints without signature verification — anyone can send fake events',
  category: 'security',
  severity: 'critical',
  fileExtensions: ['ts', 'tsx', 'js', 'jsx', 'mjs', 'cjs'],

  check(file: FileContext, project: ProjectContext): Finding[] {
    if (isTestFile(file.relativePath)) return []

    // The route's line: a Next.js file under webhooks/, or a route of a server with it in its path
    let handlerLine = 0
    let answer: Answer = 'no'
    const modules = project.servers?.modules
    // A handler that asks for a secret or a session isn't open to whoever finds it, and one of the
    // user's own webhook settings is called by whoever signs in
    const ask = (of: FileContext, code: Node) => asksOf(of, modules, MORE_PATTERNS)(code)

    if (isApiRoute(file.relativePath) && WEBHOOK_PATH.test(file.relativePath)) {
      handlerLine = file.lines.findIndex(line => /export\s+(async\s+)?function\s+POST\b/.test(line)) + 1 || 1
      // A comment that says to verify it is no check
      const source = file.ast ? blankNodes(file.content, file.ast.comments ?? []) : blankOut(file.content, false)
      if (VERIFICATION_PATTERNS.some(p => p.test(source))) return []
      if (file.ast) {
        try {
          if (isLibraryHandler(file.ast.program)) return []
          answer = ask(file, postOf(file.ast.program))
        } catch {
          // Nested too deep to walk
        }
      }
    } else if (file.ast && WEBHOOK_PATH.test(file.content + file.relativePath) && !isScriptFile(file.relativePath) && mayServe(file.content)) {
      const ofWebhooks = WEBHOOK_PATH.test(file.relativePath.split('/').pop()!)
      const { routes, maybeGuarded } = serverRoutesOf(file, project)
      let worst: Severity | null = null
      for (const route of routes) {
        if (!route.handler || !/^(?:POST|ALL)$/.test(route.method) || !(ofWebhooks || WEBHOOK_PATH.test(route.path)) || route.guard === 'checks') continue
        if (isLineSuppressed(file.lines, route.line - 1, 'missing-webhook-verification')) continue
        if (route.middleware.some(m => VERIFIES.test(file.content.slice(m.start ?? 0, Math.min(m.end ?? 0, (m.start ?? 0) + 300))))) continue
        const asked = ask(route.elsewhere ?? file, route.handler)
        if (asked === 'yes') continue
        // One for the developer alone, which production turns away
        if (DEVELOPMENT_ONLY.test((route.elsewhere ?? file).content.slice(route.handler.start ?? 0, Math.min(route.handler.end ?? 0, (route.handler.start ?? 0) + 2000)))) continue
        const severity = asked === 'no' && route.guard === 'nothing' && !maybeGuarded ? 'critical' : 'warning'
        if (worst === 'critical' || worst === severity) continue
        worst = severity
        handlerLine = route.line
        answer = severity === 'critical' ? 'no' : 'maybe'
      }
    }
    if (!handlerLine || answer === 'yes') return []

    return [{
      ruleId: 'missing-webhook-verification',
      file: file.relativePath,
      line: handlerLine,
      column: 1,
      message: 'Webhook endpoint has no signature verification — anyone can forge events to this route',
      // It may be checked in a way this can't read: a 401 of its own, or middleware out of sight
      severity: answer === 'no' ? 'critical' : 'warning',
      category: 'security',
      fix: 'Verify the webhook signature before processing. For Stripe: stripe.webhooks.constructEvent(body, sig, secret)',
    }]
  },
}
