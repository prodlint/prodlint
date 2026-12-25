import type { Rule, Finding, FileContext, ProjectContext } from '../types.js'
import { blankOut, isApiRoute, isScriptFile, isTestFile } from '../utils/patterns.js'
import { blankNodes } from '../utils/ast.js'
import { mayServe, readServerRoutes } from '../utils/server-routes.js'

const WEBHOOK_PATH = /webhook/i

const VERIFICATION_PATTERNS = [
  /constructEvent\s*\(/,           // Stripe
  /webhooks\.verify\s*\(/,         // Clerk, GitHub
  /verify\s*\(/,                   // Generic
  /verifySignature\s*\(/,          // Generic
  /validateWebhook\s*\(/,          // Generic
  /svix.*verify/i,                 // Svix (used by Clerk, Resend)
  /crypto\.timingSafeEqual\s*\(/,  // Manual HMAC comparison
  /hmac/i,                         // HMAC verification
  /x-hub-signature/i,              // GitHub webhooks
  /stripe-signature/i,             // Stripe signature header
  /svix-signature/i,               // Svix signature header
  /webhook-secret/i,
]

// A library's handler, which checks the signature itself: createNextWebhookHandler({ secret, … })
const LIBRARY_HANDLER = /\b(?:create|make|build|with)\w*Webhook\w*\s*\(|[wW]ebhookHandler\s*\(/
// A route for the user's own webhook settings: whoever signs in calls it, not a service
const ASKS_USER = /\bauth\(\)|\b(?:getServerSession|currentUser|require(?:User|Auth|Session|Admin))\s*\(/

export const missingWebhookVerificationRule: Rule = {
  id: 'missing-webhook-verification',
  name: 'Missing Webhook Verification',
  description: 'Detects webhook endpoints without signature verification — anyone can send fake events',
  category: 'security',
  severity: 'critical',
  fileExtensions: ['ts', 'tsx', 'js', 'jsx'],

  check(file: FileContext, project: ProjectContext): Finding[] {
    if (isTestFile(file.relativePath)) return []

    // The route's line: a Next.js file under webhooks/, or a route of a server with it in its path
    const nextRoute = isApiRoute(file.relativePath) && WEBHOOK_PATH.test(file.relativePath)
    let handlerLine = 0
    if (nextRoute) {
      handlerLine = file.lines.findIndex(line => /export\s+(async\s+)?function\s+POST\b/.test(line)) + 1 || 1
    } else if (file.ast && WEBHOOK_PATH.test(file.content) && !isScriptFile(file.relativePath) && mayServe(file.content)) {
      try {
        const { routes } = readServerRoutes(file.ast.program, () => false, project.servesRoutes === true)
        // One whose code is in another file may verify it there
        handlerLine = routes.find(r => r.handler && /^(?:POST|ALL)$/.test(r.method) && WEBHOOK_PATH.test(r.path) && r.guard !== 'checks')?.line ?? 0
      } catch {
        // Nested too deep to walk
      }
    }
    if (!handlerLine) return []

    // A comment that says to verify it is no check
    const source = file.ast ? blankNodes(file.content, file.ast.comments ?? []) : blankOut(file.content, false)
    const hasVerification = VERIFICATION_PATTERNS.some(p => p.test(source))
    if (hasVerification || LIBRARY_HANDLER.test(source) || (nextRoute && ASKS_USER.test(source))) return []

    return [{
      ruleId: 'missing-webhook-verification',
      file: file.relativePath,
      line: handlerLine,
      column: 1,
      message: 'Webhook endpoint has no signature verification — anyone can forge events to this route',
      severity: 'critical',
      category: 'security',
      fix: 'Verify the webhook signature before processing. For Stripe: stripe.webhooks.constructEvent(body, sig, secret)',
    }]
  },
}
