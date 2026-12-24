# LoginLlama API Client

Official Node.js/TypeScript SDK for [LoginLlama](https://loginllama.app) - AI-powered login security and fraud detection.

## Features

- **Automatic Context Detection**: Auto-detects IP address and User-Agent from Express, Next.js, and other frameworks
- **Configurable IP Source**: Socket address by default, or a trusted proxy header you choose with `ipSource`
- **Middleware Support**: Drop-in middleware for Express and Next.js
- **TypeScript**: Fully typed for excellent IDE support
- **Webhook Verification**: Built-in HMAC signature verification

## Installation

```bash
npm install loginllama
# or
pnpm add loginllama
```

Requires Node.js 24 or higher.

## Quick Start

### With Middleware (Recommended)

The simplest way to use LoginLlama is with the middleware pattern, which automatically captures request context:

```typescript
import { LoginLlama } from 'loginllama';
import express from 'express';

const app = express();
const loginllama = new LoginLlama({
  apiKey: process.env.LOGINLLAMA_API_KEY
});

// Add middleware to auto-capture request context
app.use(loginllama.middleware());

app.post('/login', async (req, res) => {
  const user = await verifyPassword(req.body.email, req.body.password);
  if (!user) {
    return res.status(401).json({ error: 'Invalid credentials' });
  }

  // IP, User-Agent and the browser's X-LoginLlama-Client header are read
  // automatically. check() fails open on outages: recommended_action is
  // 'allow' when LoginLlama can't be reached.
  const result = await loginllama.check(user.id, { sessionId: req.session.id });

  // A real API error, such as a bad key. Let your error handler see it.
  if (result.error) throw new Error(result.message);

  switch (result.recommended_action) {
    case 'allow':
      return res.json({ success: true });
    case 'step_up':
      // A second factor if they have one, an emailed code if not.
      return askForSecondFactor(user, res);
    case 'deny':
      // Don't say why. It tells an attacker what to change.
      return res.status(401).json({ error: 'Those details did not work.' });
  }
});
```

`recommended_action` is `allow` for a score of 0 to 5, `step_up` for 6 and 7,
and `deny` for 8 and up. LoginLlama emails the user about 3 to 5 itself.

### Send the device and time zone from the browser

Your server sees the IP and the user agent. Only the browser knows which
machine it is and what its clock says, which tells apart two laptops running
Chrome on Windows and catches a VPN no list knows. Collect both in the browser
and send them with the sign-in. No API key goes near the browser.

```typescript
import { collectClientContext, CLIENT_CONTEXT_HEADER } from 'loginllama/browser';

await fetch('/login', {
  method: 'POST',
  headers: {
    'Content-Type': 'application/json',
    [CLIENT_CONTEXT_HEADER]: await collectClientContext()
  },
  body: JSON.stringify({ email, password })
});
```

`check()` reads the header from the request. With a plain HTML form, put the
value in a hidden field and pass it on with `clientContext`:

```typescript
await loginllama.check(user.id, {
  request: req,
  clientContext: req.body.loginllama_client
});
```

The device id comes from [ThumbmarkJS](https://github.com/thumbmarkjs/thumbmarkjs)
(MIT), with its logging off, so it makes no network request. The values come
from the user's browser, so the SDK drops anything malformed rather than send
it.

### Without Middleware

If you prefer not to use middleware, you can pass the request explicitly:

```typescript
const result = await loginllama.check(req.body.email, {
  request: req
});
```

Or provide IP and User-Agent manually:

```typescript
const result = await loginllama.check('user@example.com', {
  ipAddress: '203.0.113.42',
  userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)...'
});
```

## Framework Examples

### Express

```typescript
import express from 'express';
import { LoginLlama } from 'loginllama';

const app = express();
const loginllama = new LoginLlama();

// Use middleware for automatic detection
app.use(loginllama.middleware());

app.post('/login', async (req, res) => {
  const result = await loginllama.check(req.body.email, {
    geoCountry: 'US',
    geoCity: 'San Francisco'
  });

  if (result.recommended_action !== 'allow') {
    return res.status(403).json({ error: 'Suspicious login' });
  }

  res.json({ success: true });
});
```

### Next.js App Router

```typescript
// app/api/login/route.ts
import { LoginLlama } from 'loginllama';
import { NextRequest, NextResponse } from 'next/server';

const loginllama = new LoginLlama();

export async function POST(request: NextRequest) {
  const body = await request.json();

  const result = await loginllama.check(body.email, {
    request: request // Pass Next.js request explicitly
  });

  if (result.recommended_action !== 'allow') {
    return NextResponse.json(
      { error: 'Login blocked' },
      { status: 403 }
    );
  }

  return NextResponse.json({ success: true });
}
```

### Next.js Pages Router

```typescript
// pages/api/login.ts
import { LoginLlama } from 'loginllama';
import type { NextApiRequest, NextApiResponse } from 'next';

const loginllama = new LoginLlama();

export default async function handler(
  req: NextApiRequest,
  res: NextApiResponse
) {
  const result = await loginllama.check(req.body.email, {
    request: req
  });

  if (result.recommended_action !== 'allow') {
    return res.status(403).json({ error: 'Login blocked' });
  }

  res.json({ success: true });
}
```

## API Reference

### `new LoginLlama(options)`

Create a new LoginLlama client.

**Options:**
- `apiKey` (optional): Your API key. Defaults to `LOGINLLAMA_API_KEY` environment variable
- `baseUrl` (optional): Custom API endpoint for testing
- `onUnavailable` (optional): `'open'` (default) or `'closed'` — what `check()` resolves to when LoginLlama can't be reached. See "Outages fail open" below

```typescript
const loginllama = new LoginLlama({
  apiKey: 'your-api-key'
});
```

### `loginllama.check(identityKey, options)`

Check a login attempt for suspicious activity.

**Parameters:**
- `identityKey` (required): User identifier (email, username, user ID, etc.)
- `options` (optional):
  - `ipAddress`: Override auto-detected IP address
  - `userAgent`: Override auto-detected User-Agent
  - `request`: Explicit request object (Express, Next.js)
  - `emailAddress`: User's email address for additional verification
  - `geoCountry`: ISO country code (e.g., 'US', 'GB')
  - `geoCity`: City name for additional context
  - `userTimeOfDay`: Time of login attempt
  - `privileged`: `true` for admins and other accounts that would hurt most if taken over. Any risk signal on them counts for more, and they get 3 failed attempts before a burst rather than 10
  - `sessionId`: your session's id. Hashed with SHA-256 before it is sent, so later events can be joined to this login
  - `clientContext`: the value from `collectClientContext()`, if it came in the body rather than the `X-LoginLlama-Client` header
  - `deviceId`: a device id you already have, such as a mobile app install id
  - `timezone`: the browser's IANA time zone, if you collect it yourself

**Returns:** `Promise<LoginCheckResponse>`

```typescript
interface LoginCheckResponse {
  status: 'success' | 'error' | 'unavailable';
  message: string;
  codes: LoginCheckStatus[];
  risk_score: number; // 0-10 scale
  recommended_action?: 'allow' | 'step_up' | 'deny'; // absent on an API error
  environment: string;
  error?: string; // set on an API error, such as a bad key
  meta?: Record<string, any>;
}
```

**Detection Priority:**
1. Explicit `ipAddress` and `userAgent` in options
2. Extract from `request` object if provided
3. Use async context from middleware (if used)

**Examples:**

```typescript
// Auto-detect from middleware context
const result = await loginllama.check('user@example.com');

// Pass request explicitly
const result = await loginllama.check('user@example.com', {
  request: req
});

// Manual override
const result = await loginllama.check('user@example.com', {
  ipAddress: '203.0.113.42',
  userAgent: 'Mozilla/5.0...'
});

// With additional context
const result = await loginllama.check('user@example.com', {
  emailAddress: 'user@example.com',
  geoCountry: 'US',
  geoCity: 'San Francisco'
});

// Stricter scoring for an admin
const result = await loginllama.check(user.email, {
  privileged: user.role === 'admin'
});
```

### `loginllama.middleware()`

Returns Express/Next.js middleware that automatically captures request context using AsyncLocalStorage.

```typescript
app.use(loginllama.middleware());
```

### `verifyWebhookSignature(payload, signature, secret, timestamp)`

Verify a webhook. The signature is HMAC-SHA256 of `<timestamp>.<raw body>`,
compared in constant time. A delivery more than five minutes old is refused, so
a captured one can't be replayed.

**Parameters:**
- `payload`: Raw webhook body (string or Buffer), exactly as received
- `signature`: Value from `X-LoginLlama-Signature` header
- `secret`: Webhook secret from LoginLlama dashboard
- `timestamp`: Value from `X-LoginLlama-Timestamp` header
- `options.toleranceSeconds`: how old a delivery may be (default 300)

**Returns:** `boolean`

```typescript
import { verifyWebhookSignature } from 'loginllama';
import express from 'express';

app.post(
  '/webhook',
  express.raw({ type: 'application/json' }),
  (req, res) => {
    const valid = verifyWebhookSignature(
      req.body,
      req.headers['x-loginllama-signature'] as string,
      process.env.WEBHOOK_SECRET!,
      req.headers['x-loginllama-timestamp'] as string
    );

    if (!valid) {
      return res.status(401).send('Invalid signature');
    }

    const event = JSON.parse(req.body.toString());
    // Handle event...
    res.sendStatus(200);
  }
);
```

## Login Status Codes

The SDK exports a `LoginCheckStatus` enum with all possible status codes:

```typescript
import { LoginCheckStatus } from 'loginllama';

// Example status codes:
LoginCheckStatus.VALID
LoginCheckStatus.IP_ADDRESS_SUSPICIOUS
LoginCheckStatus.KNOWN_BOT
LoginCheckStatus.GEO_IMPOSSIBLE_TRAVEL
LoginCheckStatus.USER_AGENT_SUSPICIOUS
// ... and more
```

## Error Handling

The SDK will throw errors if required parameters are missing:

```typescript
try {
  const result = await loginllama.check('user@example.com');
} catch (error) {
  if (error.message.includes('IP address could not be detected')) {
    // No IP available - pass { ipAddress } or { request } explicitly
    // or use middleware()
  }
  // Anything else is a real error, such as a bad API key. Let it reach
  // your error handler instead of treating it as a successful check.
}
```

**Outages fail open by default.** If LoginLlama cannot be reached within 2
seconds, or answers with a server error, `check()` resolves with
`status: 'unavailable'` and `risk_score: 0` instead of throwing. Code that
branches on `risk_score`, or on `status === 'error'`, lets the login through,
so an outage on our end never blocks a real user. Log the `unavailable`
status if you want to know when it happens.

If a false block is safer for your users than a false pass, pass
`onUnavailable: 'closed'` to the constructor: the same outage then resolves
with `risk_score: 10` instead, so a typical risk-score check blocks the
login. Most teams should leave this on `'open'` — it's what makes an
integration with us survive our outages rather than inherit them.

## IP Detection

The SDK reads the visitor IP from the TCP connection by default (`req.ip`, `socket.remoteAddress`). Forwarding headers such as `X-Forwarded-For` are written by the visitor, so the SDK ignores them unless you say which one your proxy controls with `ipSource`:

```typescript
new LoginLlama({ ipSource: 'cloudflare' }); // cf-connecting-ip
new LoginLlama({ ipSource: 'vercel' }); // x-real-ip
new LoginLlama({ ipSource: 'fly' }); // fly-client-ip
new LoginLlama({ ipSource: { header: 'x-my-client-ip' } });
new LoginLlama({ ipSource: { trustedProxies: 1 } }); // X-Forwarded-For, counted from the right
```

- `socket` (default): the connection peer. Behind a proxy this is the proxy's address, which the API flags as a private network in `meta.warnings`.
- `{ header }` and the named sources read one header. Use one only when your proxy overwrites it.
- `{ trustedProxies: N }` takes the Nth entry from the right of `X-Forwarded-For`, so the entries a visitor typed on the left are never read.
- Fetch API requests (Next.js, Hono, Auth.js) carry no socket address. Set `ipSource` or pass `ipAddress` explicitly.

## TypeScript Support

The SDK is written in TypeScript and includes full type definitions:

```typescript
import {
  LoginLlama,
  LoginCheckResponse,
  LoginCheckStatus,
  CheckOptions,
  verifyWebhookSignature
} from 'loginllama';
```

## Contributing

Contributions are welcome! Please open an issue or submit a pull request on [GitHub](https://github.com/Loginllama/loginllama.js).

## License

GNU GPL V3 License

## Support

- Documentation: [loginllama.app/docs](https://loginllama.app/docs)
- Dashboard: [loginllama.app/dashboard](https://loginllama.app/dashboard)
- Issues: [GitHub Issues](https://github.com/Loginllama/loginllama.js/issues)
