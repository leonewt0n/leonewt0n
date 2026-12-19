export default {
  async fetch(request, env, ctx) {
    if (request.method !== 'POST') {
      return new Response('Method Not Allowed', { status: 405 });
    }

    const rawBody = await request.text();
    const signature = request.headers.get('x-square-hmacsha256-signature') || '';
    const notificationUrl = request.url; // Must match the exact URL in Square Console

    // 1. Verify Square HMAC-SHA256 signature
    const isValid = await verifySquareSignature(
      notificationUrl + rawBody,
      signature,
      env.SQUARE_WEBHOOK_SIGNATURE_KEY
    );
    if (!isValid) {
      return new Response('Invalid signature', { status: 403 });
    }

    const event = JSON.parse(rawBody);
    const payment = event.data?.object?.payment;

    // 2. Only process COMPLETED payments
    if (event.type === 'payment.updated' && payment?.status === 'COMPLETED') {
      // Run email delivery in the background so Square gets 200 OK immediately
      ctx.waitUntil(handleCompletedPayment(payment, env));
    }

    return new Response('OK', { status: 200 });
  },
};

async function handleCompletedPayment(payment, env) {
  // Optional: Deduplicate using a Cloudflare KV namespace bound as PROCESSED_PAYMENTS
  if (env.PROCESSED_PAYMENTS) {
    if (await env.PROCESSED_PAYMENTS.get(payment.id)) return;
    await env.PROCESSED_PAYMENTS.put(payment.id, '1', { expirationTtl: 86400 * 7 });
  }

  const roomName = 'class-101';
  const classEndTimestamp = Math.floor(new Date('2026-12-20T22:00:00Z').getTime() / 1000);

  // 3. Mint the Jitsi HS256 JWT
  const token = await signJwt(
    {
      aud: 'my_jitsi_app', // Matches JWT_APP_ID in ~/jitsi/.env
      iss: 'my_jitsi_app',
      sub: 'meet.jitsi',
      room: roomName,
      exp: classEndTimestamp,
      context: {
        user: {
          name: payment.buyer_email_address || 'Student',
          email: payment.buyer_email_address,
          moderator: false,
        },
      },
    },
    env.JWT_APP_SECRET
  );

  const joinUrl = `https://leonewton.com/class?room=${roomName}&jwt=${token}`;

  // 4. Email the join link (example using Resend's HTTP API)
  if (payment.buyer_email_address && env.RESEND_API_KEY) {
    await fetch('https://api.resend.com/emails', {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${env.RESEND_API_KEY}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        from: 'Classes <classes@leonewton.com>',
        to: payment.buyer_email_address,
        subject: 'Your Class Join Link',
        html: `<p>Thanks for registering! <a href="${joinUrl}">Click here to join the class</a>.</p>`,
      }),
    });
  }
}

// --- Web Crypto Helpers (Zero Dependencies) ---

async function verifySquareSignature(payload, expectedSignature, secret) {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    'raw',
    enc.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const sigBuf = await crypto.subtle.sign('HMAC', key, enc.encode(payload));
  const computed = btoa(String.fromCharCode(...new Uint8Array(sigBuf)));
  return computed === expectedSignature;
}

async function signJwt(payload, secret) {
  const enc = new TextEncoder();
  const base64Url = (str) =>
    btoa(str).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

  const headerB64 = base64Url(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const payloadB64 = base64Url(JSON.stringify(payload));
  const data = `${headerB64}.${payloadB64}`;

  const key = await crypto.subtle.importKey(
    'raw',
    enc.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const sigBuf = await crypto.subtle.sign('HMAC', key, enc.encode(data));
  const sigB64 = base64Url(String.fromCharCode(...new Uint8Array(sigBuf)));

  return `${data}.${sigB64}`;
}
