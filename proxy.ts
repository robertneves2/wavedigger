import { NextResponse } from 'next/server';
import type { NextRequest } from 'next/server';
import type { SearchError } from '@/types';
import {
  ipRequestCounts,
  blockedIPs,
  RATE_LIMIT_CONFIG,
  isIPBlocked,
  cleanupExpiredData,
  getClientIp,
  validateOrigin
} from './lib/rate-limit';

export function proxy(request: NextRequest) {
  const user = process.env.AUTH_USER;
  const pass = process.env.AUTH_PASS;
  const apiKey = process.env.API_SECRET_KEY;

  // Verifica se foi passada uma chave válida via ?key=... na URL
  const providedKey = request.nextUrl.searchParams.get('key');
  const hasValidKey = Boolean(apiKey && providedKey === apiKey);

  // 1. Se tiver proteção configurada e NÃO tiver passado a ?key= válida, exige Basic Auth
  if ((user && pass) && !hasValidKey) {
    const basicAuth = request.headers.get('authorization');
    let authorized = false;

    if (basicAuth) {
      try {
        const authValue = basicAuth.split(' ')[1];
        const [providedUser, providedPass] = atob(authValue).split(':');
        if (providedUser === user && providedPass === pass) {
          authorized = true;
        }
      } catch {
        authorized = false;
      }
    }

    if (!authorized) {
      return new NextResponse('Acesso restrito', {
        status: 401,
        headers: {
          'WWW-Authenticate': 'Basic realm="WaveDigger Protegido"',
        },
      });
    }
  }

  // 2. A partir daqui, mantém a proteção original apenas para rotas /api/
  if (!request.nextUrl.pathname.startsWith('/api/')) {
    return NextResponse.next();
  }

  const ip = getClientIp(request);
  const now = Date.now();
  const userAgent = request.headers.get('user-agent') || '';

  const suspiciousPatterns = [
    /bot|crawler|spider|scraper|curl|wget|python-requests|postman/i,
    /^$/
  ];
  // Só registra User-Agent de script se não estiver usando a chave autorizada
  if (!hasValidKey && suspiciousPatterns.some(pattern => pattern.test(userAgent))) {
    console.log(`[Suspicious UA] IP ${ip} - ${request.method} ${request.nextUrl.pathname} - User-Agent: ${userAgent}`);
  }

  // Libera chamadas diretas de script na /api/ se estiverem com a ?key= válida
  if (!hasValidKey && !validateOrigin(request)) {
    console.log(`[Invalid Origin] Blocked IP ${ip} - ${request.method} ${request.nextUrl.pathname} - Origin: ${request.headers.get('origin') || 'none'} - Referer: ${request.headers.get('referer') || 'none'}`);
    const error: SearchError = {
      type: 'INVALID_REQUEST',
      message: 'This API only accepts requests from the WaveDigger web app.'
    };
    return NextResponse.json({ error }, { status: 403 });
  }

  if (Math.random() < 0.01) {
    cleanupExpiredData();
  }

  if (isIPBlocked(ip)) {
    console.log(`[Blocked IP] ${ip} attempted to access ${request.nextUrl.pathname}`);
    const blockExpiry = blockedIPs.get(ip) ?? now;
    const error: SearchError = {
      type: 'RATE_LIMITED',
      message: 'Too many failed requests. This is a temporary block; please try again later.'
    };
    return NextResponse.json(
      { error },
      { status: 429, headers: { 'Retry-After': String(Math.max(1, Math.ceil((blockExpiry - now) / 1000))) } }
    );
  }

  let ipData = ipRequestCounts.get(ip);
  if (!ipData || ipData.resetTime < now) {
    ipData = {
      count: 0,
      resetTime: now + RATE_LIMIT_CONFIG.RATE_LIMIT_WINDOW,
      errors404: 0
    };
    ipRequestCounts.set(ip, ipData);
  }

  ipData.count++;

  if (ipData.count > RATE_LIMIT_CONFIG.MAX_REQUESTS_PER_WINDOW) {
    console.log(`[Rate Limit] IP ${ip} exceeded limit: ${ipData.count} requests`);
    const error: SearchError = {
      type: 'RATE_LIMITED',
      message: 'Too many requests. Please wait a moment and try again.'
    };
    return NextResponse.json(
      { error },
      {
        status: 429,
        headers: {
          'Retry-After': String(Math.ceil((ipData.resetTime - now) / 1000)),
          'X-RateLimit-Limit': String(RATE_LIMIT_CONFIG.MAX_REQUESTS_PER_WINDOW),
          'X-RateLimit-Remaining': '0',
          'X-RateLimit-Reset': String(ipData.resetTime)
        }
      }
    );
  }

  const response = NextResponse.next();

  response.headers.set('X-RateLimit-Limit', String(RATE_LIMIT_CONFIG.MAX_REQUESTS_PER_WINDOW));
  response.headers.set('X-RateLimit-Remaining', String(RATE_LIMIT_CONFIG.MAX_REQUESTS_PER_WINDOW - ipData.count));
  response.headers.set('X-RateLimit-Reset', String(ipData.resetTime));

  response.headers.set('X-Content-Type-Options', 'nosniff');
  response.headers.set('X-Frame-Options', 'DENY');
  response.headers.set('X-XSS-Protection', '1; mode=block');
  response.headers.set('Referrer-Policy', 'strict-origin-when-cross-origin');
  response.headers.set('Permissions-Policy', 'geolocation=(), microphone=(), camera=()');

  return response;
}

export const config = {
  matcher: [
    '/((?!_next/static|_next/image|favicon.ico).*)',
  ],
};
