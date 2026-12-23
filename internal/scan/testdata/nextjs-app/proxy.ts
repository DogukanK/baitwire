import { NextResponse, type NextRequest } from 'next/server'

export function proxy(request: NextRequest) {
  if (!request.cookies.has('session')) return NextResponse.redirect(new URL('/shop/login', request.url))
}

export const config = { matcher: ['/account/:path*', '/api/:path*', '/((?!_next/static).*)'] }
