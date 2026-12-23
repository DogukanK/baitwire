import type { NextConfig } from 'next'

const config: NextConfig = {
  // basePath: '/docs',
  basePath: '/shop',
  poweredByHeader: false,
  async headers() {
    return [{ source: '/fonts/:file*', headers: [{ key: 'Cache-Control', value: 'public, max-age=86400' }] }]
  },
  async redirects() {
    return [
      { source: '/old/:slug', destination: '/products/:slug', permanent: true },
    ]
  },
  async rewrites() {
    return [
      { source: '/api/legacy/:path*', destination: `${process.env.LEGACY_API_URL}/:path*` },
      { source: '/status', destination: 'https://status.example/', basePath: false },
    ]
  },
}

export default config
