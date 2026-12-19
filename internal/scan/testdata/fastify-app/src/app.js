'use strict'

const path = require('node:path')
const fastify = require('fastify')({ logger: true })

fastify.register(require('@fastify/static'), { root: path.join(__dirname, '..', 'public'), prefix: '/assets/' })
fastify.register(require('./routes/stock'), { prefix: '/api/v2' })

fastify.get('/healthz', async () => ({ status: 'ok' }))

fastify.listen({ port: Number(process.env.PORT) || 3000, host: '0.0.0.0' })
