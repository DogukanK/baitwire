'use strict'

const { Pool } = require('pg')

module.exports = async function (fastify) {
  const pool = new Pool({ connectionString: process.env.DATABASE_URL })

  fastify.get('/items', async () => (await pool.query('SELECT sku, name FROM items')).rows)

  fastify.get('/items/:sku', async (request) => {
    const { rows } = await pool.query('SELECT * FROM items WHERE sku = $1', [request.params.sku])
    return rows[0]
  })

  fastify.post('/items/:sku/reserve', async (request, reply) => {
    if (request.headers['x-warehouse-key'] !== process.env.WAREHOUSE_KEY) {
      return reply.code(401).send(new Error('bad warehouse key'))
    }
    return { reserved: request.params.sku }
  })
}
