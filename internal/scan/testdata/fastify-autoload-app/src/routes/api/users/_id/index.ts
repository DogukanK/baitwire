import { FastifyInstance } from 'fastify'

export default async function (fastify: FastifyInstance) {
  fastify.put('/password', async (request, reply) => {
    reply.code(204)
  })
}
