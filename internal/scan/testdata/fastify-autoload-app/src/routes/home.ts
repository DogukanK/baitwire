import { FastifyInstance } from 'fastify'

export default async function (fastify: FastifyInstance) {
  fastify.get('/', async () => ({ message: 'Welcome to the task board' }))
}
