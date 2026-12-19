import path from 'node:path'
import fastifyAutoload from '@fastify/autoload'
import { FastifyInstance } from 'fastify'

export default async function serviceApp (fastify: FastifyInstance) {
  await fastify.register(fastifyAutoload, {
    dir: path.join(import.meta.dirname, 'plugins')
  })

  fastify.register(fastifyAutoload, {
    dir: path.join(import.meta.dirname, 'routes'),
    autoHooks: true,
    cascadeHooks: true
  })
}
