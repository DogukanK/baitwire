import { FastifyInstance } from 'fastify'

export default async function (fastify: FastifyInstance) {
  fastify.get(
    '/',
    { schema: { tags: ['Tasks'] } },
    async () => fastify.tasksRepository.paginate()
  )

  fastify.get('/:id', async (request) => fastify.tasksRepository.findById(request.params.id))

  fastify.post('/:id/assign', async (request, reply) => {
    reply.code(204)
  })
}
