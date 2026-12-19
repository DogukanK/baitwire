import env from '@fastify/env'

const schema = {
  type: 'object',
  required: ['MYSQL_HOST', 'COOKIE_SECRET'],
  properties: {
    MYSQL_HOST: {
      type: 'string',
      default: 'localhost'
    },
    MYSQL_PORT: { type: 'number', default: 3306 },
    COOKIE_SECRET: {
      type: 'string'
    },
    UPLOAD_DIRNAME: {
      type: 'string',
      pattern: '^(?!.*\\.{2}).*$',
      default: 'uploads'
    }
  }
}

export const autoConfig = { confKey: 'config', schema, dotenv: true }

export default env
