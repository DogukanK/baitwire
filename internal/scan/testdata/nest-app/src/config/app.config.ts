import { registerAs } from '@nestjs/config';

const defaultHost = '0.0.0.0';

export default registerAs('app', () => ({
  nodeEnv: process.env.NODE_ENV || 'development',
  host: process.env.APP_HOST || defaultHost,
  port: process.env.APP_PORT ? parseInt(process.env.APP_PORT, 10) : 3000,
  apiPrefix: process.env.API_PREFIX || 'api',
  rejectUnauthorized: process.env.DATABASE_REJECT_UNAUTHORIZED === 'true',
}));
