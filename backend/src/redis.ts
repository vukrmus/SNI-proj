import Redis from 'ioredis';
import { config } from './config';

export const redis = new Redis(config.redisUrl, { lazyConnect: true });

redis.on('error', (err) => {
  console.error('[redis] error:', err.message);
});
