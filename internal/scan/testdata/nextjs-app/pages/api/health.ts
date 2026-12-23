import type { NextApiResponse } from 'next'
export default (_: unknown, res: NextApiResponse) => res.status(200).json({ ok: true, log: process.env.LOG_LEVEL ?? 'info' })
