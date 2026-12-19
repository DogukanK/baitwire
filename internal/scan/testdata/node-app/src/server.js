const express = require('express')
const app = express()
const router = express.Router()
const jwtSecret = process.env.JWT_SECRET
const redis = process.env['REDIS_URL']
app.get('/api/v1/orders', list)
app.get('/api/v1/orders/:id', show)
router.post("/api/v1/orders/:id/refund", refund)
app.post(`/api/v1/customers`, create)
app.get('/health', health)
app.listen(process.env.PORT)
