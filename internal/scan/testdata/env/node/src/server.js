const app = require('express')()
app.use(require('express-session')({ secret: process.env.AUTH_SECRET }))
const k8s = process.env.KUBERNETES_SERVICE_HOST
const ext = process.env.PATHEXT
const agent = process.env.SSH_AUTH_SOCK
app.get('/api/meetings/:id', show)
app.listen(process.env.PORT || 3000)
