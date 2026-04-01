import makeWASocket, { useMultiFileAuthState, fetchLatestBaileysVersion, downloadContentFromMessage } from '@whiskeysockets/baileys'
import fs from 'fs'
import P from 'pino'
import express from 'express'
import http from 'http'
import { Server } from 'socket.io'
import jwt from 'jsonwebtoken'
import bcrypt from 'bcryptjs'
import { v2 as cloudinary } from 'cloudinary'
import qrcode from 'qrcode-terminal'

const CONFIG = {
  prefix: '!',
  dbFile: './database.json',
  port: 3000,
  jwtSecret: 'SUPER_SECRET_KEY'
}

cloudinary.config({
  cloud_name: 'YOUR_CLOUD_NAME',
  api_key: 'YOUR_API_KEY',
  api_secret: 'YOUR_API_SECRET'
})

class DB {
  constructor(file) {
    this.file = file
    this.data = this.load()
  }
  load() {
    if (!fs.existsSync(this.file)) {
      const init = {
        users: {},
        analytics: { commands: 0, messages: 0 },
        roles: { owners: ['2349021540840', '2347044625110'], admins: [] },
        settings: { privateMode: true, antiLink: false, antiSpam: false },
        warnings: {},
        spam: {},
        groups: {},
        media: []
      }
      fs.writeFileSync(this.file, JSON.stringify(init, null, 2))
      return init
    }
    return JSON.parse(fs.readFileSync(this.file))
  }
  save() {
    fs.writeFileSync(this.file, JSON.stringify(this.data, null, 2))
  }
}

const db = new DB(CONFIG.dbFile)

function track(type) {
  if (type === 'cmd') db.data.analytics.commands++
  if (type === 'msg') db.data.analytics.messages++
  db.save()
}

function trackSpam(user) {
  const now = Date.now()
  if (!db.data.spam[user]) db.data.spam[user] = []
  db.data.spam[user].push(now)
  db.data.spam[user] = db.data.spam[user].filter(x => now - x < 10000)
  return db.data.spam[user].length
}

const app = express()
const server = http.createServer(app)
const io = new Server(server)
app.use(express.json())

function token(user) {
  return jwt.sign({ user }, CONFIG.jwtSecret, { expiresIn: '7d' })
}

function auth(req, res, next) {
  const t = req.headers.authorization?.split(' ')[1]
  if (!t) return res.status(401).json({ error: 'no token' })
  try {
    req.user = jwt.verify(t, CONFIG.jwtSecret)
    next()
  } catch (e) {
    res.status(403).json({ error: 'invalid' })
  }
}

app.post('/login', (req, res) => {
  const { user, password } = req.body
  const u = db.data.users[user]
  if (!u) return res.status(404).json({ error: 'nf' })
  if (!bcrypt.compareSync(password, u.password)) return res.status(403).json({ error: 'wrong' })
  res.json({ token: token(user) })
})

app.post('/register', (req, res) => {
  const { user, password } = req.body
  if (db.data.users[user]) return res.status(400).json({ error: 'exists' })
  db.data.users[user] = { password: bcrypt.hashSync(password, 10), role: 'viewer' }
  db.save()
  res.json({ ok: true })
})

app.get('/analytics', auth, (req, res) => {
  res.json(db.data.analytics)
})

app.post('/toggle', auth, (req, res) => {
  const { type } = req.body
  if (type === 'antilink') db.data.settings.antiLink = !db.data.settings.antiLink
  if (type === 'antispam') db.data.settings.antiSpam = !db.data.settings.antiSpam
  db.save()
  res.json(db.data.settings)
})

app.post('/group', auth, (req, res) => {
  const { jid, action } = req.body
  db.data.groups[jid] = action
  db.save()
  res.json({ ok: true })
})

app.post('/media/delete', auth, async (req, res) => {
  const { i } = req.body
  const m = db.data.media[i]
  if (!m) return res.status(404).json({ error: true })
  await cloudinary.uploader.destroy(m.public_id, { resource_type: 'auto' })
  db.data.media.splice(i, 1)
  db.save()
  io.emit('media', db.data.media)
  res.json({ ok: true })
})

server.listen(CONFIG.port, () => console.log('dashboard running'))

function warn(u) {
  if (!db.data.warnings[u]) db.data.warnings[u] = 0
  db.data.warnings[u]++
  db.save()
  return db.data.warnings[u]
}

function resetWarn(u) {
  db.data.warnings[u] = 0
  db.save()
}

function menu() {
  return `MENU\n!sticker !vv !warn !resetwarn !kick !ping !menu !analytics`
}

async function startBot() {
  const { state, saveCreds } = await useMultiFileAuthState('auth')
  const { version } = await fetchLatestBaileysVersion()

  const sock = makeWASocket({
    version,
    auth: state,
    logger: P({ level: 'info' }),
    printQRInTerminal: false
  })

  sock.ev.on('creds.update', saveCreds)

  sock.ev.on('connection.update', (update) => {
    const { connection, qr } = update
    if (qr) qrcode.generate(qr, { small: true })
    if (connection === 'open') console.log('Connected successfully')
    if (connection === 'close') console.log('Connection closed')
  })

  sock.ev.on('messages.upsert', async ({ messages }) => {
    const msg = messages[0]
    if (!msg.message) return

    track('msg')

    const from = msg.key.remoteJid
    const sender = msg.key.participant || from
    const user = sender.split('@')[0]

    const text = msg.message?.conversation || msg.message?.extendedTextMessage?.text || ''

    const isOwner = db.data.roles.owners.includes(user)

    if (db.data.settings.privateMode && !isOwner) return

    if (db.data.settings.antiSpam) {
      if (trackSpam(user) > 5) return sock.sendMessage(from, { text: 'spam blocked' })
    }

    if (db.data.settings.antiLink) {
      if (/https?:\/\//i.test(text)) return sock.sendMessage(from, { text: 'link blocked' })
    }

    if (!text.startsWith(CONFIG.prefix)) return

    track('cmd')

    const args = text.slice(1).trim().split(/ +/)
    const cmd = args.shift().toLowerCase()

    if (cmd === 'ping') return sock.sendMessage(from, { text: 'pong' })

    if (cmd === 'menu') return sock.sendMessage(from, { text: menu() })

    if (cmd === 'analytics') {
      if (!isOwner) return
      return sock.sendMessage(from, { text: JSON.stringify(db.data.analytics, null, 2) })
    }

    if (cmd === 'warn') {
      const m = msg.message.extendedTextMessage?.contextInfo?.mentionedJid?.[0]
      if (!m) return
      const id = m.split('@')[0]
      const c = warn(id)
      await sock.sendMessage(from, { text: 'warn ' + c })
      if (c >= 3) {
        await sock.groupParticipantsUpdate(from, [m], 'remove')
        resetWarn(id)
      }
    }

    if (cmd === 'resetwarn') {
      const m = msg.message.extendedTextMessage?.contextInfo?.mentionedJid?.[0]
      if (!m) return
      resetWarn(m.split('@')[0])
      sock.sendMessage(from, { text: 'reset' })
    }

    if (cmd === 'kick') {
      const m = msg.message.extendedTextMessage?.contextInfo?.mentionedJid?.[0]
      if (m) await sock.groupParticipantsUpdate(from, [m], 'remove')
    }

    async function handleVO(q) {
      const inner = q.message.viewOnceMessage.message
      const t = Object.keys(inner)[0]
      const s = await downloadContentFromMessage(inner[t], t.replace('Message', ''))
      let b = Buffer.from([])
      for await (const c of s) b = Buffer.concat([b, c])

      const up = await new Promise((res, rej) => {
        cloudinary.uploader.upload_stream({ resource_type: 'auto' }, (e, r) => e ? rej(e) : res(r)).end(b)
      })

      db.data.media.push({ url: up.secure_url, public_id: up.public_id })
      db.save()
      io.emit('media', db.data.media)

      await sock.sendMessage(from, { text: up.secure_url })
    }

    if (msg.message.viewOnceMessage) handleVO(msg)

    if (cmd === 'vv') {
      const q = msg.message.extendedTextMessage?.contextInfo?.quotedMessage
      if (!q) return
      await handleVO({ message: { viewOnceMessage: { message: q } } })
    }

    if (cmd === 'sticker') {
      const q = msg.message.extendedTextMessage?.contextInfo?.quotedMessage
      if (!q) return
      const t = Object.keys(q)[0]
      const s = await downloadContentFromMessage(q[t], t.replace('Message', ''))
      let b = Buffer.from([])
      for await (const c of s) b = Buffer.concat([b, c])
      await sock.sendMessage(from, { sticker: b })
    }
  })
}

startBot()
