const http = require('http');
const { Server } = require('socket.io');

const PORT = process.env.PORT || 3000;

const server = http.createServer((req, res) => {
  if (req.url === '/health' || req.url === '/healthz') {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ status: 'ok', service: 'tyyoj-realtime', port: PORT }));
  } else {
    res.writeHead(404, {
      'Content-Type': 'application/json',
      'X-Content-Type-Options': 'nosniff',
    });
    res.end(JSON.stringify({ error: 'The requested resource could not be found.' }));
  }
});

const io = new Server(server, {
  path: '/socket.io/',
  cors: {
    origin: '*',
    methods: ['GET', 'POST']
  }
});

io.on('connection', (socket) => {
  console.log(`[Realtime] Client connected: ${socket.id}`);

  socket.on('join_room', (room) => {
    if (typeof room === 'string' && (room.startsWith('user:') || room.startsWith('submission:') || room.startsWith('contest:'))) {
      socket.join(room);
      console.log(`[Realtime] ${socket.id} joined room ${room}`);
      socket.emit('joined', { room, success: true });
    } else {
      socket.emit('error', { message: 'Invalid request. Please check your input and try again.' });
    }
  });

  socket.on('leave_room', (room) => {
    socket.leave(room);
    socket.emit('left', { room });
  });

  socket.on('disconnect', () => {
    console.log(`[Realtime] Client disconnected: ${socket.id}`);
  });
});

if (require.main === module) {
  server.listen(PORT, () => {
    console.log(`[Realtime] TYYOJ Socket.IO Server listening on port ${PORT}`);
  });
}

module.exports = { server, io };
