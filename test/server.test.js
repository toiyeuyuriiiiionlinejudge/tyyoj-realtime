const assert = require('assert');
const { io: Client } = require('socket.io-client');
const { server } = require('../src/server');

const TEST_PORT = 3999;

server.listen(TEST_PORT, () => {
  const client = Client(`http://localhost:${TEST_PORT}`, {
    path: '/socket.io/',
    transports: ['websocket']
  });

  client.on('connect', () => {
    console.log('Test client connected to Socket.IO server');
    client.emit('join_room', 'submission:123');
  });

  client.on('joined', (data) => {
    assert.strictEqual(data.room, 'submission:123');
    assert.strictEqual(data.success, true);
    console.log('Room join verified successfully!');
    client.disconnect();
    server.close(() => {
      console.log('Socket.IO unit test completed with success.');
      process.exit(0);
    });
  });

  setTimeout(() => {
    console.error('Test timed out');
    process.exit(1);
  }, 5000);
});
