import 'dotenv/config';
import http from 'node:http';
import { createApp } from './src/app.js';

const PORT = Number(process.env.PORT || 3000);
const app = createApp();
const server = http.createServer(app);

server.listen(PORT, () => {
  console.log(`Secure Mail Console running at http://localhost:${PORT}`);
});
