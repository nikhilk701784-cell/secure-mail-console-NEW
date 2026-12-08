import { connect } from 'cloudflare:sockets';
import { handleWorkerFetch } from './src/workerCore.js';

export default {
  fetch(request, env) {
    return handleWorkerFetch(request, env, connect);
  }
};
