// Vercel Serverless Function entry — delegates to the shared HTTP handler.
export const config = { runtime: 'nodejs22.x' };
export { handler as default } from '../server.mjs';
