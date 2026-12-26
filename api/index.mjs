// Vercel Serverless Function entry — delegates to the shared HTTP handler.
import { handler } from '../server.mjs';

export const config = { runtime: 'nodejs20.x' };

export default async function vercelHandler(req, res) {
  return handler(req, res);
}
