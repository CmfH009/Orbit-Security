import { handleHealth } from "../../infra/cloudflare_worker_edge_headers.js";

export async function onRequest(context) {
  return handleHealth(context.request);
}
