import { handleStripeWebhook } from "../../../infra/cloudflare_worker_edge_headers.js";

export async function onRequest(context) {
  return handleStripeWebhook(context.request, context.env, context);
}
