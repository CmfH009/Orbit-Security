import { handleOnboarding } from "../../../infra/cloudflare_worker_edge_headers.js";

export async function onRequest(context) {
  const url = new URL(context.request.url);
  return handleOnboarding(context.request, context.env, context, url);
}
