import { handleFunnelTelemetry } from "../../../infra/cloudflare_worker_edge_headers.js";

export async function onRequest(context) {
  const url = new URL(context.request.url);
  return handleFunnelTelemetry(context.request, context.env, context, url);
}
