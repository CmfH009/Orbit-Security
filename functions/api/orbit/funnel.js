// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Orbit-Commercial
// SPDX-FileCopyrightText: 2026 Carson (CmfH009)
import { handleFunnelTelemetry } from "../../../infra/cloudflare_worker_edge_headers.js";

export async function onRequest(context) {
  const url = new URL(context.request.url);
  return handleFunnelTelemetry(context.request, context.env, context, url);
}
